"""
IOTlogAnalyze — Normalisation Engine

Takes raw parser output and enforces the unified schema:
- Validates & coerces field types
- Applies CVE pattern matching
- Detects botnet credential pairs
- Assigns severity / threat_score if missing
- Deduplicates exact same-source identical records
"""
import re
import json
import hashlib
import logging
import datetime
from typing import Iterator
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config

logger = logging.getLogger(__name__)

# ── CVE compiled patterns ─────────────────────────────────────────────────────
_CVE_COMPILED = [
    (cve_id, meta["name"], meta["severity"],
     re.compile(meta["pattern"], re.IGNORECASE))
    for cve_id, meta in config.CVE_PATTERNS.items()
]

# ── Severity ordering ─────────────────────────────────────────────────────────
_SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "": 0}

# ── IoT service → port lookup ─────────────────────────────────────────────────
_PORT_TO_SERVICE = {v["port"]: k for k, v in config.IOT_SERVICES.items()}
_PORT_TO_SERVICE.update({
    22: "ssh", 23: "telnet", 2323: "telnet", 21: "ftp",
    80: "http", 443: "https", 8080: "http", 554: "rtsp",
    8000: "onvif", 5900: "vnc", 1883: "mqtt", 502: "modbus",
    6379: "redis", 2375: "docker", 7547: "tr069",
    5555: "adb", 37777: "dahua", 34567: "xmeye",
    8200: "hik_sdk", 9527: "dvr_web", 8888: "nvr_web",
    5683: "coap", 1900: "ssdp", 69: "tftp",
})

# ── Schema fields expected in events table ────────────────────────────────────
_SCHEMA_FIELDS = {
    "import_id", "source_file", "source_type", "source_server",
    "source_provider", "source_region", "honeypot_name",
    "timestamp", "imported_at",
    "attacker_ip", "attacker_port", "dest_port", "protocol", "service",
    "country", "country_code", "city", "latitude", "longitude", "asn", "isp", "org",
    "vpn_detected", "vpn_provider", "vpn_exit_country",
    "tor_detected", "tor_exit_ip",
    "proxy_detected", "proxy_type",
    "username_attempted", "password_attempted", "is_botnet_cred", "botnet_family",
    "request_method", "request_path", "user_agent", "response_code", "referrer",
    "payload", "raw_log", "commands_executed", "malware_hash", "malware_url", "architecture",
    "attack_type", "severity", "cve_id", "cve_name", "scanner_tool",
    "session_id", "session_duration_s", "event_type",
    "is_repeat_offender", "campaign_id", "threat_score", "metadata",
}


class Normalizer:

    def __init__(self, seen_hashes: set | None = None):
        # Cross-record dedup within the same source file
        self._seen: set = seen_hashes if seen_hashes is not None else set()

    def normalise(self, records: Iterator[dict]) -> Iterator[dict]:
        for rec in records:
            out = self._process(rec)
            if out is not None:
                yield out

    def _process(self, rec: dict) -> dict | None:
        # ── 1. IP validation ───────────────────────────────────────────────
        ip = str(rec.get("attacker_ip") or "").strip()
        if not ip or ip in ("0.0.0.0", "127.0.0.1", "::1", ""):
            return None

        # ── 2. Timestamp normalisation ────────────────────────────────────
        ts = self._normalise_timestamp(rec.get("timestamp") or "")
        if not ts:
            ts = datetime.datetime.utcnow().isoformat()

        # ── 3. Service inference from port if missing ─────────────────────
        service = (rec.get("service") or "").lower().strip()
        port    = rec.get("dest_port")
        if not service and port:
            service = _PORT_TO_SERVICE.get(int(port), "unknown")
        rec["service"] = service

        # ── 4. CVE pattern matching on payload / path ─────────────────────
        text_to_scan = " ".join(filter(None, [
            str(rec.get("payload") or ""),
            str(rec.get("request_path") or ""),
            str(rec.get("raw_log") or "")[:500],
        ]))
        if text_to_scan and not rec.get("cve_id"):
            for cve_id, cve_name, cve_sev, pattern in _CVE_COMPILED:
                if pattern.search(text_to_scan):
                    rec["cve_id"]   = cve_id
                    rec["cve_name"] = cve_name
                    # Upgrade severity if CVE is worse
                    if _SEV_ORDER.get(cve_sev, 0) > _SEV_ORDER.get(rec.get("severity",""), 0):
                        rec["severity"] = cve_sev
                    if rec.get("cve_id"):
                        rec["attack_type"] = rec.get("attack_type") or "cve_exploit"
                    break

        # ── 5. Botnet credential detection ───────────────────────────────
        user = str(rec.get("username_attempted") or "").strip()
        pwd  = str(rec.get("password_attempted") or "").strip()
        if user or pwd:
            pair = (user, pwd)
            if pair in config.BOTNET_CREDS:
                rec["is_botnet_cred"] = 1
                rec["severity"] = rec.get("severity") or "medium"
                if not rec.get("attack_type"):
                    rec["attack_type"] = "brute_force"

        # ── 6. Severity default ───────────────────────────────────────────
        if not rec.get("severity"):
            rec["severity"] = self._default_severity(rec)

        # ── 7. Threat score ───────────────────────────────────────────────
        rec["threat_score"] = self._compute_threat_score(rec)

        # ── 8. Deduplication (same-source exact duplicates only) ──────────
        dedup_key = self._dedup_key(rec)
        if dedup_key in self._seen:
            return None
        self._seen.add(dedup_key)

        # ── 9. Strip to schema fields only ───────────────────────────────
        out = {k: v for k, v in rec.items() if k in _SCHEMA_FIELDS}
        out["timestamp"]   = ts
        out["imported_at"] = datetime.datetime.utcnow().isoformat()

        # Convert bool-like fields
        for flag in ("vpn_detected","tor_detected","proxy_detected","is_botnet_cred","is_repeat_offender"):
            if flag in out:
                out[flag] = 1 if out[flag] in (1, True, "1", "true", "True") else 0

        return out

    @staticmethod
    def _normalise_timestamp(ts: str) -> str:
        ts = str(ts).strip()
        if not ts:
            return ""
        # Already ISO format
        if re.match(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", ts):
            return ts[:19]
        # 2024-01-15 04:22:11
        m = re.match(r"(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})", ts)
        if m:
            return f"{m.group(1)}T{m.group(2)}"
        # Unix epoch
        try:
            epoch = float(ts)
            return datetime.datetime.utcfromtimestamp(epoch).isoformat()
        except ValueError:
            pass
        return ts[:19]

    @staticmethod
    def _default_severity(rec: dict) -> str:
        svc = (rec.get("service") or "").lower()
        if svc in ("modbus","adb","tr069","tftp","docker"):
            return "critical"
        if svc in ("telnet","redis","xmeye","dahua","hik_sdk"):
            return "high"
        if svc in ("ssh","ftp","rtsp","onvif","mqtt","vnc"):
            return "medium"
        return "low"

    @staticmethod
    def _compute_threat_score(rec: dict) -> int:
        score = 0
        sev_scores = {"critical": 40, "high": 25, "medium": 15, "low": 5}
        score += sev_scores.get(rec.get("severity","low"), 5)
        if rec.get("cve_id"):            score += 30
        if rec.get("is_botnet_cred"):    score += 20
        if rec.get("tor_detected"):      score += 15
        if rec.get("vpn_detected"):      score += 10
        if rec.get("commands_executed") and rec.get("commands_executed") != "[]":
            score += 15
        if rec.get("malware_url"):       score += 20
        svc = (rec.get("service") or "").lower()
        if svc in ("modbus","adb","docker","redis","tr069"):
            score += 10
        return min(score, 100)

    def _dedup_key(self, rec: dict) -> str:
        """Hash that identifies identical records from the same source."""
        parts = "|".join([
            str(rec.get("source_file") or ""),
            str(rec.get("attacker_ip") or ""),
            str(rec.get("timestamp") or ""),
            str(rec.get("dest_port") or ""),
            str(rec.get("service") or ""),
            str(rec.get("event_type") or ""),
            str(rec.get("session_id") or ""),
            str(rec.get("username_attempted") or ""),
            str(rec.get("password_attempted") or ""),
            str(rec.get("request_path") or ""),
        ])
        return hashlib.md5(parts.encode()).hexdigest()
