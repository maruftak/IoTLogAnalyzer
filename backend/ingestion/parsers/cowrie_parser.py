"""
Cowrie SSH/Telnet honeypot log parser.
Supports: JSONL (newline-delimited) and single JSON array formats.
"""
import json
import logging
from typing import Iterator
from .base_parser import BaseParser

logger = logging.getLogger(__name__)

# Cowrie event → attack_type mapping
_EVENT_TO_ATTACK = {
    "cowrie.login.failed":          "brute_force",
    "cowrie.login.success":         "credential_compromise",
    "cowrie.command.input":         "post_compromise_command",
    "cowrie.session.connect":       "scan",
    "cowrie.session.closed":        "session",
    "cowrie.direct-tcpip.request":  "port_forward",
    "cowrie.client.version":        "fingerprint",
    "cowrie.download.success":      "malware_download",
    "cowrie.download.failed":       "malware_download_attempt",
    "cowrie.upload.success":        "upload",
}

_EVENT_SEVERITY = {
    "cowrie.login.success":  "critical",
    "cowrie.command.input":  "high",
    "cowrie.download.success": "high",
    "cowrie.login.failed":   "medium",
    "cowrie.session.connect": "low",
}


class CowrieParser(BaseParser):

    def parse(self, path: str) -> Iterator[dict]:
        with open(path, "r", errors="replace") as fh:
            # Try JSONL first (most common for Cowrie)
            for lineno, raw in enumerate(fh, 1):
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    obj = json.loads(raw)
                    yield from self._process_event(obj)
                except json.JSONDecodeError:
                    # Maybe it's a JSON array — restart
                    if lineno == 1 and raw.startswith("["):
                        fh.seek(0)
                        try:
                            arr = json.load(fh)
                            for ev in arr:
                                yield from self._process_event(ev)
                        except Exception as e:
                            logger.warning(f"Cowrie array parse error: {e}")
                        return
                    # else just skip malformed line
                    logger.debug(f"Skipping malformed line {lineno}")
                    continue

    def _process_event(self, ev: dict) -> Iterator[dict]:
        eventid  = ev.get("eventid", "")
        src_ip   = self._clean_ip(ev.get("src_ip"))
        if not src_ip:
            return

        timestamp = ev.get("timestamp") or ev.get("time") or ""
        # Cowrie timestamps: 2024-01-15T04:22:11.123456Z → strip microseconds
        if "." in timestamp:
            timestamp = timestamp[:19]
        if timestamp.endswith("Z"):
            timestamp = timestamp[:-1]

        session = ev.get("session", "")
        service = ev.get("protocol", "ssh")  # ssh or telnet

        record = {
            "import_id":         self.import_id,
            "source_file":       self.source_file,
            "source_type":       "cowrie_json",
            "honeypot_name":     "cowrie",
            "timestamp":         timestamp,
            "attacker_ip":       src_ip,
            "attacker_port":     self._safe_int(ev.get("src_port")),
            "dest_port":         self._safe_int(ev.get("dst_port")) or (22 if service == "ssh" else 23),
            "protocol":          "tcp",
            "service":           service,
            "session_id":        session,
            "attack_type":       _EVENT_TO_ATTACK.get(eventid, "unknown"),
            "severity":          _EVENT_SEVERITY.get(eventid, "low"),
            "event_type":        eventid,
        }

        # ── Event-specific field extraction ──────────────────────────────
        if eventid in ("cowrie.login.failed", "cowrie.login.success"):
            record["username_attempted"] = ev.get("username") or ev.get("user") or ""
            record["password_attempted"] = ev.get("password") or ""

        elif eventid == "cowrie.command.input":
            cmds = ev.get("input") or ev.get("command") or ""
            record["commands_executed"] = json.dumps([cmds]) if cmds else "[]"
            record["payload"]           = cmds[:1000]

        elif eventid in ("cowrie.download.success", "cowrie.download.failed"):
            record["malware_url"]  = ev.get("url") or ev.get("filename") or ""
            record["malware_hash"] = ev.get("shasum") or ev.get("outfile") or ""
            record["payload"]      = record["malware_url"]
            record["attack_type"]  = "malware_download"
            record["severity"]     = "high"
            # Architecture from filename hints
            url = record["malware_url"].lower()
            for arch in ("mips","mipsel","arm","armv7","x86","i686","aarch64","sh4","ppc"):
                if arch in url:
                    record["architecture"] = arch
                    break

        elif eventid == "cowrie.client.version":
            record["user_agent"] = ev.get("version") or ""

        # Geo data if Cowrie was enriched
        record["country"]   = ev.get("country_name") or ev.get("country") or ""
        record["city"]      = ev.get("city") or ""
        record["latitude"]  = self._safe_float(ev.get("latitude"))
        record["longitude"] = self._safe_float(ev.get("longitude"))

        record["raw_log"] = json.dumps(ev)[:2000]
        yield record
