"""
SQLite parser — reads the native honeyPot database (attacks table).
This is the primary way to import data from the existing live honeypot.
"""
import sqlite3
import json
import logging
from typing import Iterator
from .base_parser import BaseParser

logger = logging.getLogger(__name__)

# Map from honeyPot attacks columns → normalised schema
_FIELD_MAP = {
    "timestamp":          "timestamp",
    "source_ip":          "attacker_ip",
    "source_port":        "attacker_port",
    "dest_port":          "dest_port",
    "service":            "service",
    "protocol":           "protocol",
    "attack_type":        "attack_type",
    "threat_level":       "severity",
    "username":           "username_attempted",
    "password":           "password_attempted",
    "cve_id":             "cve_id",
    "cve_name":           "cve_name",
    "is_botnet":          "is_botnet_cred",
    "botnet_family":      "botnet_family",
    "country":            "country",
    "city":               "city",
    "latitude":           "latitude",
    "longitude":          "longitude",
    "asn":                "asn",
    "org":                "org",
    "is_tor":             "tor_detected",
    "tor_exit_ip":        "tor_exit_ip",
    "is_vpn":             "vpn_detected",
    "vpn_provider":       "vpn_provider",
    "vpn_exit_country":   "vpn_exit_country",
    "is_proxy":           "proxy_detected",
    "proxy_type":         "proxy_type",
    "method":             "request_method",
    "path":               "request_path",
    "user_agent":         "user_agent",
    "payload":            "payload",
    "raw_payload":        "raw_log",
    "scanner_tool":       "scanner_tool",
    "commands":           "commands_executed",
    "architecture":       "architecture",
    "session_id":         "session_id",
    "event_type":         "event_type",
}

# Severity normalisation (honeyPot uses 'high'/'critical'/'medium'/'low')
_SEV_MAP = {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}


class SQLiteParser(BaseParser):

    def parse(self, path: str) -> Iterator[dict]:
        try:
            conn = sqlite3.connect(path, timeout=30)
            conn.row_factory = sqlite3.Row
        except Exception as e:
            logger.error(f"Cannot open SQLite: {path}: {e}")
            return

        # Detect available tables
        tables = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()}

        if "attacks" in tables:
            yield from self._parse_attacks(conn)
        else:
            logger.warning(f"No 'attacks' table found in {path}")

        if "honeytoken_triggers" in tables:
            yield from self._parse_honeytokens(conn)

        conn.close()

    def _parse_attacks(self, conn) -> Iterator[dict]:
        # Get column names present in this DB
        cols = {r[1] for r in conn.execute("PRAGMA table_info(attacks)").fetchall()}

        cursor = conn.execute(
            "SELECT * FROM attacks ORDER BY timestamp"
        )
        batch = cursor.fetchmany(1000)
        while batch:
            for row in batch:
                d = dict(row)
                record = {
                    "import_id":   self.import_id,
                    "source_file": self.source_file,
                    "source_type": "sqlite",
                    "honeypot_name": "honeypot",
                }
                for src, dst in _FIELD_MAP.items():
                    if src in cols and d.get(src) is not None:
                        record[dst] = d[src]

                # Normalise severity
                sev = record.get("severity") or "low"
                record["severity"] = _SEV_MAP.get(str(sev).lower(), "low")

                # Classify attack type if missing
                if not record.get("attack_type"):
                    record["attack_type"] = self._infer_attack_type(record)

                # threat_score from severity
                record["threat_score"] = {"critical": 90, "high": 70, "medium": 40, "low": 10}.get(
                    record.get("severity", "low"), 10
                )

                if d.get("cve_id"):
                    record["threat_score"] = max(record["threat_score"], 85)
                if d.get("is_botnet"):
                    record["threat_score"] = max(record["threat_score"], 75)

                yield record
            batch = cursor.fetchmany(1000)

    def _parse_honeytokens(self, conn) -> Iterator[dict]:
        cursor = conn.execute("SELECT * FROM honeytoken_triggers ORDER BY timestamp")
        for row in cursor.fetchall():
            d = dict(row)
            yield {
                "import_id":      self.import_id,
                "source_file":    self.source_file,
                "source_type":    "sqlite",
                "honeypot_name":  "honeypot",
                "timestamp":      d.get("timestamp", ""),
                "attacker_ip":    d.get("source_ip", ""),
                "service":        d.get("service", ""),
                "country":        d.get("country", ""),
                "city":           d.get("city", ""),
                "attack_type":    "honeytoken_trigger",
                "severity":       "high",
                "event_type":     d.get("token_type", "honeytoken"),
                "payload":        str(d.get("token_value", ""))[:500],
                "commands_executed": d.get("commands", "[]"),
                "threat_score":   80,
            }

    @staticmethod
    def _infer_attack_type(rec: dict) -> str:
        if rec.get("username_attempted"):
            return "brute_force"
        path = (rec.get("request_path") or "").lower()
        if path:
            return "web_scan"
        payload = (rec.get("payload") or "").lower()
        if "wget " in payload or "curl " in payload:
            return "malware_download"
        return "scan"
