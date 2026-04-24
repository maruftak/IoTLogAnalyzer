"""
Nginx / Apache combined log parser.
Parses standard Combined Log Format lines and maps them to the unified schema.
"""
import re
import json
import logging
from typing import Iterator
from .base_parser import BaseParser

logger = logging.getLogger(__name__)

# Nginx combined log format:
# 1.2.3.4 - user [10/Oct/2024:13:55:36 -0700] "GET /path HTTP/1.1" 200 1234 "ref" "UA"
_COMBINED_RE = re.compile(
    r'(?P<ip>\S+)\s+'           # client IP
    r'\S+\s+'                   # ident
    r'\S+\s+'                   # auth user
    r'\[(?P<ts>[^\]]+)\]\s+'    # [timestamp]
    r'"(?P<req>[^"]*?)"\s+'     # "METHOD /path HTTP/ver"
    r'(?P<status>\d{3})\s+'     # status code
    r'(?P<size>\S+)'            # bytes
    r'(?:\s+"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)")?'  # optional referrer + UA
)

# Month mapping for Apache/Nginx date format
_MONTHS = {
    "Jan":"01","Feb":"02","Mar":"03","Apr":"04","May":"05","Jun":"06",
    "Jul":"07","Aug":"08","Sep":"09","Oct":"10","Nov":"11","Dec":"12"
}


def _parse_ts(raw: str) -> str:
    """Convert '10/Oct/2024:13:55:36 -0700' → '2024-10-10T13:55:36'."""
    try:
        parts = raw.split(":")
        dmy   = parts[0].split("/")
        day   = dmy[0].zfill(2)
        mon   = _MONTHS.get(dmy[1], "01")
        yr    = dmy[2]
        time_ = ":".join(parts[1:4])
        return f"{yr}-{mon}-{day}T{time_}"
    except Exception:
        return raw


_ATTACK_PATH_RE = re.compile(
    r"(?i)(\.php|\.asp|\.cgi|/admin|/wp-|/login|/shell|/cmd|"
    r"/exec|/passwd|/etc/|/proc/|\.env|\.git|/api/|"
    r"union\s+select|select\s+\*|<script|javascript:|"
    r"base64|wget|curl|\.\./|%2e%2e|%00)"
)


def _classify_request(method: str, path: str, status: int) -> tuple[str, str]:
    """Return (attack_type, severity) for a web request."""
    p = path.lower()
    if re.search(r"union.+select|select.+from|--\s", p, re.I):
        return "sql_injection_probe", "high"
    if re.search(r"<script|javascript:|onerror=|onload=", p, re.I):
        return "xss_probe", "medium"
    if re.search(r"\.\./|\.\./\.\./|%2e%2e", p):
        return "path_traversal", "high"
    if re.search(r"wget |curl |tftp |/bin/sh|/bin/bash|\$\{jndi:", p):
        return "rce_probe", "critical"
    if re.search(r"/admin|/wp-admin|/phpmyadmin|/manager/html", p):
        return "admin_probe", "medium"
    if re.search(r"\.env|\.git|/etc/passwd|\.aws", p):
        return "secret_file_probe", "high"
    if status in (404, 403) and len(path) > 10:
        return "web_scan", "low"
    return "web_request", "low"


class NginxParser(BaseParser):

    def parse(self, path: str) -> Iterator[dict]:
        with open(path, "r", errors="replace") as fh:
            for lineno, line in enumerate(fh, 1):
                line = line.strip()
                if not line:
                    continue
                m = _COMBINED_RE.match(line)
                if not m:
                    logger.debug(f"Line {lineno} does not match combined log format")
                    continue

                ip      = self._clean_ip(m.group("ip"))
                if not ip or ip in ("-", "127.0.0.1"):
                    continue

                req     = m.group("req") or ""
                parts   = req.split(" ")
                method  = parts[0] if parts else "GET"
                path_   = parts[1] if len(parts) > 1 else "/"
                status  = self._safe_int(m.group("status")) or 0

                attack_type, severity = _classify_request(method, path_, status)

                yield {
                    "import_id":      self.import_id,
                    "source_file":    self.source_file,
                    "source_type":    "nginx_log",
                    "honeypot_name":  "nginx",
                    "timestamp":      _parse_ts(m.group("ts")),
                    "attacker_ip":    ip,
                    "dest_port":      80,
                    "protocol":       "tcp",
                    "service":        "http",
                    "request_method": method,
                    "request_path":   path_[:500],
                    "user_agent":     (m.group("ua") or "")[:300],
                    "referrer":       (m.group("ref") or "")[:300],
                    "response_code":  status,
                    "attack_type":    attack_type,
                    "severity":       severity,
                    "raw_log":        line[:2000],
                }
