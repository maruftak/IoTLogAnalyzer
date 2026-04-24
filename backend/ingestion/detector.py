"""
IOTlogAnalyze — File Format Auto-Detector

Detects file type before parsing so the right parser is selected.
Supports: SQLite DB, Cowrie JSON, generic JSON, CSV, Nginx/Apache logs,
          syslog/text logs, and the native honeyPot export format.
"""
import os
import json
import csv
import re
import struct
import logging
from enum import Enum
from typing import BinaryIO

logger = logging.getLogger(__name__)


class FileType(str, Enum):
    SQLITE          = "sqlite"
    COWRIE_JSON     = "cowrie_json"
    HONEYPOT_JSON   = "honeypot_json"     # native honeyPot export
    GENERIC_JSON    = "generic_json"
    CSV             = "csv"
    NGINX_LOG       = "nginx_log"
    APACHE_LOG      = "apache_log"
    SYSLOG          = "syslog"
    COWRIE_TEXT     = "cowrie_text"
    UNKNOWN         = "unknown"


# ── SQLite magic bytes ────────────────────────────────────────────────────────
_SQLITE_MAGIC = b"SQLite format 3\x00"

# ── Cowrie JSON event types ───────────────────────────────────────────────────
_COWRIE_EVENT_TYPES = {
    "cowrie.login.failed",
    "cowrie.login.success",
    "cowrie.command.input",
    "cowrie.session.connect",
    "cowrie.session.closed",
    "cowrie.direct-tcpip.request",
    "cowrie.client.version",
    "cowrie.download.success",
    "cowrie.download.failed",
}

# ── Nginx combined log pattern ────────────────────────────────────────────────
_NGINX_RE  = re.compile(
    r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3} - .+ \[.+\] "[A-Z]+ .+ HTTP/\d'
)
# ── Apache common/combined log ────────────────────────────────────────────────
_APACHE_RE = re.compile(
    r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3} .+ .+ \[.+\] ".+'
)
# ── Syslog (RFC 3164 / 5424) ─────────────────────────────────────────────────
_SYSLOG_RE = re.compile(
    r'^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d+ \d{2}:\d{2}:\d{2}'
    r'|^<\d+>'
    r'|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}.*sshd|telnet|ftp'
)
# ── Cowrie text log ───────────────────────────────────────────────────────────
_COWRIE_TEXT_RE = re.compile(
    r'HoneyPotSSHTransport|CowrieSSH|cowrie\]|New connection:|login attempt'
)


def detect(path: str) -> FileType:
    """
    Detect the file type of a honeypot log file.
    Returns a FileType enum value.
    """
    if not os.path.exists(path):
        raise FileNotFoundError(f"File not found: {path}")

    # ── 1. Binary magic bytes check ──────────────────────────────────────────
    with open(path, "rb") as fh:
        header = fh.read(256)

    if header[:16] == _SQLITE_MAGIC:
        return FileType.SQLITE

    # ── 2. JSON detection ────────────────────────────────────────────────────
    ext = os.path.splitext(path)[1].lower()
    if ext in (".json", ".jsonl", ".ndjson") or _looks_like_json(header):
        return _detect_json_subtype(path)

    # ── 3. CSV detection ─────────────────────────────────────────────────────
    if ext == ".csv" or _looks_like_csv(header):
        return FileType.CSV

    # ── 4. Text log detection ────────────────────────────────────────────────
    return _detect_text_subtype(path)


def _looks_like_json(header: bytes) -> bool:
    try:
        stripped = header.lstrip()
        return stripped[:1] in (b"[", b"{")
    except Exception:
        return False


def _looks_like_csv(header: bytes) -> bool:
    try:
        sample = header.decode("utf-8", errors="replace")
        line   = sample.split("\n")[0]
        commas = line.count(",")
        return commas >= 3
    except Exception:
        return False


def _detect_json_subtype(path: str) -> FileType:
    """Read first few records of a JSON file and check event type fields."""
    try:
        with open(path, "r", errors="replace") as fh:
            # Handle newline-delimited JSON (JSONL)
            first_line = fh.readline().strip()
            if first_line.startswith("{"):
                # JSONL or single-object file
                try:
                    obj = json.loads(first_line)
                except json.JSONDecodeError:
                    # Try reading full file as JSON array
                    fh.seek(0)
                    try:
                        data = json.load(fh)
                        if isinstance(data, list) and data:
                            obj = data[0]
                        else:
                            obj = data
                    except Exception:
                        return FileType.UNKNOWN
            elif first_line.startswith("["):
                fh.seek(0)
                try:
                    data = json.load(fh)
                    obj  = data[0] if data else {}
                except Exception:
                    return FileType.UNKNOWN
            else:
                return FileType.UNKNOWN

        # Check for Cowrie eventid
        if obj.get("eventid") in _COWRIE_EVENT_TYPES or "cowrie." in str(obj.get("eventid", "")):
            return FileType.COWRIE_JSON

        # Check for native honeyPot export (has source_ip + service + threat_level)
        if all(k in obj for k in ("source_ip", "service", "threat_level")):
            return FileType.HONEYPOT_JSON

        # Check for attacks array export
        if "attacks" in obj and isinstance(obj.get("attacks"), list):
            return FileType.HONEYPOT_JSON

        return FileType.GENERIC_JSON

    except Exception as e:
        logger.warning(f"JSON subtype detection error: {e}")
        return FileType.GENERIC_JSON


def _detect_text_subtype(path: str) -> FileType:
    """Sample text lines to determine log format."""
    try:
        lines = []
        with open(path, "r", errors="replace") as fh:
            for _ in range(50):
                line = fh.readline()
                if not line:
                    break
                lines.append(line.strip())

        for line in lines:
            if not line:
                continue
            if _NGINX_RE.match(line):
                return FileType.NGINX_LOG
            if _APACHE_RE.match(line):
                return FileType.APACHE_LOG
            if _COWRIE_TEXT_RE.search(line):
                return FileType.COWRIE_TEXT
            if _SYSLOG_RE.match(line):
                return FileType.SYSLOG

        return FileType.UNKNOWN

    except Exception as e:
        logger.warning(f"Text subtype detection error: {e}")
        return FileType.UNKNOWN


def describe(path: str) -> dict:
    """Return a human-readable description of a detected file."""
    ft   = detect(path)
    size = os.path.getsize(path)
    return {
        "path":      path,
        "filename":  os.path.basename(path),
        "file_type": ft.value,
        "size_bytes": size,
        "size_mb":   round(size / 1_048_576, 2),
    }
