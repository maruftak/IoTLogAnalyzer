"""
Base parser interface — all parsers must implement parse().
"""
from abc import ABC, abstractmethod
from typing import Iterator


class BaseParser(ABC):
    """
    Abstract base parser. Yields normalised event dicts one at a time
    so memory stays bounded even for very large files.
    """

    def __init__(self, import_id: str, source_file: str):
        self.import_id   = import_id
        self.source_file = source_file

    @abstractmethod
    def parse(self, path: str) -> Iterator[dict]:
        """Yield normalised event dicts from path."""
        ...

    # ── Helpers shared by all parsers ─────────────────────────────────────
    @staticmethod
    def _clean_ip(ip: str | None) -> str | None:
        if not ip:
            return None
        ip = str(ip).strip()
        # Strip port if embedded (e.g. "1.2.3.4:45000")
        if ":" in ip and not ip.startswith("["):
            parts = ip.rsplit(":", 1)
            if len(parts[1]) <= 5 and parts[1].isdigit():
                ip = parts[0]
        return ip or None

    @staticmethod
    def _safe_int(val) -> int | None:
        try:
            return int(val) if val not in (None, "") else None
        except (ValueError, TypeError):
            return None

    @staticmethod
    def _safe_float(val) -> float | None:
        try:
            return float(val) if val not in (None, "") else None
        except (ValueError, TypeError):
            return None
