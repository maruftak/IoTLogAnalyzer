"""
Generic JSON parser — handles both JSONL and JSON array formats
when the structure doesn't match Cowrie or native honeyPot format.
Also handles the native honeyPot JSON export format.
"""
import json
import logging
from typing import Iterator
from .base_parser import BaseParser
from .csv_parser import _build_col_map   # reuse fuzzy column matching

logger = logging.getLogger(__name__)


class JSONParser(BaseParser):
    """Parse generic JSON / honeyPot export JSON."""

    def __init__(self, import_id: str, source_file: str, is_honeypot_export: bool = False):
        super().__init__(import_id, source_file)
        self.is_honeypot_export = is_honeypot_export

    def parse(self, path: str) -> Iterator[dict]:
        with open(path, "r", errors="replace") as fh:
            first = fh.read(1).strip()
            fh.seek(0)

            if first == "[":
                # JSON array
                try:
                    data = json.load(fh)
                    if isinstance(data, list):
                        for obj in data:
                            yield from self._process(obj)
                    elif isinstance(data, dict):
                        # honeyPot export: {"attacks": [...], "generated_at": ...}
                        yield from self._process(data)
                except Exception as e:
                    logger.error(f"JSON array parse error: {e}")
                return

            # JSONL
            for lineno, line in enumerate(fh, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    yield from self._process(obj)
                except json.JSONDecodeError:
                    logger.debug(f"Skipping malformed JSONL line {lineno}")

    def _process(self, obj: dict) -> Iterator[dict]:
        # honeyPot bulk export: {"attacks": [...]}
        if "attacks" in obj and isinstance(obj["attacks"], list):
            for ev in obj["attacks"]:
                yield from self._map_record(ev)
            return

        # Single attack record
        if isinstance(obj, dict):
            yield from self._map_record(obj)

    def _map_record(self, ev: dict) -> Iterator[dict]:
        if not isinstance(ev, dict):
            return

        # Build fuzzy column map from keys
        col_map = _build_col_map(list(ev.keys()))

        record = {
            "import_id":   self.import_id,
            "source_file": self.source_file,
            "source_type": "honeypot_json" if self.is_honeypot_export else "generic_json",
        }

        for json_key, unified in col_map.items():
            val = ev.get(json_key)
            if val is not None and val != "":
                record[unified] = val

        # Direct field names that exactly match schema
        for field in (
            "timestamp","attacker_ip","service","protocol","country","city",
            "attack_type","severity","cve_id","cve_name","payload",
            "username_attempted","password_attempted","session_id",
        ):
            if field in ev and field not in record:
                record[field] = ev[field]

        ip = self._clean_ip(record.get("attacker_ip") or ev.get("source_ip") or ev.get("src_ip"))
        if not ip:
            return
        record["attacker_ip"]  = ip
        record["attacker_port"]= self._safe_int(record.get("attacker_port"))
        record["dest_port"]    = self._safe_int(record.get("dest_port"))
        record["raw_log"]      = json.dumps(ev)[:2000]
        yield record
