"""
CSV parser — handles exported CSV honeypot logs.
Attempts fuzzy column matching to map arbitrary CSV headers to
the unified schema.
"""
import csv
import json
import logging
from typing import Iterator
from .base_parser import BaseParser

logger = logging.getLogger(__name__)

# Fuzzy column aliases → unified schema field
_COL_ALIASES = {
    "attacker_ip":          ["src_ip","source_ip","attacker_ip","ip","remote_ip",
                             "client_ip","src","origin_ip","attacker"],
    "attacker_port":        ["src_port","source_port","attacker_port","remote_port","sport"],
    "dest_port":            ["dst_port","dest_port","destination_port","dport","port",
                             "target_port","service_port"],
    "timestamp":            ["timestamp","time","datetime","date_time","ts","created_at",
                             "event_time","log_time"],
    "service":              ["service","protocol_name","svc","honeypot_service"],
    "protocol":             ["protocol","proto","transport"],
    "country":              ["country","country_name","geo_country","src_country"],
    "city":                 ["city","geo_city","src_city"],
    "asn":                  ["asn","as_number","autonomous_system"],
    "isp":                  ["isp","org","organization","as_org"],
    "username_attempted":   ["username","user","login","username_attempted",
                             "auth_user","login_user"],
    "password_attempted":   ["password","pass","passwd","password_attempted","auth_pass"],
    "attack_type":          ["attack_type","event_type","type","event","category"],
    "severity":             ["severity","threat_level","risk","priority"],
    "cve_id":               ["cve_id","cve","vuln_id","vulnerability"],
    "payload":              ["payload","data","request_body","content"],
    "request_method":       ["method","http_method","request_method","verb"],
    "request_path":         ["path","url","request_path","uri","request_uri"],
    "user_agent":           ["user_agent","ua","http_user_agent","browser"],
    "response_code":        ["response_code","status_code","http_status","status"],
    "latitude":             ["latitude","lat"],
    "longitude":            ["longitude","lon","lng"],
    "session_id":           ["session_id","session","conn_id"],
    "commands_executed":    ["commands","commands_executed","cmds","shell_commands"],
    "botnet_family":        ["botnet_family","botnet","malware_family","family"],
    "scanner_tool":         ["scanner_tool","scanner","tool","scan_tool"],
    "vpn_detected":         ["is_vpn","vpn_detected","vpn","vpn_flag"],
    "tor_detected":         ["is_tor","tor_detected","tor","tor_flag"],
    "proxy_detected":       ["is_proxy","proxy_detected","proxy","proxy_flag"],
}


def _build_col_map(headers: list[str]) -> dict[str, str]:
    """Return {csv_header → unified_field} mapping using fuzzy matching."""
    lower_headers = {h.lower().strip(): h for h in headers}
    mapping = {}
    for unified_field, aliases in _COL_ALIASES.items():
        for alias in aliases:
            if alias in lower_headers:
                mapping[lower_headers[alias]] = unified_field
                break
    return mapping


class CSVParser(BaseParser):

    def parse(self, path: str) -> Iterator[dict]:
        with open(path, "r", errors="replace", newline="") as fh:
            # Sniff delimiter
            try:
                dialect = csv.Sniffer().sniff(fh.read(8192))
                fh.seek(0)
            except csv.Error:
                dialect = csv.excel  # fallback to comma
                fh.seek(0)

            reader  = csv.DictReader(fh, dialect=dialect)
            headers = reader.fieldnames or []
            col_map = _build_col_map(headers)

            if not col_map:
                logger.warning(f"No recognisable columns in CSV: {path}")

            for row in reader:
                record = {
                    "import_id":   self.import_id,
                    "source_file": self.source_file,
                    "source_type": "csv",
                }
                for csv_col, unified in col_map.items():
                    val = row.get(csv_col, "")
                    if val:
                        record[unified] = val

                # Skip rows with no IP
                ip = self._clean_ip(record.get("attacker_ip"))
                if not ip:
                    continue
                record["attacker_ip"]  = ip
                record["attacker_port"]= self._safe_int(record.get("attacker_port"))
                record["dest_port"]    = self._safe_int(record.get("dest_port"))
                record["latitude"]     = self._safe_float(record.get("latitude"))
                record["longitude"]    = self._safe_float(record.get("longitude"))
                record["response_code"]= self._safe_int(record.get("response_code"))
                record["vpn_detected"] = 1 if str(record.get("vpn_detected","")).lower() in ("1","true","yes") else 0
                record["tor_detected"] = 1 if str(record.get("tor_detected","")).lower() in ("1","true","yes") else 0
                record["proxy_detected"]= 1 if str(record.get("proxy_detected","")).lower() in ("1","true","yes") else 0

                if not record.get("timestamp"):
                    record["timestamp"] = ""
                if not record.get("service"):
                    record["service"] = self._infer_service(record.get("dest_port"))

                record["raw_log"] = json.dumps(dict(row))[:2000]
                yield record

    @staticmethod
    def _infer_service(port) -> str:
        port_map = {
            22: "ssh", 23: "telnet", 2323: "telnet", 21: "ftp",
            80: "http", 443: "https", 8080: "http", 554: "rtsp",
            8000: "onvif", 5900: "vnc", 1883: "mqtt", 502: "modbus",
            6379: "redis", 2375: "docker", 7547: "tr069",
            5555: "adb", 37777: "dahua", 34567: "xmeye",
        }
        try:
            return port_map.get(int(port), "unknown")
        except (TypeError, ValueError):
            return "unknown"
