"""
IOTlogAnalyze — CSV & JSON Exporters
"""
import csv
import io
import json
import logging
import datetime
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from analysis import attack_analyzer as aa
from database import models as db

logger = logging.getLogger(__name__)


def export_top_ips_csv(import_id: str | None = None, days: int = 0) -> bytes:
    ips = aa.get_top_ips(import_id, days, limit=1000)
    buf = io.StringIO()
    if not ips:
        return b""
    w = csv.DictWriter(buf, fieldnames=list(ips[0].keys()))
    w.writeheader()
    w.writerows(ips)
    return buf.getvalue().encode()


def export_top_credentials_csv(import_id: str | None = None, days: int = 0) -> bytes:
    creds = aa.get_top_credentials(import_id, days, limit=1000)
    buf = io.StringIO()
    if not creds:
        return b""
    w = csv.DictWriter(buf, fieldnames=list(creds[0].keys()))
    w.writeheader()
    w.writerows(creds)
    return buf.getvalue().encode()


def export_ioc_list(import_id: str | None = None, days: int = 0) -> bytes:
    """Export raw IOC list: IPs + their context."""
    ips  = aa.get_top_ips(import_id, days, limit=500)
    lines= [f"# IOTlogAnalyze IOC Export — {datetime.datetime.utcnow().isoformat()}"]
    lines.append("# Format: IP | Country | Events | Botnet | TOR | VPN | Score")
    for ip in ips:
        lines.append(
            f"{ip['attacker_ip']}|{ip.get('country','?')}|{ip.get('events',0)}"
            f"|{'1' if ip.get('is_botnet') else '0'}"
            f"|{'1' if ip.get('is_tor') else '0'}"
            f"|{'1' if ip.get('is_vpn') else '0'}"
            f"|{ip.get('top_score',0)}"
        )
    return "\n".join(lines).encode()


def export_events_csv(import_id: str | None = None, days: int = 0, limit: int = 50000) -> bytes:
    """Full event export as CSV."""
    result = aa.get_recent_events(import_id, days, limit=limit)
    rows   = result["rows"]
    if not rows:
        return b""
    # Select key columns for export
    fields = [
        "timestamp","attacker_ip","attacker_port","dest_port","service","protocol",
        "country","city","asn","isp","attack_type","severity","cve_id","cve_name",
        "username_attempted","password_attempted","is_botnet_cred","botnet_family",
        "vpn_detected","tor_detected","proxy_detected","payload","session_id",
        "source_file","source_server","threat_score",
    ]
    buf = io.StringIO()
    w   = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue().encode()
