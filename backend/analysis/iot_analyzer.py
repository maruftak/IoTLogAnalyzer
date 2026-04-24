"""
IOTlogAnalyze — IoT Product Security Intelligence Engine

Analyses honeypot telemetry through the lens of:
"What does this mean for building secure IoT devices?"

Produces:
- Most targeted IoT services and why they matter
- Default credential risk assessment
- Protocol vulnerability ranking
- Firmware architecture targeting (Mirai payloads)
- Hardening recommendations graded by evidence strength
"""
import json
import logging
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from database import models as db
from analysis.attack_analyzer import _build_where, _cached

logger = logging.getLogger(__name__)

# ── IoT service risk metadata ─────────────────────────────────────────────────
_IOT_RISK = {
    "telnet":  {"label": "Telnet",          "risk": "critical", "reason": "Cleartext, Mirai primary vector"},
    "ssh":     {"label": "SSH",             "risk": "high",     "reason": "Brute-forced constantly"},
    "rtsp":    {"label": "RTSP Camera",     "risk": "high",     "reason": "Unauthenticated streams common"},
    "onvif":   {"label": "ONVIF Mgmt",      "risk": "high",     "reason": "Default credentials widespread"},
    "mqtt":    {"label": "MQTT Broker",     "risk": "high",     "reason": "Often no auth, topic hijacking"},
    "modbus":  {"label": "Modbus TCP",      "risk": "critical", "reason": "ICS protocol, no auth by design"},
    "coap":    {"label": "CoAP",            "risk": "medium",   "reason": "Amplification DDoS risk"},
    "tr069":   {"label": "TR-069 (CWMP)",   "risk": "critical", "reason": "ISP backdoor, Mirai Aidra target"},
    "adb":     {"label": "Android Debug Bridge","risk":"critical","reason":"Full device control, Fbot target"},
    "vnc":     {"label": "VNC",             "risk": "high",     "reason": "Remote desktop, brute-forced"},
    "ftp":     {"label": "FTP",             "risk": "high",     "reason": "Cleartext credentials"},
    "tftp":    {"label": "TFTP",            "risk": "critical", "reason": "Firmware delivery, no auth"},
    "redis":   {"label": "Redis",           "risk": "critical", "reason": "CONFIG SET RCE without auth"},
    "docker":  {"label": "Docker API",      "risk": "critical", "reason": "Container escape trivially"},
    "dahua":   {"label": "Dahua DVR",       "risk": "critical", "reason": "Proprietary protocol, default creds"},
    "xmeye":   {"label": "XMEye/CamHi",    "risk": "critical", "reason": "Millions on Shodan, no auth"},
    "hik_sdk": {"label": "Hikvision iVMS",  "risk": "critical", "reason": "Multiple critical CVEs"},
    "http":    {"label": "HTTP Web Panel",  "risk": "high",     "reason": "Admin panel brute force"},
    "https":   {"label": "HTTPS Web Panel", "risk": "medium",   "reason": "TLS helps but auth still weak"},
}

# ── Architecture attack implications ─────────────────────────────────────────
_ARCH_MEANING = {
    "mips":    "32-bit big-endian MIPS (routers, older cameras — Mirai primary)",
    "mipsel":  "32-bit little-endian MIPS (TP-Link, Netgear, Linksys)",
    "arm":     "32-bit ARM (Raspberry Pi class, many IP cameras)",
    "armv7":   "ARMv7 (modern mid-range IoT, Android NVRs)",
    "aarch64": "64-bit ARM (modern devices — Mozi, newer botnets)",
    "x86":     "x86 32-bit (legacy embedded systems)",
    "i686":    "i686 (older x86 embedded)",
    "sh4":     "SuperH SH4 (Hitachi — older Japanese devices)",
    "ppc":     "PowerPC (legacy network equipment)",
    "m68k":    "Motorola 68k (very legacy)",
}


def get_iot_stats(import_id: str | None = None, days: int = 0) -> dict:
    """Top-level IoT intelligence summary."""
    where, params = _build_where(import_id, days)
    def _fetch():
        # Service hit counts for IoT-relevant services
        svc_rows = db.query(f"""
            SELECT
                LOWER(service)             AS service,
                COUNT(*)                   AS events,
                COUNT(DISTINCT attacker_ip) AS unique_ips,
                SUM(is_botnet_cred)         AS botnet_events,
                SUM(CASE WHEN username_attempted IS NOT NULL THEN 1 ELSE 0 END) AS cred_attempts
            FROM events {where}
            GROUP BY LOWER(service)
            ORDER BY events DESC
        """, tuple(params))

        # Default credential attempts
        default_cred_row = db.query_one(f"""
            SELECT COUNT(*) AS cnt
            FROM events {where}
            AND is_botnet_cred = 1
        """, tuple(params))

        # Architecture targeting from malware downloads
        arch_rows = db.query(f"""
            SELECT architecture, COUNT(*) AS cnt
            FROM events {where}
            AND architecture IS NOT NULL AND architecture != ''
            GROUP BY architecture ORDER BY cnt DESC
        """, tuple(params))

        # Mirai-style telnet behaviour
        telnet_row = db.query_one(f"""
            SELECT COUNT(*) AS cnt, COUNT(DISTINCT attacker_ip) AS ips
            FROM events {where}
            AND LOWER(service) IN ('telnet') AND is_botnet_cred = 1
        """, tuple(params))

        # CVEs targeting IoT
        cve_rows = db.query(f"""
            SELECT cve_id, cve_name, service, COUNT(*) AS events, MAX(severity) AS sev
            FROM events {where}
            AND cve_id IS NOT NULL
            AND LOWER(service) IN ('http','https','rtsp','onvif','hik_sdk','dahua','xmeye')
            GROUP BY cve_id ORDER BY events DESC LIMIT 20
        """, tuple(params))

        return {
            "service_hits":      svc_rows,
            "default_cred_count":default_cred_row["cnt"] if default_cred_row else 0,
            "arch_targets":      arch_rows,
            "mirai_telnet":      telnet_row or {"cnt": 0, "ips": 0},
            "iot_cves":          cve_rows,
        }
    return _cached(f"iot:{import_id}:{days}", _fetch)


def get_security_recommendations(import_id: str | None = None, days: int = 0) -> list:
    """
    Generate evidence-backed IoT security hardening recommendations.
    Each recommendation is graded: critical / high / medium / low
    and linked to the specific attack data that justifies it.
    """
    stats = get_iot_stats(import_id, days)
    recs  = []

    svc_map = {r["service"]: r for r in stats["service_hits"]}

    # ── Telnet ────────────────────────────────────────────────────────────────
    telnet_events = svc_map.get("telnet", {}).get("events", 0)
    if telnet_events > 0:
        recs.append({
            "id":         "REC-001",
            "category":   "network",
            "severity":   "critical",
            "title":      "Disable Telnet permanently — replace with SSH",
            "description": (
                "Telnet transmits credentials in cleartext and is the primary "
                "vector for Mirai-style IoT botnets. Every connected device "
                "with Telnet enabled is trivially compromised. "
                "Remove Telnet from firmware entirely; do not leave it disabled-by-default."
            ),
            "evidence": {
                "telnet_attacks": telnet_events,
                "botnet_creds":   svc_map.get("telnet",{}).get("botnet_events", 0),
            },
            "fix": "Remove busybox telnetd from firmware. Use dropbear SSH with key-only auth.",
        })

    # ── Default credentials ───────────────────────────────────────────────────
    if stats["default_cred_count"] > 0:
        recs.append({
            "id":         "REC-002",
            "category":   "authentication",
            "severity":   "critical",
            "title":      "Enforce unique per-device credentials at manufacturing",
            "description": (
                "Attackers systematically try known IoT default credential pairs "
                "(admin/admin, root/12345, etc.). Devices shipped with shared defaults "
                "are compromised at industrial scale. "
                "Each device must have a unique, hardware-bound password printed on the label."
            ),
            "evidence": {"default_cred_attempts": stats["default_cred_count"]},
            "fix": (
                "Generate cryptographically random passwords per-unit at factory. "
                "Hash with bcrypt/argon2. Enforce first-boot password change."
            ),
        })

    # ── MQTT ─────────────────────────────────────────────────────────────────
    mqtt_events = svc_map.get("mqtt", {}).get("events", 0)
    if mqtt_events > 0:
        recs.append({
            "id":         "REC-003",
            "category":   "protocol",
            "severity":   "high",
            "title":      "Enable MQTT authentication and TLS",
            "description": (
                "MQTT brokers without authentication allow any attacker to subscribe "
                "to all topics or publish malicious commands to every device on the broker. "
                "This is used for lateral movement and command-and-control in IoT botnets."
            ),
            "evidence": {"mqtt_attacks": mqtt_events},
            "fix": (
                "Configure Mosquitto/EMQ with username/password + TLS 1.2+. "
                "Implement per-topic ACLs. Never expose MQTT on port 1883 without auth."
            ),
        })

    # ── Modbus (ICS) ──────────────────────────────────────────────────────────
    modbus_events = svc_map.get("modbus", {}).get("events", 0)
    if modbus_events > 0:
        recs.append({
            "id":         "REC-004",
            "category":   "protocol",
            "severity":   "critical",
            "title":      "Never expose Modbus TCP to internet — isolate OT network",
            "description": (
                "Modbus TCP has no authentication by design. Any attacker reaching "
                "port 502 can read sensor values, write register values, or command "
                "actuators. Internet exposure of industrial control systems is a "
                "critical infrastructure risk."
            ),
            "evidence": {"modbus_attacks": modbus_events},
            "fix": (
                "Air-gap OT networks. Use industrial firewalls (Claroty/Nozomi). "
                "Implement Modbus TCP/Security (DNP3 Secure Auth) for new designs."
            ),
        })

    # ── SSH hardening ─────────────────────────────────────────────────────────
    ssh_events = svc_map.get("ssh", {}).get("events", 0)
    if ssh_events > 0:
        recs.append({
            "id":         "REC-005",
            "category":   "authentication",
            "severity":   "high",
            "title":      "Disable SSH password auth — use key-only or disable SSH entirely",
            "description": (
                "SSH is brute-forced continuously. Password-based SSH authentication "
                "should be disabled in production IoT firmware. "
                "If remote access is needed, use public-key authentication only."
            ),
            "evidence": {"ssh_attacks": ssh_events, "cred_attempts": svc_map.get("ssh",{}).get("cred_attempts", 0)},
            "fix": (
                "Set PasswordAuthentication no in sshd_config. "
                "Restrict SSH to management VLAN only. Consider removing SSH from "
                "production firmware and using signed firmware updates instead."
            ),
        })

    # ── Unauthenticated services ──────────────────────────────────────────────
    for svc, label in [("rtsp","RTSP"),("onvif","ONVIF"),("redis","Redis"),("docker","Docker API")]:
        ev = svc_map.get(svc, {}).get("events", 0)
        if ev > 0:
            recs.append({
                "id":         f"REC-SVC-{svc.upper()}",
                "category":   "network",
                "severity":   _IOT_RISK.get(svc, {}).get("risk", "high"),
                "title":      f"Secure {label} — currently a high-value attack target",
                "description": _IOT_RISK.get(svc, {}).get("reason", ""),
                "evidence":   {f"{svc}_attacks": ev},
                "fix":        f"Enable authentication for {label}. Bind to internal interfaces only.",
            })

    # ── Architecture diversity (Mirai multi-arch payloads) ────────────────────
    if stats["arch_targets"]:
        arches = [r["architecture"] for r in stats["arch_targets"][:5]]
        recs.append({
            "id":         "REC-006",
            "category":   "firmware",
            "severity":   "high",
            "title":      "Enable stack canaries, ASLR, and NX bit — attackers target multiple architectures",
            "description": (
                f"Malware payloads observed for architectures: {', '.join(arches)}. "
                "Attackers maintain multi-architecture build farms. "
                "Binary hardening significantly raises exploitation cost."
            ),
            "evidence":   {"targeted_architectures": stats["arch_targets"]},
            "fix": (
                "Compile with -fstack-protector-strong -D_FORTIFY_SOURCE=2. "
                "Enable ASLR in kernel config (CONFIG_RANDOMIZE_BASE=y). "
                "Use NX/XD bits. Sign firmware with RSA-4096 or ECDSA P-384."
            ),
        })

    # ── CVE-specific recommendations ─────────────────────────────────────────
    for cve in stats["iot_cves"][:3]:
        recs.append({
            "id":         f"REC-CVE-{cve['cve_id']}",
            "category":   "vulnerability",
            "severity":   cve.get("sev","high"),
            "title":      f"Patch {cve['cve_id']}: {cve.get('cve_name','')}",
            "description": (
                f"Active exploitation of {cve['cve_id']} detected {cve['events']} times "
                f"from {cve.get('unique_ips',0)} unique IPs in your dataset."
            ),
            "evidence":   {"cve_id": cve["cve_id"], "events": cve["events"]},
            "fix": f"Apply vendor patch for {cve['cve_id']}. Implement WAF rule as interim mitigation.",
        })

    # ── Rate limiting recommendation ──────────────────────────────────────────
    recs.append({
        "id":         "REC-007",
        "category":   "network",
        "severity":   "medium",
        "title":      "Implement login rate limiting and account lockout on all services",
        "description": (
            "Brute force attacks are the most common observed pattern. "
            "Without rate limiting, every service with credentials is susceptible. "
            "This applies to HTTP admin panels, SSH, Telnet, FTP, VNC, and RTSP."
        ),
        "evidence":   {},
        "fix": (
            "Implement exponential backoff (5 attempts → 30s lockout → 10m → 1h). "
            "Log all failures. Alert on > 10 failures per IP per minute."
        ),
    })

    recs.append({
        "id":         "REC-008",
        "category":   "firmware",
        "severity":   "high",
        "title":      "Implement secure-by-default network posture",
        "description": (
            "Analysis shows attackers scan for any open port within minutes of device exposure. "
            "IoT devices must ship with only the minimum required services enabled. "
            "All non-essential ports must be closed by default."
        ),
        "evidence":   {},
        "fix": (
            "Audit every service in firmware. Disable: telnet, FTP, TFTP, TR-069, ADB. "
            "Restrict RTSP/ONVIF to LAN by default. "
            "Use iptables default-deny with explicit allowlist."
        ),
    })

    return sorted(recs, key=lambda r: {"critical":0,"high":1,"medium":2,"low":3}.get(r["severity"],9))


def get_architecture_risk(import_id: str | None = None, days: int = 0) -> list:
    """Return architecture targeting stats with meaning."""
    where, params = _build_where(import_id, days)
    rows = db.query(f"""
        SELECT architecture, COUNT(*) AS cnt
        FROM events {where}
        AND architecture IS NOT NULL AND architecture != ''
        GROUP BY architecture ORDER BY cnt DESC
    """, tuple(params))
    for r in rows:
        r["meaning"] = _ARCH_MEANING.get(r["architecture"], "Unknown embedded architecture")
    return rows


def get_protocol_risk_matrix(import_id: str | None = None, days: int = 0) -> list:
    """Return per-protocol risk assessment with observed attack volume."""
    where, params = _build_where(import_id, days)
    svc_rows = db.query(f"""
        SELECT LOWER(service) AS service, COUNT(*) AS events,
               COUNT(DISTINCT attacker_ip) AS unique_ips
        FROM events {where}
        GROUP BY LOWER(service)
    """, tuple(params))

    result = []
    for r in svc_rows:
        svc  = r["service"]
        risk = _IOT_RISK.get(svc)
        if risk:
            result.append({
                "service":    svc,
                "label":      risk["label"],
                "risk_level": risk["risk"],
                "reason":     risk["reason"],
                "events":     r["events"],
                "unique_ips": r["unique_ips"],
            })

    return sorted(result, key=lambda x: {"critical":0,"high":1,"medium":2,"low":3}.get(x["risk_level"],9))
