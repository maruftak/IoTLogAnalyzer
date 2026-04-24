"""
IOTlogAnalyze — Configuration
"""
import os

BASE_DIR     = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR     = os.path.join(BASE_DIR, "data")
UPLOAD_DIR   = os.path.join(DATA_DIR, "uploads")
EXPORT_DIR   = os.path.join(DATA_DIR, "exports")
PROCESSED_DIR= os.path.join(DATA_DIR, "processed")
DB_PATH      = os.path.join(DATA_DIR, "analysis.db")

# GeoIP — reuse from the honeyPot project if available
GEOIP_DB_PATH = os.getenv(
    "GEOIP_DB_PATH",
    os.path.join(os.path.dirname(BASE_DIR), "honeyPot", "GeoLite2-City.mmdb"),
)

API_HOST     = os.getenv("API_HOST", "0.0.0.0")
API_PORT     = int(os.getenv("API_PORT", "8000"))
MAX_UPLOAD_MB= int(os.getenv("MAX_UPLOAD_MB", "20000"))  # 20 GB — raise if needed

VERSION      = "1.0.0"
PROJECT_NAME = "IOTlogAnalyze"

# Ensure directories exist
for _d in (DATA_DIR, UPLOAD_DIR, EXPORT_DIR, PROCESSED_DIR):
    os.makedirs(_d, exist_ok=True)

# ── Known IoT botnet credential sets (from honeyPot intelligence) ──────────
BOTNET_CREDS = {
    ("root","root"),("admin","admin"),("root","12345"),("admin","password"),
    ("root","default"),("admin","1234"),("root","xc3511"),("root","vizxv"),
    ("admin","smcadmin"),("root","anko"),("root","7ujMko0vizxv"),("root","5up"),
    ("root","zlxx."),("tech","tech"),("user","user"),("support","support"),
    ("root","toor"),("admin","1111"),("pi","raspberry"),("admin",""),
    ("admin","12345"),("guest","guest"),("admin","admin123"),("root","admin"),
    ("ubnt","ubnt"),("vagrant","vagrant"),("root","hi3518"),("root","xmhdipc"),
    ("root","juantech"),("root","realtek"),("root","vizxv"),("root","000000"),
    ("root","jvbzd"),("root","ikwb"),("root","dreambox"),("root","klv1234"),
    ("root","Zte521"),("666666","666666"),("888888","888888"),
    ("supervisor","supervisor"),("Administrator","admin"),
    ("admin","hikvision"),("admin","888888"),("root","888888"),
    ("admin","123456"),("root","54321"),("admin","54321"),
    ("hikvision","12345"),("root","hi3520"),("root","hik12345"),
    ("root",""),
}

# ── CVE detection patterns (service → pattern → metadata) ──────────────────
CVE_PATTERNS = {
    "CVE-2017-7921": {
        "name":     "Hikvision Auth Bypass",
        "severity": "critical",
        "service":  "http",
        "pattern":  r"/ISAPI/Security/userCheck|/ISAPI/Security/users|/doc/page/login\.asp",
    },
    "CVE-2021-36260": {
        "name":     "Hikvision Command Injection",
        "severity": "critical",
        "service":  "http",
        "pattern":  r"/SDK/webLanguage|/codebase/version\.xml|/doc/xml/version\.xml",
    },
    "CVE-2021-35394": {
        "name":     "Realtek SDK RCE",
        "severity": "critical",
        "service":  "http",
        "pattern":  r"/boaform/admin/formLogin|/goform/formLogin",
    },
    "CVE-2022-22965": {
        "name":     "Spring4Shell RCE",
        "severity": "critical",
        "service":  "http",
        "pattern":  r"class\.module\.classLoader|/actuator/",
    },
    "CVE-2021-44228": {
        "name":     "Log4Shell JNDI Injection",
        "severity": "critical",
        "service":  "http",
        "pattern":  r"\$\{jndi:",
    },
    "CVE-2014-6271": {
        "name":     "Shellshock Bash RCE",
        "severity": "critical",
        "service":  "http",
        "pattern":  r"\(\)\s*\{",
    },
    "CVE-2018-10562": {
        "name":     "Dasan GPON RCE",
        "severity": "critical",
        "service":  "http",
        "pattern":  r"/GponForm/diag_Form|/diag\.html",
    },
    "CVE-2023-1389": {
        "name":     "TP-Link Archer AX21 RCE",
        "severity": "critical",
        "service":  "http",
        "pattern":  r"/cgi-bin/luci/;stok=/locale",
    },
    "CVE-2023-44487": {
        "name":     "HTTP/2 Rapid Reset DDoS",
        "severity": "high",
        "service":  "http",
        "pattern":  r"PRI \* HTTP/2\.0",
    },
    "REDIS-RCE": {
        "name":     "Redis CONFIG SET RCE",
        "severity": "critical",
        "service":  "redis",
        "pattern":  r"CONFIG\s+SET\s+(dir|dbfilename)",
    },
    "DOCKER-ESCAPE": {
        "name":     "Docker API Container Escape",
        "severity": "critical",
        "service":  "docker",
        "pattern":  r"/containers/|/exec/|/images/create",
    },
}

# ── IoT service definitions ─────────────────────────────────────────────────
IOT_SERVICES = {
    "telnet":   {"port": 23,   "risk": "critical", "label": "Telnet"},
    "ssh":      {"port": 22,   "risk": "high",     "label": "SSH"},
    "rtsp":     {"port": 554,  "risk": "high",     "label": "RTSP (IP Camera)"},
    "onvif":    {"port": 8000, "risk": "high",     "label": "ONVIF Camera Mgmt"},
    "mqtt":     {"port": 1883, "risk": "high",     "label": "MQTT Broker"},
    "modbus":   {"port": 502,  "risk": "critical", "label": "Modbus TCP (ICS)"},
    "coap":     {"port": 5683, "risk": "medium",   "label": "CoAP (IoT)"},
    "tr069":    {"port": 7547, "risk": "critical", "label": "TR-069 CPE Mgmt"},
    "adb":      {"port": 5555, "risk": "critical", "label": "Android Debug Bridge"},
    "vnc":      {"port": 5900, "risk": "high",     "label": "VNC Remote Desktop"},
    "ftp":      {"port": 21,   "risk": "high",     "label": "FTP"},
    "tftp":     {"port": 69,   "risk": "critical", "label": "TFTP (firmware)"},
    "redis":    {"port": 6379, "risk": "critical", "label": "Redis"},
    "docker":   {"port": 2375, "risk": "critical", "label": "Docker API"},
    "dahua":    {"port": 37777,"risk": "critical", "label": "Dahua DVR Protocol"},
    "xmeye":    {"port": 34567,"risk": "critical", "label": "XMEye/CamHi"},
    "hik_sdk":  {"port": 8200, "risk": "critical", "label": "Hikvision iVMS SDK"},
    "dvr_web":  {"port": 9527, "risk": "critical", "label": "XiongMai DVR Web"},
}
