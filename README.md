# IOTlogAnalyze

**IoT Honeypot Log Analysis Platform** — Ingest, analyze, and visualize honeypot logs to surface attacker behavior, IoT-specific threats, and coordinated campaigns.

---

## Features

- **Multi-format ingestion** — SQLite `.db`, JSON / JSONL / NDJSON, CSV, Nginx access logs, Cowrie SSH honeypot logs
- **Flexible import** — HTTP upload, direct local path (ideal for multi-GB files), or recursive folder scan
- **Geo & ASN intelligence** — Country breakdown and map using MaxMind GeoLite2
- **Attacker analytics** — Top IPs, usernames, passwords, credential pairs, timeline heatmaps
- **IoT service detection** — Telnet, SSH, MQTT, Modbus, RTSP, TR-069, ADB, Dahua, Hikvision, and more
- **CVE pattern matching** — Detects Log4Shell, Spring4Shell, Shellshock, Hikvision auth bypass, Realtek SDK RCE, and others
- **Botnet credential detection** — Matches against known IoT botnet credential sets (Mirai variants, etc.)
- **Campaign & threat intel** — Assigns campaign IDs, identifies repeat offenders and coordinated attacks
- **Malware campaign tracking** — Surfaces payload/download patterns across sessions
- **Reports & exports** — Executive PDF, IoC PDF, events CSV, top-IPs CSV, credentials CSV, plain-text IoC list
- **Analysis cache** — In-memory + SQLite cache for fast repeated queries, auto-invalidated on new ingestion

---

## Tech Stack

| Layer    | Technology                          |
|----------|-------------------------------------|
| Backend  | Python 3.10+, FastAPI, Uvicorn      |
| Database | SQLite (via `data/analysis.db`)     |
| GeoIP    | MaxMind GeoLite2-City (`.mmdb`)     |
| Reports  | ReportLab (PDF), pandas (CSV)       |
| Frontend | Single-page HTML/JS (`frontend/`)   |

---

## Quick Start

```bash
# Clone the repo
git clone https://github.com/maruftak/IoTLogAnalyzer.git
cd IoTLogAnalyzer

# Start (creates venv and installs dependencies automatically)
chmod +x start.sh
./start.sh
```

Then open:
- **Dashboard** → http://localhost:8000
- **API Docs** → http://localhost:8000/api/docs

---

## Manual Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

cd backend
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

---

## GeoIP Setup (optional)

Download the free **GeoLite2-City.mmdb** from [MaxMind](https://www.maxmind.com) and set the path:

```bash
export GEOIP_DB_PATH=/path/to/GeoLite2-City.mmdb
```

Country/map analytics will be unavailable without it; all other features work normally.

---

## Importing Logs

| Method      | How to use                                                      |
|-------------|-----------------------------------------------------------------|
| Upload      | `POST /api/upload` — stream any file via HTTP                   |
| Local path  | `POST /api/import-path` — reference a file already on the host |
| Folder scan | `POST /api/import-folder` — recursively queues all log files   |

Supported extensions: `.db`, `.json`, `.jsonl`, `.ndjson`, `.csv`, `.log`, `.txt`

---

## API Overview

| Endpoint                        | Description                        |
|---------------------------------|------------------------------------|
| `GET /api/overview`             | Summary stats                      |
| `GET /api/geo/countries`        | Top attacker countries             |
| `GET /api/geo/map`              | Geo coordinates for map view       |
| `GET /api/attackers/top-ips`    | Top attacking IPs                  |
| `GET /api/attackers/credentials`| Top credential pairs               |
| `GET /api/timeline/daily`       | Daily attack timeline              |
| `GET /api/timeline/hourly`      | Hourly heatmap                     |
| `GET /api/cve/stats`            | CVE pattern matches                |
| `GET /api/iot/stats`            | IoT service breakdown              |
| `GET /api/campaigns/summary`    | Threat campaign summary            |
| `GET /api/reports/executive-pdf`| Download executive PDF report      |
| `GET /api/reports/events-csv`   | Download events as CSV             |
| `GET /api/reports/ioc-list`     | Download plain-text IoC list       |
| `GET /api/health`               | Health check                       |

All analytics endpoints accept optional `?import_id=` and `?days=N` query params to filter by import session or time window.

---

## Project Structure

```
IoTLogAnalyzer/
├── backend/
│   ├── main.py                  # FastAPI app & all API routes
│   ├── config.py                # Paths, CVE patterns, IoT service definitions
│   ├── database/
│   │   └── models.py            # SQLite schema & query helpers
│   ├── ingestion/
│   │   ├── merger.py            # Orchestrates ingestion pipeline
│   │   ├── detector.py          # Auto-detects log format
│   │   ├── normalizer.py        # Normalizes parsed rows to unified schema
│   │   └── parsers/             # cowrie, sqlite, json, csv, nginx parsers
│   ├── analysis/
│   │   ├── attack_analyzer.py   # Core analytics (geo, IPs, credentials, timeline)
│   │   ├── iot_analyzer.py      # IoT-specific intelligence
│   │   └── campaign_detector.py # Campaign grouping & threat intel
│   └── reports/
│       ├── pdf_generator.py     # Executive & IoC PDF reports
│       └── csv_exporter.py      # CSV & IoC text exports
├── frontend/
│   └── index.html               # Single-page dashboard
├── data/                        # Runtime data (gitignored)
│   ├── uploads/
│   ├── exports/
│   └── processed/
├── requirements.txt
└── start.sh
```

---

## Environment Variables

| Variable        | Default                              | Description                    |
|-----------------|--------------------------------------|--------------------------------|
| `GEOIP_DB_PATH` | `../honeyPot/GeoLite2-City.mmdb`     | Path to MaxMind GeoLite2 DB    |
| `API_HOST`      | `0.0.0.0`                            | Bind host                      |
| `API_PORT`      | `8000`                               | Bind port                      |
| `MAX_UPLOAD_MB` | `20000` (20 GB)                      | Max upload size                |

---

## License

MIT
