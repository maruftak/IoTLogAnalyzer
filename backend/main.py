"""
IOTlogAnalyze — FastAPI Backend
Run: uvicorn main:app --host 0.0.0.0 --port 8000 --reload
"""
import os
import sys
import json
import logging
import datetime
import asyncio
import aiofiles
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Query, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import (
    JSONResponse, FileResponse, Response, StreamingResponse, HTMLResponse
)
from fastapi.staticfiles import StaticFiles

# ── Add backend to path ───────────────────────────────────────────────────────
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config
from database import models as db
from ingestion.merger import ingest_file
from analysis  import attack_analyzer  as aa
from analysis  import iot_analyzer     as ia
from analysis  import campaign_detector as cd
from reports   import pdf_generator    as pdf
from reports   import csv_exporter     as csv_exp

# ── SSE progress store (import_id → last known row counts) ───────────────────
_import_progress: dict = {}   # import_id → {"total": N, "imported": N, "status": str}

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s — %(message)s")
logger = logging.getLogger(__name__)

# ── Init DB ───────────────────────────────────────────────────────────────────
db.init()

# ── App ───────────────────────────────────────────────────────────────────────
app = FastAPI(
    title="IOTlogAnalyze",
    description="Professional Honeypot Log Analysis Platform — IoT Security Intelligence",
    version=config.VERSION,
    docs_url="/api/docs",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Serve frontend ────────────────────────────────────────────────────────────
FRONTEND_DIR = Path(__file__).parent.parent / "frontend"

@app.get("/", response_class=HTMLResponse)
async def root():
    index = FRONTEND_DIR / "index.html"
    if index.exists():
        return HTMLResponse(index.read_text())
    return HTMLResponse("<h1>IOTlogAnalyze</h1><p>Place index.html in frontend/</p>")


# ══════════════════════════════════════════════════════════════════════════════
# UPLOAD & INGESTION
# ══════════════════════════════════════════════════════════════════════════════

@app.post("/api/upload")
async def upload_file(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    source_server:   str = Form(""),
    source_provider: str = Form(""),
    source_region:   str = Form(""),
):
    """Upload a log file and ingest it. No hard size cap — streams directly to disk."""
    if not file.filename:
        raise HTTPException(400, "No filename")

    # Sanitise filename — no path traversal
    safe_name = Path(file.filename).name
    dest = Path(config.UPLOAD_DIR) / safe_name

    written = 0
    async with aiofiles.open(dest, "wb") as out:
        while True:
            chunk = await file.read(1 << 20)  # 1 MB chunks
            if not chunk:
                break
            written += len(chunk)
            await out.write(chunk)

    logger.info(f"Upload complete: {safe_name} ({written/1_048_576:.1f} MB)")
    background_tasks.add_task(
        _run_ingest, str(dest), source_server, source_provider, source_region
    )
    return {"status": "queued", "filename": safe_name, "size_bytes": written}


@app.post("/api/import-path")
async def import_from_path(
    background_tasks: BackgroundTasks,
    path:            str = Form(...),
    source_server:   str = Form(""),
    source_provider: str = Form(""),
    source_region:   str = Form(""),
):
    """
    Import a file directly from a local path on the server.
    Bypasses HTTP upload entirely — perfect for multi-GB files on the same machine.
    """
    p = Path(path)
    if not p.exists():
        raise HTTPException(404, f"Path not found: {path}")
    if not p.is_file():
        raise HTTPException(400, f"Not a file: {path}")

    size = p.stat().st_size
    logger.info(f"Local import queued: {path} ({size/1_048_576:.1f} MB)")
    background_tasks.add_task(
        _run_ingest, str(p), source_server, source_provider, source_region
    )
    return {
        "status":     "queued",
        "path":       str(p),
        "filename":   p.name,
        "size_bytes": size,
        "size_mb":    round(size / 1_048_576, 1),
    }


@app.post("/api/import-folder")
async def import_folder(
    background_tasks: BackgroundTasks,
    folder_path:     str = Form(...),
    source_server:   str = Form(""),
    source_provider: str = Form(""),
    source_region:   str = Form(""),
):
    """
    Scan a folder and queue every supported log file found inside it.
    Supports nested sub-folders.
    """
    folder = Path(folder_path)
    if not folder.exists():
        raise HTTPException(404, f"Folder not found: {folder_path}")
    if not folder.is_dir():
        raise HTTPException(400, f"Not a folder: {folder_path}")

    SUPPORTED = {".db", ".json", ".jsonl", ".ndjson", ".csv", ".log", ".txt"}
    queued = []
    for p in folder.rglob("*"):
        if p.is_file() and p.suffix.lower() in SUPPORTED:
            size = p.stat().st_size
            if size == 0:
                continue
            background_tasks.add_task(
                _run_ingest, str(p), source_server, source_provider, source_region
            )
            queued.append({"file": p.name, "size_mb": round(size / 1_048_576, 1)})

    if not queued:
        raise HTTPException(404, "No supported log files found in folder")

    logger.info(f"Folder import: {len(queued)} files queued from {folder_path}")
    return {"status": "queued", "files_queued": len(queued), "files": queued}


def _run_ingest(path, server, provider, region):
    try:
        result = ingest_file(path, server, provider, region)
        logger.info(f"Ingestion complete: {result}")
        # Post-ingestion: assign campaign IDs + clear stale cache (memory + disk)
        cd.assign_campaign_ids(result["import_id"])
        aa._CACHE.clear()
        db.execute("DELETE FROM analysis_cache")
        logger.info("Analysis cache cleared after ingestion")
    except Exception as e:
        logger.error(f"Ingestion failed: {e}", exc_info=True)


@app.get("/api/imports")
async def list_imports():
    """List all import sessions."""
    return db.query("""
        SELECT id, source_file, source_type, status, total_rows, imported,
               duplicates, errors, started_at, finished_at,
               JSON_EXTRACT(metadata,'$.server')   AS server,
               JSON_EXTRACT(metadata,'$.provider') AS provider,
               JSON_EXTRACT(metadata,'$.region')   AS region
        FROM import_sessions ORDER BY started_at DESC
    """)


@app.get("/api/imports/{import_id}")
async def get_import(import_id: str):
    row = db.query_one("SELECT * FROM import_sessions WHERE id=?", (import_id,))
    if not row:
        raise HTTPException(404, "Import not found")
    return row


@app.get("/api/imports/{import_id}/progress")
async def get_import_progress(import_id: str):
    """Lightweight progress check — polls total_rows / imported from the session."""
    row = db.query_one(
        "SELECT status, total_rows, imported, error_msg, started_at, finished_at "
        "FROM import_sessions WHERE id=?",
        (import_id,)
    )
    if not row:
        raise HTTPException(404, "Import not found")
    total    = row["total_rows"] or 0
    imported = row["imported"]   or 0
    pct = round(imported / max(total, 1) * 100, 1) if row["status"] == "done" else (
        50 if row["status"] == "processing" else 0
    )
    return {
        "import_id": import_id,
        "status":    row["status"],
        "total":     total,
        "imported":  imported,
        "pct":       pct,
        "error":     row["error_msg"],
        "started_at":  row["started_at"],
        "finished_at": row["finished_at"],
    }


@app.delete("/api/imports/{import_id}")
async def delete_import(import_id: str):
    """Delete an import, all its events, and invalidate the analysis cache."""
    db.execute("DELETE FROM events WHERE import_id=?", (import_id,))
    db.execute("DELETE FROM import_sessions WHERE id=?", (import_id,))
    db.execute("DELETE FROM analysis_cache")
    aa._CACHE.clear()
    return {"status": "deleted"}


@app.delete("/api/imports")
async def delete_all_imports():
    """Delete ALL imports, events, and cache."""
    db.execute("DELETE FROM events")
    db.execute("DELETE FROM import_sessions")
    db.execute("DELETE FROM analysis_cache")
    aa._CACHE.clear()
    return {"status": "deleted_all"}


@app.post("/api/cache/clear")
async def clear_cache():
    """Force-clear both in-memory and disk analysis cache."""
    db.execute("DELETE FROM analysis_cache")
    aa._CACHE.clear()
    return {"status": "cleared"}


# ══════════════════════════════════════════════════════════════════════════════
# ANALYTICS — OVERVIEW
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/overview")
async def api_overview(
    import_id: Optional[str] = None,
    days:      int = Query(0, ge=0),
):
    return aa.get_overview(import_id, days)


@app.get("/api/stats/services")
async def api_services(import_id: Optional[str] = None, days: int = 0):
    return aa.get_service_breakdown(import_id, days)


@app.get("/api/stats/ports")
async def api_ports(import_id: Optional[str] = None, days: int = 0):
    return aa.get_port_heatmap(import_id, days)


@app.get("/api/stats/attack-types")
async def api_attack_types(import_id: Optional[str] = None, days: int = 0):
    return aa.get_attack_types(import_id, days)


# ══════════════════════════════════════════════════════════════════════════════
# ANALYTICS — GEO / COUNTRIES
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/geo/countries")
async def api_countries(import_id: Optional[str] = None, days: int = 0):
    return aa.get_top_countries(import_id, days)


@app.get("/api/geo/map")
async def api_geomap(import_id: Optional[str] = None, days: int = 0):
    return aa.get_geo_data(import_id, days)


@app.get("/api/geo/asns")
async def api_asns(import_id: Optional[str] = None, days: int = 0, limit: int = 20):
    return aa.get_top_asns(import_id, days, limit)


# ══════════════════════════════════════════════════════════════════════════════
# ANALYTICS — ATTACKERS
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/attackers/top-ips")
async def api_top_ips(
    import_id: Optional[str] = None,
    days:  int = 0,
    limit: int = Query(25, ge=1, le=50000),
):
    return aa.get_top_ips(import_id, days, limit)


@app.get("/api/attackers/credentials")
async def api_credentials(
    import_id: Optional[str] = None,
    days:  int = 0,
    limit: int = Query(50, ge=1, le=50000),
):
    return aa.get_top_credentials(import_id, days, limit)


@app.get("/api/attackers/usernames")
async def api_usernames(
    import_id: Optional[str] = None,
    days: int = 0,
    limit: int = Query(30, ge=1, le=50000),
):
    return aa.get_top_usernames(import_id, days, limit)


@app.get("/api/attackers/passwords")
async def api_passwords(
    import_id: Optional[str] = None,
    days: int = 0,
    limit: int = Query(30, ge=1, le=50000),
):
    return aa.get_top_passwords(import_id, days, limit)


# ══════════════════════════════════════════════════════════════════════════════
# ANALYTICS — TIMELINE
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/timeline/daily")
async def api_timeline(import_id: Optional[str] = None, days: int = 0):
    return aa.get_timeline_daily(import_id, days)


@app.get("/api/timeline/hourly")
async def api_hourly(import_id: Optional[str] = None, days: int = 0):
    return aa.get_hourly_heatmap(import_id, days)


# ══════════════════════════════════════════════════════════════════════════════
# ANALYTICS — CVE / EXPLOITS
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/cve/stats")
async def api_cves(import_id: Optional[str] = None, days: int = 0):
    return aa.get_cve_stats(import_id, days)


# ══════════════════════════════════════════════════════════════════════════════
# ANALYTICS — IoT INTELLIGENCE
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/iot/stats")
async def api_iot_stats(import_id: Optional[str] = None, days: int = 0):
    return ia.get_iot_stats(import_id, days)


@app.get("/api/iot/recommendations")
async def api_iot_recs(import_id: Optional[str] = None, days: int = 0):
    return ia.get_security_recommendations(import_id, days)


@app.get("/api/iot/risk-matrix")
async def api_risk_matrix(import_id: Optional[str] = None, days: int = 0):
    return ia.get_protocol_risk_matrix(import_id, days)


@app.get("/api/iot/architectures")
async def api_architectures(import_id: Optional[str] = None, days: int = 0):
    return ia.get_architecture_risk(import_id, days)


# ══════════════════════════════════════════════════════════════════════════════
# ANALYTICS — CAMPAIGNS / THREAT INTEL
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/campaigns/summary")
async def api_campaigns(import_id: Optional[str] = None, days: int = 0):
    return cd.get_threat_summary(import_id, days)


@app.get("/api/campaigns/repeat-offenders")
async def api_repeat(import_id: Optional[str] = None, days: int = 0):
    return cd.get_repeat_offenders(import_id, days)


@app.get("/api/campaigns/coordinated")
async def api_coordinated(import_id: Optional[str] = None, days: int = 0):
    return cd.get_coordinated_attacks(import_id, days)


@app.get("/api/campaigns/malware")
async def api_malware(import_id: Optional[str] = None, days: int = 0):
    return cd.get_malware_campaigns(import_id, days)


# ══════════════════════════════════════════════════════════════════════════════
# EVENTS FEED
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/events")
async def api_events(
    import_id: Optional[str] = None,
    days:      int = 0,
    limit:     int = Query(200, ge=1, le=2000),
    offset:    int = 0,
    severity:  Optional[str] = None,
    service:   Optional[str] = None,
):
    return aa.get_recent_events(import_id, days, limit, offset, severity, service)


# ══════════════════════════════════════════════════════════════════════════════
# RESEARCH — SOURCE COMPARISON
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/research/compare")
async def api_compare():
    return aa.get_import_comparison()


# ══════════════════════════════════════════════════════════════════════════════
# REPORTS & EXPORTS
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/reports/executive-pdf")
async def api_executive_pdf(import_id: Optional[str] = None, days: int = 0):
    try:
        data = pdf.generate_executive_pdf(import_id, days)
        fname = f"executive_report_{datetime.datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.pdf"
        return Response(
            content=data,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{fname}"'}
        )
    except RuntimeError as e:
        raise HTTPException(501, str(e))


@app.get("/api/reports/ioc-pdf")
async def api_ioc_pdf(import_id: Optional[str] = None, days: int = 0):
    try:
        data = pdf.generate_ioc_report(import_id, days)
        fname = f"ioc_report_{datetime.datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.pdf"
        return Response(
            content=data,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{fname}"'}
        )
    except RuntimeError as e:
        raise HTTPException(501, str(e))


@app.get("/api/reports/events-csv")
async def api_events_csv(import_id: Optional[str] = None, days: int = 0, limit: int = 50000):
    data  = csv_exp.export_events_csv(import_id, days, limit)
    fname = f"events_{datetime.datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.csv"
    return Response(
        content=data, media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'}
    )


@app.get("/api/reports/top-ips-csv")
async def api_ips_csv(import_id: Optional[str] = None, days: int = 0):
    data  = csv_exp.export_top_ips_csv(import_id, days)
    return Response(content=data, media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="top_ips.csv"'})


@app.get("/api/reports/credentials-csv")
async def api_creds_csv(import_id: Optional[str] = None, days: int = 0):
    data  = csv_exp.export_top_credentials_csv(import_id, days)
    return Response(content=data, media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="credentials.csv"'})


@app.get("/api/reports/ioc-list")
async def api_ioc_txt(import_id: Optional[str] = None, days: int = 0):
    data  = csv_exp.export_ioc_list(import_id, days)
    fname = f"ioc_list_{datetime.datetime.utcnow().strftime('%Y%m%d')}.txt"
    return Response(content=data, media_type="text/plain",
                    headers={"Content-Disposition": f'attachment; filename="{fname}"'})


# ══════════════════════════════════════════════════════════════════════════════
# HEALTH
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/health")
async def health():
    total = (db.query_one("SELECT COUNT(*) AS c FROM events") or {}).get("c", 0)
    imports = (db.query_one("SELECT COUNT(*) AS c FROM import_sessions WHERE status='done'") or {}).get("c", 0)
    return {
        "status":   "ok",
        "version":  config.VERSION,
        "db":       os.path.exists(config.DB_PATH),
        "total_events": total,
        "completed_imports": imports,
        "timestamp": datetime.datetime.utcnow().isoformat(),
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host=config.API_HOST, port=config.API_PORT, reload=True)
