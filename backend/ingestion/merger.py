"""
IOTlogAnalyze — Ingestion Orchestrator  (FAST EDITION)

SQLite honeypot DBs  → ATTACH DATABASE bulk INSERT  (~50-100x faster)
All other formats    → Python row-by-row normaliser  (unchanged fallback)
"""
import uuid
import json
import sqlite3
import logging
import datetime
from typing import Callable
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ingestion.detector import detect, FileType
from ingestion.normalizer import Normalizer
from ingestion.parsers.cowrie_parser  import CowrieParser
from ingestion.parsers.sqlite_parser  import SQLiteParser
from ingestion.parsers.csv_parser     import CSVParser
from ingestion.parsers.nginx_parser   import NginxParser
from ingestion.parsers.json_parser    import JSONParser
from database import models as db
import config

logger = logging.getLogger(__name__)

# Increased batch size for the Python fallback path
BATCH_SIZE = 5000


# ══════════════════════════════════════════════════════════════════════════════
# PUBLIC ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════════

def ingest_file(
    path: str,
    source_server:   str = "",
    source_provider: str = "",
    source_region:   str = "",
    progress_cb: Callable[[int, int], None] | None = None,
) -> dict:
    """
    Full ingestion pipeline for a single file.
    SQLite honeypot DBs use the fast ATTACH path.
    All other formats fall through to the Python normalizer pipeline.
    Returns a summary dict with import_id and stats.
    """
    import_id = str(uuid.uuid4())
    filename  = os.path.basename(path)

    db.execute(
        """INSERT INTO import_sessions (id, started_at, status, source_file, metadata)
           VALUES (?, ?, 'processing', ?, ?)""",
        (import_id, datetime.datetime.utcnow().isoformat(), filename,
         json.dumps({"server": source_server, "provider": source_provider,
                     "region": source_region}))
    )

    try:
        file_type = detect(path)
    except Exception as e:
        _finish_session(import_id, 0, 0, 0, str(e), "error")
        raise

    logger.info(f"Detected {file_type.value} for {filename}")

    # ── FAST PATH: SQLite → direct ATTACH bulk INSERT ─────────────────────
    if file_type == FileType.SQLITE:
        return _fast_ingest_sqlite(
            path, import_id, filename,
            source_server, source_provider, source_region
        )

    # ── SLOW PATH: row-by-row Python normalizer ───────────────────────────
    parser     = _select_parser(file_type, import_id, filename)
    normalizer = Normalizer()
    total = imported = duplicates = errors = 0
    batch: list[dict] = []

    try:
        for raw_record in parser.parse(path):
            total += 1
            try:
                raw_record.setdefault("source_server",   source_server)
                raw_record.setdefault("source_provider", source_provider)
                raw_record.setdefault("source_region",   source_region)

                norm = list(normalizer.normalise([raw_record]))
                if not norm:
                    duplicates += 1
                    continue

                batch.extend(norm)
                if len(batch) >= BATCH_SIZE:
                    inserted = db.insert_many("events", batch)
                    imported  += inserted
                    duplicates += len(batch) - inserted
                    batch.clear()
                    # Periodic progress update so the UI can track it
                    if total % 50_000 == 0:
                        db.execute(
                            "UPDATE import_sessions SET total_rows=?, imported=? WHERE id=?",
                            (total, imported, import_id)
                        )
                    if progress_cb:
                        progress_cb(total, imported)

            except Exception as e:
                errors += 1
                logger.debug(f"Record error: {e}")

        if batch:
            inserted   = db.insert_many("events", batch)
            imported  += inserted
            duplicates += len(batch) - inserted

    except Exception as e:
        logger.error(f"Ingestion error: {e}", exc_info=True)
        _finish_session(import_id, total, imported, errors, str(e), "error")
        raise

    _finish_session(import_id, total, imported, errors, "", "done", duplicates)
    logger.info(
        f"Ingested {filename}: {total} raw → {imported} stored, "
        f"{duplicates} dupes, {errors} errors"
    )
    return {
        "import_id":    import_id,
        "file_type":    file_type.value,
        "filename":     filename,
        "total_parsed": total,
        "imported":     imported,
        "duplicates":   duplicates,
        "errors":       errors,
    }


# ══════════════════════════════════════════════════════════════════════════════
# FAST SQLITE PATH — ATTACH DATABASE
# ══════════════════════════════════════════════════════════════════════════════

def _fast_ingest_sqlite(
    path: str,
    import_id: str,
    filename: str,
    source_server: str,
    source_provider: str,
    source_region: str,
) -> dict:
    """
    Bulk import a honeypot SQLite DB by ATTACHing it to the analysis DB and
    running a single INSERT-SELECT.  Typically 50-100x faster than row-by-row.

    All field mapping, severity normalisation, attack-type inference, and
    threat-score calculation happen in pure SQL — no Python per-row overhead.
    """
    logger.info(f"[FAST] ATTACH-ingest starting: {filename}")

    # Open a direct connection — bypass the shared pool to control PRAGMAs
    conn = sqlite3.connect(config.DB_PATH, timeout=120, check_same_thread=False)
    conn.row_factory = sqlite3.Row

    try:
        # ── Performance PRAGMAs for bulk write ────────────────────────────
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=OFF")        # safe: worst case re-import
        conn.execute("PRAGMA cache_size=-65536")      # 64 MB page cache
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.execute("PRAGMA mmap_size=536870912")    # 512 MB mmap

        # ── Ensure schema exists on this direct connection ────────────────
        for stmt in _DDL_EVENTS:
            conn.execute(stmt)
        conn.commit()

        # ── Attach source DB ──────────────────────────────────────────────
        safe_path = path.replace("'", "''")          # prevent SQL injection
        conn.execute(f"ATTACH DATABASE '{safe_path}' AS src")

        # Verify the source has the expected schema
        src_tables = {r[0] for r in conn.execute(
            "SELECT name FROM src.sqlite_master WHERE type='table'"
        )}
        if "attacks" not in src_tables:
            logger.warning(f"No 'attacks' table in {filename} — falling back")
            conn.execute("DETACH DATABASE src")
            conn.close()
            return _python_fallback(
                path, import_id, filename, source_server, source_provider, source_region
            )

        # Detect available columns so the SQL stays robust across DB versions
        src_cols = {r[1] for r in conn.execute(
            "PRAGMA src.table_info(attacks)"
        ).fetchall()}

        def sc(col, default="NULL"):
            """Return 'a.col' if the column exists, otherwise the default expression."""
            return f"a.{col}" if col in src_cols else default

        # ── Count valid source rows for progress display ──────────────────
        total_rows = conn.execute(
            "SELECT COUNT(*) FROM src.attacks "
            "WHERE COALESCE(TRIM(source_ip),'') NOT IN ('','0.0.0.0','127.0.0.1','::1')"
        ).fetchone()[0]
        logger.info(f"[FAST]   Source rows: {total_rows:,}")

        db.execute(
            "UPDATE import_sessions SET total_rows=? WHERE id=?",
            (total_rows, import_id)
        )

        # ── THE BIG INSERT SELECT (dynamic column references) ─────────────
        sql = f"""
            INSERT INTO main.events (
                import_id, source_file, source_type,
                source_server, source_provider, source_region,
                honeypot_name, timestamp, imported_at,
                attacker_ip, attacker_port, dest_port,
                service, protocol,
                country, city, latitude, longitude,
                asn, isp, org,
                vpn_detected, vpn_provider, vpn_exit_country,
                tor_detected, tor_exit_ip,
                proxy_detected, proxy_type,
                username_attempted, password_attempted, is_botnet_cred,
                request_method, request_path, user_agent,
                payload, raw_log, commands_executed,
                attack_type, severity,
                cve_id, cve_name, scanner_tool,
                session_id, event_type, threat_score
            )
            SELECT
                ?, ?, 'sqlite', ?, ?, ?,
                'honeypot',
                SUBSTR(COALESCE(a.timestamp,'1970-01-01T00:00:00'), 1, 19),
                datetime('now'),
                a.source_ip,
                CAST(COALESCE({sc('source_port','0')}, 0) AS INTEGER),
                CAST(COALESCE({sc('dest_port','0')},   0) AS INTEGER),
                LOWER(COALESCE(
                    NULLIF(TRIM(COALESCE({sc('service','NULL')},'')), ''),
                    CASE CAST(COALESCE({sc('dest_port','0')},0) AS INTEGER)
                        WHEN 22   THEN 'ssh'    WHEN 23   THEN 'telnet'
                        WHEN 2323 THEN 'telnet' WHEN 21   THEN 'ftp'
                        WHEN 80   THEN 'http'   WHEN 443  THEN 'https'
                        WHEN 8080 THEN 'http'   WHEN 8888 THEN 'http'
                        WHEN 554  THEN 'rtsp'   WHEN 5900 THEN 'vnc'
                        WHEN 5555 THEN 'adb'    WHEN 6379 THEN 'redis'
                        WHEN 2375 THEN 'docker' WHEN 7547 THEN 'tr069'
                        WHEN 1883 THEN 'mqtt'   WHEN 502  THEN 'modbus'
                        WHEN 69   THEN 'tftp'   WHEN 1900 THEN 'ssdp'
                        WHEN 8000 THEN 'onvif'  WHEN 37777 THEN 'dahua'
                        WHEN 34567 THEN 'xmeye' WHEN 9527 THEN 'dvr_web'
                        ELSE 'unknown'
                    END
                )),
                COALESCE({sc('protocol','NULL')}, 'TCP'),
                COALESCE({sc('country','NULL')}, ''),
                COALESCE({sc('city','NULL')}, ''),
                {sc('latitude')},
                {sc('longitude')},
                COALESCE({sc('asn','NULL')}, ''),
                COALESCE({sc('org','NULL')}, ''),
                COALESCE({sc('org','NULL')}, ''),
                COALESCE({sc('is_vpn','0')}, 0),
                COALESCE({sc('vpn_provider','NULL')}, ''),
                COALESCE({sc('vpn_exit_country','NULL')}, ''),
                COALESCE({sc('is_tor','0')}, 0),
                COALESCE({sc('tor_exit_ip','NULL')}, ''),
                COALESCE({sc('is_proxy','0')}, 0),
                COALESCE({sc('proxy_type','NULL')}, ''),
                NULLIF(TRIM(COALESCE({sc('username','NULL')}, '')), ''),
                NULLIF(TRIM(COALESCE({sc('password','NULL')}, '')), ''),
                COALESCE({sc('is_botnet','0')}, 0),
                COALESCE({sc('method','NULL')}, ''),
                COALESCE({sc('path','NULL')}, ''),
                COALESCE({sc('user_agent','NULL')}, ''),
                COALESCE({sc('payload','NULL')}, ''),
                COALESCE({sc('raw_payload','NULL')}, ''),
                COALESCE({sc('commands','NULL')}, '[]'),
                CASE
                    WHEN COALESCE(TRIM({sc('attack_type','NULL')}), '') != ''
                         THEN TRIM({sc('attack_type','NULL')})
                    WHEN NULLIF(TRIM(COALESCE({sc('username','NULL')}, '')), '') IS NOT NULL
                         THEN 'brute_force'
                    WHEN COALESCE({sc('payload','NULL')}, '') LIKE '%wget %'
                      OR COALESCE({sc('payload','NULL')}, '') LIKE '%curl %'
                         THEN 'malware_download'
                    WHEN COALESCE({sc('path','NULL')}, '') != ''
                         THEN 'web_scan'
                    ELSE 'scan'
                END,
                CASE LOWER(COALESCE({sc('threat_level','NULL')}, 'low'))
                    WHEN 'critical' THEN 'critical'
                    WHEN 'high'     THEN 'high'
                    WHEN 'medium'   THEN 'medium'
                    ELSE 'low'
                END,
                NULLIF(TRIM(COALESCE({sc('cve_id','NULL')}, '')), ''),
                NULLIF(TRIM(COALESCE({sc('cve_name','NULL')}, '')), ''),
                COALESCE({sc('scanner_tool','NULL')}, ''),
                COALESCE({sc('session_id','NULL')}, ''),
                COALESCE({sc('event_type','NULL')}, ''),
                MIN(100,
                    CASE LOWER(COALESCE({sc('threat_level','NULL')}, 'low'))
                        WHEN 'critical' THEN 40 WHEN 'high' THEN 25
                        WHEN 'medium'   THEN 15 ELSE 5
                    END
                    + CASE WHEN COALESCE(TRIM({sc('cve_id','NULL')}), '') != '' THEN 30 ELSE 0 END
                    + CASE WHEN COALESCE({sc('is_botnet','0')}, 0) = 1 THEN 20 ELSE 0 END
                    + CASE WHEN COALESCE({sc('is_tor','0')},    0) = 1 THEN 15 ELSE 0 END
                    + CASE WHEN COALESCE({sc('is_vpn','0')},    0) = 1 THEN 10 ELSE 0 END
                    + CASE WHEN LOWER(COALESCE(TRIM({sc('service','NULL')}), ''))
                              IN ('modbus','adb','docker','redis','tr069') THEN 10 ELSE 0 END
                )
            FROM src.attacks a
            WHERE COALESCE(TRIM(a.source_ip), '')
                  NOT IN ('', '0.0.0.0', '127.0.0.1', '::1')
        """
        conn.execute(sql, (import_id, filename, source_server, source_provider, source_region))

        conn.commit()

        imported = conn.execute(
            "SELECT COUNT(*) FROM main.events WHERE import_id=?", (import_id,)
        ).fetchone()[0]

        # ── Also import honeytoken_triggers if present ────────────────────
        honeytoken_count = 0
        if "honeytoken_triggers" in src_tables:
            conn.execute("""
                INSERT INTO main.events (
                    import_id, source_file, source_type,
                    source_server, source_provider, source_region,
                    honeypot_name, timestamp, imported_at,
                    attacker_ip, service, country, city,
                    attack_type, severity, event_type, payload, threat_score
                )
                SELECT
                    ?, ?, 'sqlite', ?, ?, ?,
                    'honeypot',
                    SUBSTR(COALESCE(timestamp,'1970-01-01T00:00:00'), 1, 19),
                    datetime('now'),
                    COALESCE(source_ip, ''),
                    COALESCE(service,   ''),
                    COALESCE(country,   ''),
                    COALESCE(city,      ''),
                    'honeytoken_trigger', 'high',
                    COALESCE(token_type, 'honeytoken'),
                    SUBSTR(COALESCE(CAST(token_value AS TEXT), ''), 1, 500),
                    80
                FROM src.honeytoken_triggers
                WHERE COALESCE(TRIM(source_ip), '')
                      NOT IN ('', '0.0.0.0', '127.0.0.1', '::1')
            """, (import_id, filename, source_server, source_provider, source_region))
            conn.commit()
            honeytoken_count = conn.execute(
                "SELECT COUNT(*) FROM main.events "
                "WHERE import_id=? AND attack_type='honeytoken_trigger'",
                (import_id,)
            ).fetchone()[0]

    except Exception as e:
        logger.error(f"[FAST] ingest error: {e}", exc_info=True)
        try:
            conn.execute("DETACH DATABASE src")
        except Exception:
            pass
        conn.close()
        _finish_session(import_id, 0, 0, 1, str(e)[:500], "error")
        raise

    try:
        conn.execute("DETACH DATABASE src")
    except Exception:
        pass
    conn.close()

    total      = total_rows + honeytoken_count
    duplicates = max(0, total - imported)

    _finish_session(import_id, total, imported, 0, "", "done", duplicates)
    logger.info(
        f"[FAST] complete: {filename}  "
        f"{total:,} rows → {imported:,} stored  ({duplicates:,} dupes)"
    )
    return {
        "import_id":    import_id,
        "file_type":    "sqlite",
        "filename":     filename,
        "total_parsed": total,
        "imported":     imported,
        "duplicates":   duplicates,
        "errors":       0,
    }


# ══════════════════════════════════════════════════════════════════════════════
# HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def _python_fallback(path, import_id, filename, source_server, source_provider, source_region):
    """Python normalizer fallback — used only when source lacks 'attacks' table."""
    parser     = SQLiteParser(import_id, filename)
    normalizer = Normalizer()
    total = imported = duplicates = errors = 0
    batch: list[dict] = []

    for raw_record in parser.parse(path):
        total += 1
        try:
            raw_record.setdefault("source_server",   source_server)
            raw_record.setdefault("source_provider", source_provider)
            raw_record.setdefault("source_region",   source_region)
            norm = list(normalizer.normalise([raw_record]))
            if not norm:
                duplicates += 1
                continue
            batch.extend(norm)
            if len(batch) >= BATCH_SIZE:
                ins        = db.insert_many("events", batch)
                imported  += ins
                duplicates += len(batch) - ins
                batch.clear()
        except Exception as e:
            errors += 1
            logger.debug(f"Fallback record error: {e}")

    if batch:
        ins        = db.insert_many("events", batch)
        imported  += ins
        duplicates += len(batch) - ins

    _finish_session(import_id, total, imported, errors, "", "done", duplicates)
    return {
        "import_id": import_id, "file_type": "sqlite", "filename": filename,
        "total_parsed": total, "imported": imported,
        "duplicates": duplicates, "errors": errors,
    }


def _select_parser(file_type: FileType, import_id: str, filename: str):
    if file_type == FileType.SQLITE:
        return SQLiteParser(import_id, filename)
    if file_type == FileType.COWRIE_JSON:
        return CowrieParser(import_id, filename)
    if file_type == FileType.HONEYPOT_JSON:
        return JSONParser(import_id, filename, is_honeypot_export=True)
    if file_type == FileType.GENERIC_JSON:
        return JSONParser(import_id, filename)
    if file_type == FileType.CSV:
        return CSVParser(import_id, filename)
    if file_type in (FileType.NGINX_LOG, FileType.APACHE_LOG):
        return NginxParser(import_id, filename)
    return CSVParser(import_id, filename)


def _finish_session(import_id: str, total: int, imported: int, errors: int,
                    error_msg: str, status: str, duplicates: int = 0):
    db.execute(
        """UPDATE import_sessions
           SET finished_at=?, status=?, total_rows=?, imported=?,
               duplicates=?, errors=?, error_msg=?
           WHERE id=?""",
        (datetime.datetime.utcnow().isoformat(), status, total,
         imported, duplicates, errors, error_msg[:500], import_id)
    )


# ── Minimal DDL for direct connection (mirrors models.py) ─────────────────────
_DDL_EVENTS = [
    """CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        import_id TEXT NOT NULL, source_file TEXT, source_type TEXT,
        source_server TEXT, source_provider TEXT, source_region TEXT,
        honeypot_name TEXT, timestamp TEXT NOT NULL,
        imported_at TEXT NOT NULL DEFAULT (datetime('now')),
        attacker_ip TEXT NOT NULL, attacker_port INTEGER, dest_port INTEGER,
        protocol TEXT, service TEXT,
        country TEXT, country_code TEXT, city TEXT, latitude REAL, longitude REAL,
        asn TEXT, isp TEXT, org TEXT,
        vpn_detected INTEGER DEFAULT 0, vpn_provider TEXT, vpn_exit_country TEXT,
        tor_detected INTEGER DEFAULT 0, tor_exit_ip TEXT,
        proxy_detected INTEGER DEFAULT 0, proxy_type TEXT,
        username_attempted TEXT, password_attempted TEXT,
        is_botnet_cred INTEGER DEFAULT 0, botnet_family TEXT,
        request_method TEXT, request_path TEXT, user_agent TEXT,
        response_code INTEGER, referrer TEXT,
        payload TEXT, raw_log TEXT, commands_executed TEXT,
        malware_hash TEXT, malware_url TEXT, architecture TEXT,
        attack_type TEXT, severity TEXT DEFAULT 'low',
        cve_id TEXT, cve_name TEXT, scanner_tool TEXT,
        session_id TEXT, session_duration_s REAL, event_type TEXT,
        is_repeat_offender INTEGER DEFAULT 0, campaign_id TEXT,
        threat_score INTEGER DEFAULT 0, metadata TEXT
    )""",
    "CREATE TABLE IF NOT EXISTS import_sessions (id TEXT PRIMARY KEY, started_at TEXT NOT NULL, finished_at TEXT, status TEXT DEFAULT 'processing', source_file TEXT, source_type TEXT, total_rows INTEGER DEFAULT 0, imported INTEGER DEFAULT 0, duplicates INTEGER DEFAULT 0, errors INTEGER DEFAULT 0, error_msg TEXT, metadata TEXT)",
    "CREATE INDEX IF NOT EXISTS idx_ev_ts      ON events(timestamp)",
    "CREATE INDEX IF NOT EXISTS idx_ev_ip      ON events(attacker_ip)",
    "CREATE INDEX IF NOT EXISTS idx_ev_service ON events(service)",
    "CREATE INDEX IF NOT EXISTS idx_ev_country ON events(country)",
    "CREATE INDEX IF NOT EXISTS idx_ev_sev     ON events(severity)",
    "CREATE INDEX IF NOT EXISTS idx_ev_import  ON events(import_id)",
    "CREATE INDEX IF NOT EXISTS idx_ev_cve     ON events(cve_id)",
]
