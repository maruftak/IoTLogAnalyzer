"""
IOTlogAnalyze — Unified Database Schema

The `events` table is the single normalised schema for all imported
honeypot logs regardless of original format or source honeypot type.
"""
import sqlite3
import threading
import logging
from contextlib import contextmanager
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config

logger = logging.getLogger(__name__)

_lock = threading.RLock()
_pool: list = []
POOL_SIZE = 8

DDL = [
    # ── Core unified events table ──────────────────────────────────────────
    """CREATE TABLE IF NOT EXISTS events (
        id                   INTEGER PRIMARY KEY AUTOINCREMENT,

        -- Source attribution (preserved always)
        import_id            TEXT NOT NULL,      -- UUID of the import session
        source_file          TEXT,               -- original filename
        source_type          TEXT,               -- cowrie|csv|sqlite|json|nginx|text
        source_server        TEXT,               -- honeypot server identifier
        source_provider      TEXT,               -- aws|gcp|azure|digitalocean|vultr|hetzner
        source_region        TEXT,               -- us-east-1, eu-west-1, etc.
        honeypot_name        TEXT,               -- cowrie|kippo|dionaea|custom|etc.

        -- Temporal
        timestamp            TEXT NOT NULL,
        imported_at          TEXT NOT NULL DEFAULT (datetime('now')),

        -- Network identifiers
        attacker_ip          TEXT NOT NULL,
        attacker_port        INTEGER,
        dest_port            INTEGER,
        protocol             TEXT,               -- tcp|udp|icmp
        service              TEXT,               -- ssh|telnet|http|mqtt|modbus|etc.

        -- Geographic & ASN (enriched)
        country              TEXT,
        country_code         TEXT,
        city                 TEXT,
        latitude             REAL,
        longitude            REAL,
        asn                  TEXT,
        isp                  TEXT,
        org                  TEXT,

        -- Anonymization flags
        vpn_detected         INTEGER DEFAULT 0,
        vpn_provider         TEXT,
        vpn_exit_country     TEXT,
        tor_detected         INTEGER DEFAULT 0,
        tor_exit_ip          TEXT,
        proxy_detected       INTEGER DEFAULT 0,
        proxy_type           TEXT,

        -- Credentials
        username_attempted   TEXT,
        password_attempted   TEXT,
        is_botnet_cred       INTEGER DEFAULT 0,  -- matched known botnet cred pair
        botnet_family        TEXT,

        -- HTTP fields
        request_method       TEXT,
        request_path         TEXT,
        user_agent           TEXT,
        response_code        INTEGER,
        referrer             TEXT,

        -- Payload & commands
        payload              TEXT,
        raw_log              TEXT,
        commands_executed    TEXT,               -- JSON array
        malware_hash         TEXT,
        malware_url          TEXT,
        architecture         TEXT,               -- mips|arm|x86|etc (Mirai targets)

        -- Classification
        attack_type          TEXT,               -- brute_force|cve_exploit|scan|etc.
        severity             TEXT DEFAULT 'low', -- low|medium|high|critical
        cve_id               TEXT,
        cve_name             TEXT,
        scanner_tool         TEXT,

        -- Session
        session_id           TEXT,
        session_duration_s   REAL,
        event_type           TEXT,               -- login_attempt|command|download|etc.

        -- Analysis flags (set during analysis phase)
        is_repeat_offender   INTEGER DEFAULT 0,
        campaign_id          TEXT,               -- assigned by campaign detector
        threat_score         INTEGER DEFAULT 0,  -- 0-100 composite score

        -- Metadata
        metadata             TEXT                -- JSON blob for extra fields
    )""",

    # ── Import sessions table ──────────────────────────────────────────────
    """CREATE TABLE IF NOT EXISTS import_sessions (
        id           TEXT PRIMARY KEY,           -- UUID
        started_at   TEXT NOT NULL,
        finished_at  TEXT,
        status       TEXT DEFAULT 'processing',  -- processing|done|error
        source_file  TEXT,
        source_type  TEXT,
        total_rows   INTEGER DEFAULT 0,
        imported     INTEGER DEFAULT 0,
        duplicates   INTEGER DEFAULT 0,
        errors       INTEGER DEFAULT 0,
        error_msg    TEXT,
        metadata     TEXT                        -- JSON
    )""",

    # ── Analysis results cache ─────────────────────────────────────────────
    """CREATE TABLE IF NOT EXISTS analysis_cache (
        key          TEXT PRIMARY KEY,
        computed_at  TEXT NOT NULL,
        ttl_seconds  INTEGER DEFAULT 300,
        data         TEXT NOT NULL               -- JSON
    )""",

    # ── IoT security recommendations (generated) ──────────────────────────
    """CREATE TABLE IF NOT EXISTS iot_recommendations (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        import_id    TEXT,
        category     TEXT,                       -- authentication|network|protocol|firmware
        severity     TEXT,
        title        TEXT,
        description  TEXT,
        evidence     TEXT,                       -- JSON: supporting stats
        created_at   TEXT DEFAULT (datetime('now'))
    )""",

    # ── Indexes for performance ────────────────────────────────────────────
    "CREATE INDEX IF NOT EXISTS idx_ev_ts           ON events(timestamp)",
    "CREATE INDEX IF NOT EXISTS idx_ev_ip           ON events(attacker_ip)",
    "CREATE INDEX IF NOT EXISTS idx_ev_service      ON events(service)",
    "CREATE INDEX IF NOT EXISTS idx_ev_country      ON events(country)",
    "CREATE INDEX IF NOT EXISTS idx_ev_severity     ON events(severity)",
    "CREATE INDEX IF NOT EXISTS idx_ev_import       ON events(import_id)",
    "CREATE INDEX IF NOT EXISTS idx_ev_cve          ON events(cve_id)",
    "CREATE INDEX IF NOT EXISTS idx_ev_campaign     ON events(campaign_id)",
    "CREATE INDEX IF NOT EXISTS idx_ev_ts_ip_svc    ON events(timestamp, attacker_ip, service)",
    "CREATE INDEX IF NOT EXISTS idx_ev_ts_country   ON events(timestamp, country, attacker_ip)",
]


def init():
    with _conn() as conn:
        for stmt in DDL:
            conn.execute(stmt)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA cache_size=-32000")  # 32 MB page cache
        conn.commit()
    logger.info(f"Database initialised: {config.DB_PATH}")


@contextmanager
def _conn():
    conn = None
    try:
        with _lock:
            conn = _pool.pop() if _pool else None
        if conn is None:
            conn = sqlite3.connect(config.DB_PATH, timeout=30, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys=ON")
        yield conn
    finally:
        if conn:
            with _lock:
                if len(_pool) < POOL_SIZE:
                    _pool.append(conn)
                else:
                    conn.close()


def execute(sql: str, params: tuple = (), many: bool = False) -> int:
    with _conn() as conn:
        if many:
            conn.executemany(sql, params)
        else:
            conn.execute(sql, params)
        conn.commit()
        return conn.execute("SELECT last_insert_rowid()").fetchone()[0]


def query(sql: str, params: tuple = ()) -> list[dict]:
    with _conn() as conn:
        rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]


def query_one(sql: str, params: tuple = ()) -> dict | None:
    rows = query(sql, params)
    return rows[0] if rows else None


def insert_many(table: str, rows: list[dict]) -> int:
    if not rows:
        return 0
    cols = list(rows[0].keys())
    ph   = ",".join(["?"] * len(cols))
    col_str = ",".join(cols)
    sql  = f"INSERT OR IGNORE INTO {table} ({col_str}) VALUES ({ph})"
    with _conn() as conn:
        conn.executemany(sql, [[r.get(c) for c in cols] for r in rows])
        conn.commit()
        return conn.execute("SELECT changes()").fetchone()[0]
