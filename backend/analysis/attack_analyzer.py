"""
IOTlogAnalyze — Core Attack Analysis Engine

Runs against the normalised events table and produces all key statistics
used by the dashboard and report generator.
"""
import json
import logging
import datetime
from collections import defaultdict
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from database import models as db

logger = logging.getLogger(__name__)

# ── Cache helpers ─────────────────────────────────────────────────────────────
_CACHE: dict = {}   # in-memory: key → (data, expire_timestamp)

def _cached(key: str, fn, ttl: int = 86400):
    """
    Two-level cache:
      1. In-memory dict  (fast, cleared on server restart)
      2. analysis_cache SQLite table  (persistent across restarts, 24 h TTL)
    """
    import time
    now = time.time()

    # ── 1. In-memory hit ──────────────────────────────────────────────────
    entry = _CACHE.get(key)
    if entry and entry[1] > now:
        return entry[0]

    # ── 2. Disk cache hit ─────────────────────────────────────────────────
    try:
        row = db.query_one(
            "SELECT data, computed_at, ttl_seconds FROM analysis_cache WHERE key=?",
            (key,)
        )
        if row:
            computed_at = datetime.datetime.fromisoformat(row["computed_at"])
            age = (datetime.datetime.utcnow() - computed_at).total_seconds()
            disk_ttl = row["ttl_seconds"] or ttl
            if age < disk_ttl:
                result = json.loads(row["data"])
                # Warm the in-memory cache too (2 min or remainder of disk TTL)
                _CACHE[key] = (result, now + min(120, disk_ttl - age))
                return result
    except Exception:
        pass

    # ── 3. Compute fresh ──────────────────────────────────────────────────
    result = fn()
    _CACHE[key] = (result, now + 120)   # 2 min in-memory

    # ── 4. Persist to disk ────────────────────────────────────────────────
    try:
        db.execute(
            """INSERT OR REPLACE INTO analysis_cache (key, computed_at, ttl_seconds, data)
               VALUES (?,?,?,?)""",
            (key, datetime.datetime.utcnow().isoformat(), ttl,
             json.dumps(result, default=str))
        )
    except Exception:
        pass

    return result


def _cutoff(days: int) -> str:
    return (datetime.datetime.utcnow() - datetime.timedelta(days=days)).isoformat()


# ════════════════════════════════════════════════════════════════════════════
# OVERVIEW STATS
# ════════════════════════════════════════════════════════════════════════════

def get_overview(import_id: str | None = None, days: int = 0) -> dict:
    """High-level stats card data."""
    def _fetch():
        where, params = _build_where(import_id, days)
        row = db.query_one(f"""
            SELECT
                COUNT(*)                                        AS total,
                COUNT(DISTINCT attacker_ip)                     AS unique_ips,
                COUNT(DISTINCT CASE WHEN country!='' THEN country END) AS countries,
                SUM(CASE WHEN cve_id IS NOT NULL THEN 1 ELSE 0 END)   AS cve_events,
                SUM(CASE WHEN is_botnet_cred=1    THEN 1 ELSE 0 END)  AS botnet_creds,
                SUM(CASE WHEN tor_detected=1      THEN 1 ELSE 0 END)  AS tor,
                SUM(CASE WHEN vpn_detected=1      THEN 1 ELSE 0 END)  AS vpn,
                SUM(CASE WHEN proxy_detected=1    THEN 1 ELSE 0 END)  AS proxy,
                SUM(CASE WHEN severity='critical' THEN 1 ELSE 0 END)  AS critical_events,
                SUM(CASE WHEN severity='high'     THEN 1 ELSE 0 END)  AS high_events,
                SUM(CASE WHEN malware_url IS NOT NULL AND malware_url!='' THEN 1 ELSE 0 END) AS malware_downloads,
                AVG(threat_score)                               AS avg_threat_score,
                MIN(timestamp)                                  AS first_seen,
                MAX(timestamp)                                  AS last_seen
            FROM events {where}
        """, tuple(params))
        if not row:
            return {}
        total = row["total"] or 0
        anon  = (row["tor"] or 0) + (row["vpn"] or 0) + (row["proxy"] or 0)
        return {
            "total_events":      total,
            "unique_ips":        row["unique_ips"]     or 0,
            "countries":         row["countries"]      or 0,
            "cve_events":        row["cve_events"]     or 0,
            "botnet_creds":      row["botnet_creds"]   or 0,
            "tor_attackers":     row["tor"]            or 0,
            "vpn_attackers":     row["vpn"]            or 0,
            "proxy_attackers":   row["proxy"]          or 0,
            "critical_events":   row["critical_events"] or 0,
            "high_events":       row["high_events"]    or 0,
            "malware_downloads": row["malware_downloads"] or 0,
            "avg_threat_score":  round(row["avg_threat_score"] or 0, 1),
            "anon_pct":          round(anon / max(total, 1) * 100, 1),
            "first_seen":        row["first_seen"] or "",
            "last_seen":         row["last_seen"]  or "",
        }
    return _cached(f"overview:{import_id}:{days}", _fetch)


# ════════════════════════════════════════════════════════════════════════════
# TOP ATTACKERS
# ════════════════════════════════════════════════════════════════════════════

def get_top_ips(import_id: str | None = None, days: int = 0, limit: int = 25) -> list:
    def _fetch():
        where, params = _build_where(import_id, days)
        rows = db.query(f"""
            SELECT
                attacker_ip,
                COUNT(*)               AS events,
                COUNT(DISTINCT service) AS services_hit,
                MAX(severity)          AS max_severity,
                MAX(is_botnet_cred)    AS is_botnet,
                MAX(tor_detected)      AS is_tor,
                MAX(vpn_detected)      AS is_vpn,
                country,
                isp,
                MAX(timestamp)         AS last_seen,
                MIN(timestamp)         AS first_seen,
                GROUP_CONCAT(DISTINCT service) AS service_list,
                MAX(threat_score)      AS top_score
            FROM events {where}
            GROUP BY attacker_ip
            ORDER BY events DESC
            LIMIT ?
        """, tuple(params) + (limit,))
        return rows
    return _cached(f"top_ips:{import_id}:{days}:{limit}", _fetch)


def get_top_countries(import_id: str | None = None, days: int = 0) -> list:
    def _fetch():
        where, params = _build_where(import_id, days)
        return db.query(f"""
            SELECT
                country,
                COUNT(*)                AS events,
                COUNT(DISTINCT attacker_ip) AS unique_ips,
                SUM(is_botnet_cred)     AS botnet_events,
                SUM(tor_detected)       AS tor_events,
                SUM(CASE WHEN severity='critical' THEN 1 ELSE 0 END) AS critical
            FROM events {where}
            AND country IS NOT NULL AND country != ''
            GROUP BY country
            ORDER BY events DESC
            LIMIT 50
        """, tuple(params))
    return _cached(f"top_countries:{import_id}:{days}", _fetch)


def get_top_asns(import_id: str | None = None, days: int = 0, limit: int = 20) -> list:
    def _fetch():
        where, params = _build_where(import_id, days)
        return db.query(f"""
            SELECT
                asn, isp,
                COUNT(*) AS events,
                COUNT(DISTINCT attacker_ip) AS unique_ips,
                country
            FROM events {where}
            AND asn IS NOT NULL AND asn != ''
            GROUP BY asn
            ORDER BY events DESC
            LIMIT ?
        """, tuple(params) + (limit,))
    return _cached(f"top_asns:{import_id}:{days}", _fetch)


# ════════════════════════════════════════════════════════════════════════════
# SERVICE / PROTOCOL ANALYSIS
# ════════════════════════════════════════════════════════════════════════════

def get_service_breakdown(import_id: str | None = None, days: int = 0) -> list:
    def _fetch():
        where, params = _build_where(import_id, days)
        return db.query(f"""
            SELECT
                UPPER(service)         AS service,
                dest_port,
                COUNT(*)               AS events,
                COUNT(DISTINCT attacker_ip) AS unique_ips,
                SUM(is_botnet_cred)    AS botnet_events,
                SUM(CASE WHEN cve_id IS NOT NULL THEN 1 ELSE 0 END) AS cve_events,
                SUM(CASE WHEN username_attempted IS NOT NULL THEN 1 ELSE 0 END) AS cred_attempts,
                MAX(timestamp)         AS last_seen
            FROM events {where}
            GROUP BY LOWER(service)
            ORDER BY events DESC
        """, tuple(params))
    return _cached(f"services:{import_id}:{days}", _fetch)


def get_port_heatmap(import_id: str | None = None, days: int = 0) -> list:
    def _fetch():
        where, params = _build_where(import_id, days)
        return db.query(f"""
            SELECT
                dest_port,
                COUNT(*) AS events,
                COUNT(DISTINCT attacker_ip) AS unique_ips,
                UPPER(service) AS service
            FROM events {where}
            AND dest_port IS NOT NULL
            GROUP BY dest_port
            ORDER BY events DESC
            LIMIT 50
        """, tuple(params))
    return _cached(f"ports:{import_id}:{days}", _fetch)


# ════════════════════════════════════════════════════════════════════════════
# CREDENTIALS
# ════════════════════════════════════════════════════════════════════════════

def get_top_credentials(import_id: str | None = None, days: int = 0, limit: int = 50) -> list:
    def _fetch():
        where, params = _build_where(import_id, days)
        return db.query(f"""
            SELECT
                username_attempted,
                password_attempted,
                service,
                COUNT(*) AS attempts,
                COUNT(DISTINCT attacker_ip) AS unique_ips,
                MAX(is_botnet_cred) AS is_botnet
            FROM events {where}
            AND (username_attempted IS NOT NULL OR password_attempted IS NOT NULL)
            GROUP BY username_attempted, password_attempted, service
            ORDER BY attempts DESC
            LIMIT ?
        """, tuple(params) + (limit,))
    return _cached(f"creds:{import_id}:{days}", _fetch)


def get_top_usernames(import_id: str | None = None, days: int = 0, limit: int = 30) -> list:
    def _fetch():
        where, params = _build_where(import_id, days)
        return db.query(f"""
            SELECT username_attempted, COUNT(*) AS cnt
            FROM events {where}
            AND username_attempted IS NOT NULL AND username_attempted != ''
            GROUP BY username_attempted ORDER BY cnt DESC LIMIT ?
        """, tuple(params) + (limit,))
    return _cached(f"usernames:{import_id}:{days}:{limit}", _fetch)


def get_top_passwords(import_id: str | None = None, days: int = 0, limit: int = 30) -> list:
    def _fetch():
        where, params = _build_where(import_id, days)
        return db.query(f"""
            SELECT password_attempted, COUNT(*) AS cnt
            FROM events {where}
            AND password_attempted IS NOT NULL AND password_attempted != ''
            GROUP BY password_attempted ORDER BY cnt DESC LIMIT ?
        """, tuple(params) + (limit,))
    return _cached(f"passwords:{import_id}:{days}:{limit}", _fetch)


# ════════════════════════════════════════════════════════════════════════════
# TIMELINE ANALYSIS
# ════════════════════════════════════════════════════════════════════════════

def get_timeline_daily(import_id: str | None = None, days: int = 0) -> list:
    def _fetch():
        where, params = _build_where(import_id, days)
        return db.query(f"""
            SELECT
                DATE(timestamp)     AS day,
                COUNT(*)            AS events,
                COUNT(DISTINCT attacker_ip) AS unique_ips,
                SUM(CASE WHEN severity IN ('critical','high') THEN 1 ELSE 0 END) AS high_sev,
                SUM(is_botnet_cred) AS botnet
            FROM events {where}
            GROUP BY day
            ORDER BY day
        """, tuple(params))
    return _cached(f"timeline_daily:{import_id}:{days}", _fetch)


def get_hourly_heatmap(import_id: str | None = None, days: int = 0) -> list:
    """Returns 24-element array of attack counts by UTC hour."""
    def _fetch():
        where, params = _build_where(import_id, days)
        rows = db.query(f"""
            SELECT
                CAST(strftime('%H', timestamp) AS INTEGER) AS hour,
                COUNT(*) AS cnt
            FROM events {where}
            GROUP BY hour ORDER BY hour
        """, tuple(params))
        result = [0] * 24
        for r in rows:
            h = r["hour"]
            if 0 <= h < 24:
                result[h] = r["cnt"]
        return result
    return _cached(f"hourly:{import_id}:{days}", _fetch)


# ════════════════════════════════════════════════════════════════════════════
# CVE / EXPLOIT INTELLIGENCE
# ════════════════════════════════════════════════════════════════════════════

def get_cve_stats(import_id: str | None = None, days: int = 0) -> list:
    def _fetch():
        where, params = _build_where(import_id, days)
        return db.query(f"""
            SELECT
                cve_id, cve_name,
                COUNT(*) AS events,
                COUNT(DISTINCT attacker_ip) AS unique_ips,
                service,
                MAX(severity) AS severity,
                MAX(timestamp) AS last_seen
            FROM events {where}
            AND cve_id IS NOT NULL AND cve_id != ''
            GROUP BY cve_id
            ORDER BY events DESC
            LIMIT 50
        """, tuple(params))
    return _cached(f"cves:{import_id}:{days}", _fetch)


# ════════════════════════════════════════════════════════════════════════════
# GEOGRAPHIC DATA
# ════════════════════════════════════════════════════════════════════════════

def get_geo_data(import_id: str | None = None, days: int = 0) -> list:
    def _fetch():
        where, params = _build_where(import_id, days)
        return db.query(f"""
            SELECT
                country, latitude, longitude,
                COUNT(*) AS events,
                COUNT(DISTINCT attacker_ip) AS unique_ips,
                SUM(is_botnet_cred) AS botnet,
                SUM(tor_detected) AS tor
            FROM events {where}
            AND latitude IS NOT NULL AND longitude IS NOT NULL
            GROUP BY country
            ORDER BY events DESC
        """, tuple(params))
    return _cached(f"geo:{import_id}:{days}", _fetch)


# ════════════════════════════════════════════════════════════════════════════
# ATTACK TYPE BREAKDOWN
# ════════════════════════════════════════════════════════════════════════════

def get_attack_types(import_id: str | None = None, days: int = 0) -> list:
    def _fetch():
        where, params = _build_where(import_id, days)
        return db.query(f"""
            SELECT
                attack_type,
                COUNT(*) AS events,
                COUNT(DISTINCT attacker_ip) AS unique_ips,
                MAX(severity) AS max_severity
            FROM events {where}
            AND attack_type IS NOT NULL AND attack_type != ''
            GROUP BY attack_type
            ORDER BY events DESC
        """, tuple(params))
    return _cached(f"attack_types:{import_id}:{days}", _fetch)


# ════════════════════════════════════════════════════════════════════════════
# RECENT EVENTS (feed)
# ════════════════════════════════════════════════════════════════════════════

def get_recent_events(
    import_id: str | None = None,
    days: int = 0,
    limit: int = 200,
    offset: int = 0,
    severity: str | None = None,
    service: str | None = None,
) -> dict:
    where, params = _build_where(import_id, days)
    if severity:
        where += " AND severity=?";  params.append(severity)
    if service:
        where += " AND LOWER(service)=LOWER(?)";  params.append(service)

    total = (db.query_one(f"SELECT COUNT(*) AS c FROM events {where}", tuple(params)) or {}).get("c", 0)
    rows  = db.query(
        f"SELECT * FROM events {where} ORDER BY timestamp DESC LIMIT ? OFFSET ?",
        tuple(params) + (limit, offset)
    )
    return {"total": total, "rows": rows, "offset": offset, "limit": limit}


# ════════════════════════════════════════════════════════════════════════════
# SOURCE COMPARISON (multi-import research view)
# ════════════════════════════════════════════════════════════════════════════

def get_import_comparison() -> list:
    return db.query("""
        SELECT
            s.id, s.source_file, s.source_type, s.imported,
            s.started_at, s.finished_at, s.status,
            JSON_EXTRACT(s.metadata, '$.server')   AS server,
            JSON_EXTRACT(s.metadata, '$.provider') AS provider,
            JSON_EXTRACT(s.metadata, '$.region')   AS region,
            COUNT(e.id) AS events,
            COUNT(DISTINCT e.attacker_ip) AS unique_ips,
            COUNT(DISTINCT e.country)     AS countries,
            SUM(e.is_botnet_cred)         AS botnet_events,
            SUM(CASE WHEN e.cve_id IS NOT NULL THEN 1 ELSE 0 END) AS cve_events
        FROM import_sessions s
        LEFT JOIN events e ON e.import_id = s.id
        WHERE s.status = 'done'
        GROUP BY s.id
        ORDER BY s.started_at DESC
    """)


# ════════════════════════════════════════════════════════════════════════════
# HELPERS
# ════════════════════════════════════════════════════════════════════════════

def _build_where(import_id: str | None, days: int) -> tuple[str, list]:
    # Use `WHERE 1=1` as base so callers can always append `AND …` safely
    clauses = ["1=1"]
    params: list = []
    if import_id:
        clauses.append("import_id = ?")
        params.append(import_id)
    if days > 0:
        clauses.append("timestamp > ?")
        params.append(_cutoff(days))
    return "WHERE " + " AND ".join(clauses), params
