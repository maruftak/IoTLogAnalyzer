"""
IOTlogAnalyze — Campaign & Threat Clustering Engine

Detects coordinated attacks, repeat offenders, and threat campaigns by:
1. Temporal clustering — many IPs hitting same service in short window
2. Shared credential sets — IPs using identical cred pairs
3. Multi-server coordination — same IP across multiple import sources
4. ASN clustering — botnet herders from same ISP block
5. Payload similarity — same malware URL / command sequence
"""
import json
import logging
import hashlib
import datetime
from collections import defaultdict
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from database import models as db
from analysis.attack_analyzer import _build_where, _cached

logger = logging.getLogger(__name__)


def get_repeat_offenders(import_id: str | None = None, days: int = 0) -> list:
    """
    IPs seen across multiple source files (different honeypot deployments).
    These are persistent, high-value threat actors.
    """
    where, params = _build_where(import_id, days)
    return db.query(f"""
        SELECT
            attacker_ip,
            COUNT(DISTINCT source_file)     AS source_count,
            COUNT(DISTINCT import_id)       AS import_count,
            COUNT(*)                        AS total_events,
            COUNT(DISTINCT service)         AS services_targeted,
            MAX(threat_score)               AS max_score,
            GROUP_CONCAT(DISTINCT source_file) AS sources,
            GROUP_CONCAT(DISTINCT service)  AS services,
            country, isp,
            MAX(timestamp) AS last_seen,
            MIN(timestamp) AS first_seen
        FROM events {where}
        GROUP BY attacker_ip
        HAVING source_count > 1
        ORDER BY total_events DESC
        LIMIT 50
    """, tuple(params))


def get_coordinated_attacks(import_id: str | None = None, days: int = 0) -> list:
    """
    Time windows where many distinct IPs simultaneously hit the same service.
    Signature of coordinated botnet activity or distributed scanning campaigns.
    """
    where, params = _build_where(import_id, days)
    rows = db.query(f"""
        SELECT
            strftime('%Y-%m-%dT%H:00:00', timestamp) AS hour,
            service,
            COUNT(DISTINCT attacker_ip) AS unique_ips,
            COUNT(*) AS total_events,
            COUNT(DISTINCT country) AS countries
        FROM events {where}
        GROUP BY hour, service
        HAVING unique_ips >= 5
        ORDER BY unique_ips DESC
        LIMIT 100
    """, tuple(params))
    return rows


def get_campaign_clusters(import_id: str | None = None, days: int = 0) -> list:
    """
    Group attackers by shared credential pair + target service.
    Same credential set used by many IPs = organised credential stuffing campaign.
    """
    where, params = _build_where(import_id, days)
    rows = db.query(f"""
        SELECT
            username_attempted,
            password_attempted,
            service,
            COUNT(DISTINCT attacker_ip) AS unique_ips,
            COUNT(*) AS attempts,
            GROUP_CONCAT(DISTINCT country) AS countries,
            MAX(is_botnet_cred) AS known_botnet,
            MAX(timestamp) AS last_seen
        FROM events {where}
        AND username_attempted IS NOT NULL
        GROUP BY username_attempted, password_attempted, service
        HAVING unique_ips >= 3
        ORDER BY unique_ips DESC
        LIMIT 50
    """, tuple(params))
    return rows


def get_malware_campaigns(import_id: str | None = None, days: int = 0) -> list:
    """
    Group identical malware download URLs.
    Same URL from many IPs = single botnet C2 / distribution server.
    """
    where, params = _build_where(import_id, days)
    return db.query(f"""
        SELECT
            malware_url,
            malware_hash,
            architecture,
            COUNT(DISTINCT attacker_ip) AS unique_downloaders,
            COUNT(*) AS download_attempts,
            GROUP_CONCAT(DISTINCT country) AS countries,
            MIN(timestamp) AS first_seen,
            MAX(timestamp) AS last_seen
        FROM events {where}
        AND malware_url IS NOT NULL AND malware_url != ''
        GROUP BY malware_url
        ORDER BY unique_downloaders DESC
        LIMIT 30
    """, tuple(params))


def get_scan_campaigns(import_id: str | None = None, days: int = 0) -> list:
    """
    IPs that hit many different services — classic internet scanner profile.
    High service diversity = infrastructure scanner, not targeted attack.
    """
    where, params = _build_where(import_id, days)
    return db.query(f"""
        SELECT
            attacker_ip,
            COUNT(DISTINCT service)     AS services_scanned,
            COUNT(DISTINCT dest_port)   AS ports_scanned,
            COUNT(*)                    AS total_events,
            country, isp, asn,
            scanner_tool,
            MIN(timestamp) AS first_seen,
            MAX(timestamp) AS last_seen
        FROM events {where}
        GROUP BY attacker_ip
        HAVING services_scanned >= 3
        ORDER BY ports_scanned DESC
        LIMIT 50
    """, tuple(params))


def get_threat_summary(import_id: str | None = None, days: int = 0) -> dict:
    """Consolidated threat campaign intelligence."""
    def _fetch():
        return {
            "repeat_offenders":   get_repeat_offenders(import_id, days),
            "coordinated_attacks":get_coordinated_attacks(import_id, days),
            "credential_campaigns":get_campaign_clusters(import_id, days),
            "malware_campaigns":  get_malware_campaigns(import_id, days),
            "scanner_profiles":   get_scan_campaigns(import_id, days),
        }
    return _cached(f"campaigns:{import_id}:{days}", _fetch, ttl=300)


def assign_campaign_ids(import_id: str):
    """
    Post-ingestion pass: assign campaign_id to related events.
    Groups by matching (username, password, service) across IPs.
    """
    rows = db.query("""
        SELECT username_attempted, password_attempted, service,
               GROUP_CONCAT(id) AS ids
        FROM events
        WHERE import_id=? AND username_attempted IS NOT NULL
        GROUP BY username_attempted, password_attempted, service
        HAVING COUNT(DISTINCT attacker_ip) >= 2
    """, (import_id,))

    for row in rows:
        campaign_hash = hashlib.md5(
            f"{row['username_attempted']}:{row['password_attempted']}:{row['service']}".encode()
        ).hexdigest()[:12]
        campaign_id = f"CRED-{campaign_hash.upper()}"
        ids = row["ids"].split(",")
        chunk_size = 500
        for i in range(0, len(ids), chunk_size):
            chunk = ids[i:i + chunk_size]
            db.execute(
                f"UPDATE events SET campaign_id=? WHERE id IN ({','.join('?'*len(chunk))})",
                tuple([campaign_id] + chunk)
            )

    logger.info(f"Campaign IDs assigned for import {import_id}")
