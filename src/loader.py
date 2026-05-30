"""
loader.py — Persists parsed Guardium records to PostgreSQL and to ChromaDB.
"""

import logging
import uuid
from pathlib import Path
from typing import Any

import psycopg2
import psycopg2.extras
from psycopg2 import sql as pgsql

from config.settings import DATABASE_URL, SCHEMA_FILE
from src.parser import parse_csv, parse_directory, build_event_text
from src.risk_engine import score_event

log = logging.getLogger(__name__)


# ── Database helpers ───────────────────────────────────────────────────────

def get_connection():
    return psycopg2.connect(DATABASE_URL)


def init_database() -> None:
    """Create tables if they do not exist."""
    schema = Path(SCHEMA_FILE).read_text(encoding="utf-8")
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(schema)
        conn.commit()
    log.info("Database schema initialised.")


# ── Insert helpers ─────────────────────────────────────────────────────────

_INSERT_EVENT = """
INSERT INTO guardium_events (
    id, timestamp, username, db_name, db_type, action,
    object_name, object_type, rows_affected, source_ip,
    os_user, app_name, status, session_id, sql_text,
    risk_score, risk_level, event_type
) VALUES (
    %(id)s, %(timestamp)s, %(username)s, %(db_name)s, %(db_type)s, %(action)s,
    %(object_name)s, %(object_type)s, %(rows_affected)s, %(source_ip)s,
    %(os_user)s, %(app_name)s, %(status)s, %(session_id)s, %(sql_text)s,
    %(risk_score)s, %(risk_level)s, %(event_type)s
)
ON CONFLICT DO NOTHING;
"""

_INSERT_VIOLATION = """
INSERT INTO violations (id, event_id, violation_code, violation_desc, severity, policy_name)
VALUES (%(id)s, %(event_id)s, %(violation_code)s, %(violation_desc)s, %(severity)s, %(policy_name)s);
"""


def _prepare_record(rec: dict) -> dict:
    scored = score_event(rec)
    rec_id = str(uuid.uuid4())
    return {
        "id":           rec_id,
        "timestamp":    rec.get("timestamp"),
        "username":     rec.get("username"),
        "db_name":      rec.get("db_name"),
        "db_type":      rec.get("db_type"),
        "action":       rec.get("action"),
        "object_name":  rec.get("object_name"),
        "object_type":  rec.get("object_type"),
        "rows_affected":rec.get("rows_affected", 0),
        "source_ip":    rec.get("source_ip"),
        "os_user":      rec.get("os_user"),
        "app_name":     rec.get("app_name"),
        "status":       rec.get("status"),
        "session_id":   rec.get("session_id"),
        "sql_text":     rec.get("sql_text"),
        "risk_score":   scored["risk_score"],
        "risk_level":   scored["risk_level"],
        "event_type":   rec.get("event_type"),
        "_violations":  scored.get("violations", []),
    }


def insert_events(records: list[dict], batch_size: int = 500) -> int:
    """
    Insert a list of parsed records into PostgreSQL.
    Returns the number of rows inserted.
    """
    prepared = [_prepare_record(r) for r in records]
    inserted = 0

    with get_connection() as conn:
        with conn.cursor() as cur:
            for i in range(0, len(prepared), batch_size):
                batch = prepared[i : i + batch_size]
                violations_batch: list[dict] = []

                for rec in batch:
                    event_id = rec["id"]
                    violations = rec.pop("_violations", [])
                    cur.execute(_INSERT_EVENT, rec)
                    for v in violations:
                        violations_batch.append({
                            "id":             str(uuid.uuid4()),
                            "event_id":       event_id,
                            "violation_code": v.get("code"),
                            "violation_desc": v.get("description"),
                            "severity":       v.get("severity"),
                            "policy_name":    v.get("policy"),
                        })

                if violations_batch:
                    psycopg2.extras.execute_batch(cur, _INSERT_VIOLATION, violations_batch)

                conn.commit()
                inserted += len(batch)
                log.info("Inserted batch of %d records (%d total).", len(batch), inserted)

    return inserted


# ── High-level pipeline ────────────────────────────────────────────────────

def ingest_csv(file_path: str, init_db: bool = False) -> dict:
    """Full pipeline: parse → score → store. Returns summary dict."""
    if init_db:
        init_database()

    records = parse_csv(file_path)
    log.info("Parsed %d records from %s", len(records), file_path)
    inserted = insert_events(records)

    return {
        "file":     file_path,
        "parsed":   len(records),
        "inserted": inserted,
    }


def ingest_directory(dir_path: str, init_db: bool = False) -> dict:
    """Ingest all CSV files in a directory."""
    if init_db:
        init_database()

    records = parse_directory(dir_path)
    log.info("Parsed %d records from directory %s", len(records), dir_path)
    inserted = insert_events(records)

    return {
        "directory": dir_path,
        "parsed":    len(records),
        "inserted":  inserted,
    }


# ── Query helpers ──────────────────────────────────────────────────────────

def fetch_events(
    limit: int = 100,
    risk_level: str | None = None,
    username: str | None = None,
    db_name: str | None = None,
) -> list[dict]:
    """Return events from PostgreSQL as list of dicts."""
    where_clauses: list[str] = []
    params: list[Any] = []

    if risk_level:
        where_clauses.append("risk_level = %s")
        params.append(risk_level)
    if username:
        where_clauses.append("username ILIKE %s")
        params.append(f"%{username}%")
    if db_name:
        where_clauses.append("db_name ILIKE %s")
        params.append(f"%{db_name}%")

    where = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""
    query = f"""
        SELECT id, timestamp, username, db_name, action, object_name,
               rows_affected, source_ip, status, risk_score, risk_level,
               event_type, sql_text
        FROM guardium_events
        {where}
        ORDER BY timestamp DESC
        LIMIT %s
    """
    params.append(limit)

    with get_connection() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(query, params)
            return [dict(r) for r in cur.fetchall()]


def fetch_top_risky_users(top_n: int = 10) -> list[dict]:
    query = """
        SELECT username,
               COUNT(*)          AS event_count,
               MAX(risk_score)   AS max_risk,
               AVG(risk_score)   AS avg_risk,
               SUM(rows_affected) AS total_rows
        FROM guardium_events
        GROUP BY username
        ORDER BY max_risk DESC, event_count DESC
        LIMIT %s
    """
    with get_connection() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(query, (top_n,))
            return [dict(r) for r in cur.fetchall()]


def fetch_violation_summary() -> list[dict]:
    query = """
        SELECT severity, COUNT(*) AS count
        FROM violations
        GROUP BY severity
        ORDER BY CASE severity
            WHEN 'critical' THEN 1
            WHEN 'high'     THEN 2
            WHEN 'medium'   THEN 3
            ELSE 4 END
    """
    with get_connection() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(query)
            return [dict(r) for r in cur.fetchall()]
