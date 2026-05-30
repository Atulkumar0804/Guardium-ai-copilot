"""
parser.py — Reads Guardium CSV/log files and normalises them into
a list of standardised dicts ready for the database loader.
"""

import csv
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

import pandas as pd

from config.settings import SENSITIVE_TABLES, PRIVILEGED_ACTIONS


# ── Canonical column names produced by this parser ────────────────────────
CANONICAL_COLUMNS = [
    "timestamp", "username", "db_name", "db_type", "action",
    "object_name", "object_type", "rows_affected", "source_ip",
    "os_user", "app_name", "status", "session_id", "sql_text",
]

# Map common alternative header names → canonical name
COLUMN_ALIASES: dict[str, str] = {
    "user":          "username",
    "user_name":     "username",
    "database":      "db_name",
    "db":            "db_name",
    "database_name": "db_name",
    "operation":     "action",
    "command":       "action",
    "table_name":    "object_name",
    "object":        "object_name",
    "rows":          "rows_affected",
    "row_count":     "rows_affected",
    "ip":            "source_ip",
    "client_ip":     "source_ip",
    "application":   "app_name",
    "result":        "status",
    "query":         "sql_text",
    "sql":           "sql_text",
}


def _normalise_columns(df: pd.DataFrame) -> pd.DataFrame:
    df.columns = [c.strip().lower() for c in df.columns]
    df = df.rename(columns=COLUMN_ALIASES)
    for col in CANONICAL_COLUMNS:
        if col not in df.columns:
            df[col] = None
    return df[CANONICAL_COLUMNS]


def _parse_timestamp(value: Any) -> datetime | None:
    if pd.isna(value) or value is None:
        return None
    if isinstance(value, datetime):
        return value
    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%d/%m/%Y %H:%M:%S",
        "%m/%d/%Y %H:%M:%S",
    ):
        try:
            return datetime.strptime(str(value).strip(), fmt)
        except ValueError:
            continue
    return None


def _clean_rows(df: pd.DataFrame) -> list[dict]:
    records = []
    for _, row in df.iterrows():
        r: dict[str, Any] = {}

        r["timestamp"]    = _parse_timestamp(row["timestamp"])
        r["username"]     = str(row["username"] or "UNKNOWN").strip().upper()
        r["db_name"]      = str(row["db_name"] or "").strip().upper() or None
        r["db_type"]      = str(row["db_type"] or "").strip() or None
        r["action"]       = str(row["action"] or "").strip().upper()
        r["object_name"]  = str(row["object_name"] or "").strip().upper() or None
        r["object_type"]  = str(row["object_type"] or "").strip().upper() or None
        r["source_ip"]    = str(row["source_ip"] or "").strip() or None
        r["os_user"]      = str(row["os_user"] or "").strip() or None
        r["app_name"]     = str(row["app_name"] or "").strip() or None
        r["status"]       = str(row["status"] or "UNKNOWN").strip().upper()
        r["session_id"]   = str(row["session_id"] or "").strip() or None
        r["sql_text"]     = str(row["sql_text"] or "").strip() or None

        try:
            r["rows_affected"] = int(float(row["rows_affected"] or 0))
        except (ValueError, TypeError):
            r["rows_affected"] = 0

        # Derived event_type for quick filtering
        r["event_type"] = _classify_event(r)

        records.append(r)
    return records


def _classify_event(rec: dict) -> str:
    action = rec.get("action", "")
    obj    = rec.get("object_name", "") or ""
    rows   = rec.get("rows_affected", 0)

    if action in PRIVILEGED_ACTIONS:
        return "PRIVILEGED_OPERATION"
    if obj in SENSITIVE_TABLES:
        return "SENSITIVE_TABLE_ACCESS"
    if action == "SELECT" and rows >= 10_000:
        return "MASS_DATA_ACCESS"
    if rec.get("status") == "FAILED":
        return "FAILED_ACCESS"
    return "NORMAL_ACCESS"


# ── Public API ─────────────────────────────────────────────────────────────

def parse_csv(file_path: "str | Path | bytes") -> list[dict]:
    """
    Read a Guardium CSV export and return normalised records.
    Accepts a file path (str/Path) OR raw bytes (e.g. from Streamlit file_uploader),
    so no temp files are needed on Windows.
    """
    import io
    if isinstance(file_path, (bytes, bytearray)):
        df = pd.read_csv(io.BytesIO(file_path), dtype=str, keep_default_na=False)
    else:
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"Log file not found: {path}")
        df = pd.read_csv(path, dtype=str, keep_default_na=False)

    df = _normalise_columns(df)
    return _clean_rows(df)


def parse_directory(dir_path: str | Path) -> list[dict]:
    """Parse all *.csv files inside a directory (non-recursive)."""
    records: list[dict] = []
    for csv_file in sorted(Path(dir_path).glob("*.csv")):
        records.extend(parse_csv(csv_file))
    return records


def parse_json_log(file_path: str | Path) -> list[dict]:
    """Parse a JSON-lines Guardium log (one JSON object per line)."""
    path = Path(file_path)
    raw: list[dict] = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                try:
                    raw.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    df = pd.DataFrame(raw)
    df = _normalise_columns(df)
    return _clean_rows(df)


def build_event_text(rec: dict) -> str:
    """
    Create a human-readable summary used as the embedding document
    for ChromaDB vector storage.
    """
    ts    = rec.get("timestamp")
    ts_str = ts.strftime("%Y-%m-%d %H:%M") if ts else "unknown time"
    hour  = ts.hour if ts else -1

    parts = [
        f"User {rec.get('username', 'UNKNOWN')}",
        f"performed {rec.get('action', 'UNKNOWN')}",
        f"on {rec.get('object_name') or 'unknown object'}",
        f"in database {rec.get('db_name') or 'unknown database'}",
        f"at {ts_str}.",
    ]
    if rec.get("rows_affected"):
        parts.append(f"Rows affected: {rec['rows_affected']}.")
    if rec.get("source_ip"):
        parts.append(f"Source IP: {rec['source_ip']}.")
    if rec.get("status") == "FAILED":
        parts.append("The operation FAILED.")
    if hour != -1 and (hour >= 20 or hour < 6):
        parts.append("This occurred outside business hours.")
    if rec.get("event_type"):
        parts.append(f"Event type: {rec['event_type']}.")
    if rec.get("sql_text"):
        sql_snippet = rec["sql_text"][:120].replace("\n", " ")
        parts.append(f"SQL: {sql_snippet}")

    return " ".join(parts)
