"""
test_parser.py — Unit tests for src/parser.py

Test cases cover:
  TC-P-001: Parse valid CSV with all canonical columns
  TC-P-002: Parse CSV with alternative column names (aliases)
  TC-P-003: Handle missing optional columns gracefully
  TC-P-004: rows_affected conversion (float string → int)
  TC-P-005: Unknown/malformed timestamp returns None
  TC-P-006: Event type classification — MASS_DATA_ACCESS
  TC-P-007: Event type classification — SENSITIVE_TABLE_ACCESS
  TC-P-008: Event type classification — PRIVILEGED_OPERATION
  TC-P-009: Event type classification — FAILED_ACCESS
  TC-P-010: build_event_text produces non-empty string
  TC-P-011: parse_directory processes all CSVs in a folder
"""

import csv
import os
import sys
import tempfile
from datetime import datetime
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.parser import (
    parse_csv,
    parse_directory,
    build_event_text,
    _classify_event,
    _parse_timestamp,
)


# ── Fixtures ───────────────────────────────────────────────────────────────

SAMPLE_ROWS = [
    {
        "timestamp": "2026-01-10 02:15:00",
        "username":  "admin1",
        "db_name":   "HRDB",
        "db_type":   "Oracle",
        "action":    "SELECT",
        "object_name": "EMPLOYEE",
        "object_type": "TABLE",
        "rows_affected": "15000",
        "source_ip":   "192.168.1.10",
        "os_user":     "root",
        "app_name":    "SQL*Plus",
        "status":      "SUCCESS",
        "session_id":  "SID001",
        "sql_text":    "SELECT * FROM EMPLOYEE",
    },
    {
        "timestamp": "2026-01-10 09:00:00",
        "username":  "dbadmin",
        "db_name":   "FINDB",
        "db_type":   "MSSQL",
        "action":    "DROP",
        "object_name": "AUDIT_LOG",
        "object_type": "TABLE",
        "rows_affected": "0",
        "source_ip":   "10.0.0.5",
        "os_user":     "administrator",
        "app_name":    "SSMS",
        "status":      "SUCCESS",
        "session_id":  "SID003",
        "sql_text":    "DROP TABLE AUDIT_LOG",
    },
]


def _write_temp_csv(rows: list[dict], fieldnames: list[str] | None = None) -> str:
    if fieldnames is None:
        fieldnames = list(rows[0].keys())
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".csv", delete=False, newline="", encoding="utf-8"
    ) as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
        return f.name


# ── TC-P-001 ───────────────────────────────────────────────────────────────

def test_parse_valid_csv_canonical_columns():
    """TC-P-001: All canonical columns present — should parse without error."""
    path = _write_temp_csv(SAMPLE_ROWS)
    try:
        records = parse_csv(path)
        assert len(records) == 2, f"Expected 2 records, got {len(records)}"
        assert records[0]["username"] == "ADMIN1"
        assert records[0]["action"]   == "SELECT"
        assert records[0]["rows_affected"] == 15000
    finally:
        os.unlink(path)


# ── TC-P-002 ───────────────────────────────────────────────────────────────

def test_parse_csv_column_aliases():
    """TC-P-002: CSV uses alternative headers — aliases should be remapped."""
    rows = [{
        "timestamp":  "2026-01-11 08:00:00",
        "user":       "analyst",       # alias → username
        "database":   "WAREHOUSE",     # alias → db_name
        "operation":  "SELECT",        # alias → action
        "table_name": "SALES",         # alias → object_name
        "rows":       "200",           # alias → rows_affected
        "status":     "SUCCESS",
    }]
    path = _write_temp_csv(rows)
    try:
        records = parse_csv(path)
        assert records[0]["username"]     == "ANALYST"
        assert records[0]["db_name"]      == "WAREHOUSE"
        assert records[0]["object_name"]  == "SALES"
        assert records[0]["rows_affected"] == 200
    finally:
        os.unlink(path)


# ── TC-P-003 ───────────────────────────────────────────────────────────────

def test_parse_csv_missing_optional_columns():
    """TC-P-003: Missing optional columns should default to None, not crash."""
    rows = [{
        "timestamp": "2026-01-12 10:00:00",
        "username":  "user1",
        "action":    "SELECT",
        "status":    "SUCCESS",
    }]
    path = _write_temp_csv(rows, fieldnames=["timestamp", "username", "action", "status"])
    try:
        records = parse_csv(path)
        assert records[0]["db_name"]   is None
        assert records[0]["source_ip"] is None
        assert records[0]["sql_text"]  is None
    finally:
        os.unlink(path)


# ── TC-P-004 ───────────────────────────────────────────────────────────────

def test_rows_affected_float_string_conversion():
    """TC-P-004: rows_affected='12000.0' should convert to int 12000."""
    rows = [{**SAMPLE_ROWS[0], "rows_affected": "12000.0"}]
    path = _write_temp_csv(rows)
    try:
        records = parse_csv(path)
        assert isinstance(records[0]["rows_affected"], int)
        assert records[0]["rows_affected"] == 12000
    finally:
        os.unlink(path)


# ── TC-P-005 ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize("bad_ts", ["not-a-date", "", "NULL", "9999-99-99"])
def test_parse_timestamp_invalid(bad_ts):
    """TC-P-005: Malformed timestamps should return None."""
    result = _parse_timestamp(bad_ts)
    assert result is None, f"Expected None for input {bad_ts!r}, got {result}"


# ── TC-P-006 ───────────────────────────────────────────────────────────────

def test_event_type_mass_data_access():
    """TC-P-006: SELECT with ≥10,000 rows → MASS_DATA_ACCESS."""
    rec = {
        "action": "SELECT",
        "object_name": "TRANSACTIONS",
        "rows_affected": 50000,
        "status": "SUCCESS",
    }
    assert _classify_event(rec) == "MASS_DATA_ACCESS"


# ── TC-P-007 ───────────────────────────────────────────────────────────────

def test_event_type_sensitive_table():
    """TC-P-007: Access to SALARY table → SENSITIVE_TABLE_ACCESS."""
    rec = {
        "action": "SELECT",
        "object_name": "SALARY",
        "rows_affected": 5,
        "status": "SUCCESS",
    }
    assert _classify_event(rec) == "SENSITIVE_TABLE_ACCESS"


# ── TC-P-008 ───────────────────────────────────────────────────────────────

def test_event_type_privileged_operation():
    """TC-P-008: DROP table → PRIVILEGED_OPERATION."""
    rec = {
        "action": "DROP",
        "object_name": "SOME_TABLE",
        "rows_affected": 0,
        "status": "SUCCESS",
    }
    assert _classify_event(rec) == "PRIVILEGED_OPERATION"


# ── TC-P-009 ───────────────────────────────────────────────────────────────

def test_event_type_failed_access():
    """TC-P-009: Failed SELECT → FAILED_ACCESS."""
    rec = {
        "action": "SELECT",
        "object_name": "ORDERS",
        "rows_affected": 0,
        "status": "FAILED",
    }
    assert _classify_event(rec) == "FAILED_ACCESS"


# ── TC-P-010 ───────────────────────────────────────────────────────────────

def test_build_event_text_non_empty():
    """TC-P-010: build_event_text should produce a non-empty descriptive string."""
    rec = {
        "username":     "admin1",
        "action":       "SELECT",
        "object_name":  "SALARY",
        "db_name":      "HRDB",
        "timestamp":    datetime(2026, 1, 10, 2, 15),
        "rows_affected": 12000,
        "source_ip":    "192.168.1.10",
        "status":       "SUCCESS",
        "event_type":   "MASS_DATA_ACCESS",
        "sql_text":     "SELECT * FROM SALARY",
    }
    text = build_event_text(rec)
    assert isinstance(text, str)
    assert len(text) > 50
    assert "ADMIN1" in text.upper()


# ── TC-P-011 ───────────────────────────────────────────────────────────────

def test_parse_directory_multiple_files():
    """TC-P-011: parse_directory should aggregate records from all CSV files."""
    with tempfile.TemporaryDirectory() as tmpdir:
        _write_temp_csv(SAMPLE_ROWS[:1], )
        # Write two separate CSV files
        p1 = os.path.join(tmpdir, "file1.csv")
        p2 = os.path.join(tmpdir, "file2.csv")
        with open(p1, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=SAMPLE_ROWS[0].keys())
            w.writeheader()
            w.writerow(SAMPLE_ROWS[0])
        with open(p2, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=SAMPLE_ROWS[1].keys())
            w.writeheader()
            w.writerow(SAMPLE_ROWS[1])

        records = parse_directory(tmpdir)
        assert len(records) == 2, f"Expected 2 records from 2 files, got {len(records)}"
