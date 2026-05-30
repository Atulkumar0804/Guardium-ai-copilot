"""
test_risk_engine.py — Unit tests for src/risk_engine.py

Test cases:
  TC-R-001: After-hours access adds 30 points + violation
  TC-R-002: Mass SELECT (>=50,000 rows) adds 50 points (critical rule)
  TC-R-003: Large SELECT (10,000–49,999 rows) adds 25 points
  TC-R-004: Sensitive table access adds 20 points
  TC-R-005: Privileged operation (DROP) adds 25 points
  TC-R-006: Privilege escalation GRANT DBA adds 40 points
  TC-R-007: Failed access adds 15 points
  TC-R-008: Unknown user adds 50 points
  TC-R-009: Audit log deletion adds 45 points (tampering rule)
  TC-R-010: External/public IP adds 40 points
  TC-R-011: Combined rules: score capped at 100
  TC-R-012: Risk level mapping — 0→low, 40→medium, 60→high, 80→critical
  TC-R-013: Normal business-hours low-risk event scores 0
  TC-R-014: get_risk_summary aggregates correctly
  TC-R-015: Export operation adds 30 points
"""

import sys
from datetime import datetime
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.risk_engine import score_event, score_events, get_risk_summary


# ── Helpers ────────────────────────────────────────────────────────────────

def _event(**kwargs) -> dict:
    defaults = {
        "timestamp":     datetime(2026, 1, 10, 10, 0),  # 10 AM — business hours
        "username":      "user1",
        "db_name":       "APPDB",
        "action":        "SELECT",
        "object_name":   "ORDERS",
        "rows_affected": 5,
        "source_ip":     "192.168.1.50",
        "status":        "SUCCESS",
        "sql_text":      "SELECT * FROM ORDERS WHERE ID=1",
        "event_type":    "NORMAL_ACCESS",
    }
    return {**defaults, **kwargs}


# ── TC-R-001 ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize("hour", [0, 2, 3, 20, 22, 23])
def test_after_hours_rule(hour):
    """TC-R-001: After-hours access (before 6AM or after 8PM) adds ≥30 points."""
    rec    = _event(timestamp=datetime(2026, 1, 10, hour, 0))
    result = score_event(rec)
    assert result["risk_score"] >= 30
    codes  = [v["code"] for v in result["violations"]]
    assert "RULE-001" in codes


# ── TC-R-002 ───────────────────────────────────────────────────────────────

def test_critical_mass_select():
    """TC-R-002: SELECT ≥50,000 rows triggers critical rule (+50)."""
    rec    = _event(action="SELECT", rows_affected=75000)
    result = score_event(rec)
    assert result["risk_score"] >= 50
    codes  = [v["code"] for v in result["violations"]]
    assert "RULE-002" in codes


# ── TC-R-003 ───────────────────────────────────────────────────────────────

def test_large_mass_select():
    """TC-R-003: SELECT 10,000–49,999 rows triggers high rule (+25)."""
    rec    = _event(action="SELECT", rows_affected=15000)
    result = score_event(rec)
    assert result["risk_score"] >= 25
    codes  = [v["code"] for v in result["violations"]]
    assert "RULE-003" in codes


# ── TC-R-004 ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize("table", ["SALARY", "SSN_DATA", "CREDIT_CARD", "EMPLOYEE"])
def test_sensitive_table_access(table):
    """TC-R-004: Access to a sensitive table adds ≥20 points."""
    rec    = _event(object_name=table)
    result = score_event(rec)
    assert result["risk_score"] >= 20
    codes  = [v["code"] for v in result["violations"]]
    assert "RULE-004" in codes


# ── TC-R-005 ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize("action", ["DROP", "TRUNCATE", "GRANT", "REVOKE", "ALTER"])
def test_privileged_operation(action):
    """TC-R-005: Privileged action adds ≥25 points."""
    rec    = _event(action=action, object_name="SOME_TABLE")
    result = score_event(rec)
    assert result["risk_score"] >= 25
    codes  = [v["code"] for v in result["violations"]]
    assert "RULE-005" in codes


# ── TC-R-006 ───────────────────────────────────────────────────────────────

def test_privilege_escalation():
    """TC-R-006: GRANT DBA adds 40 points (escalation rule)."""
    rec = _event(
        action="GRANT",
        sql_text="GRANT DBA TO svc_new",
        object_name="SVC_NEW",
    )
    result = score_event(rec)
    assert result["risk_score"] >= 40
    codes  = [v["code"] for v in result["violations"]]
    assert "RULE-006" in codes


# ── TC-R-007 ───────────────────────────────────────────────────────────────

def test_failed_access():
    """TC-R-007: FAILED status adds 15 points."""
    rec    = _event(status="FAILED")
    result = score_event(rec)
    assert result["risk_score"] >= 15
    codes  = [v["code"] for v in result["violations"]]
    assert "RULE-007" in codes


# ── TC-R-008 ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize("user", ["UNKNOWN", "UNKNOWN_USER"])
def test_unknown_user(user):
    """TC-R-008: Unknown user adds 50 points."""
    rec    = _event(username=user)
    result = score_event(rec)
    assert result["risk_score"] >= 50
    codes  = [v["code"] for v in result["violations"]]
    assert "RULE-008" in codes


# ── TC-R-009 ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize("action,obj", [
    ("DELETE",   "AUDIT_TRAIL"),
    ("TRUNCATE", "AUDIT_LOG"),
    ("DROP",     "AUDIT_RECORDS"),
])
def test_audit_log_tampering(action, obj):
    """TC-R-009: Modifying audit tables adds ≥45 points."""
    rec    = _event(action=action, object_name=obj)
    result = score_event(rec)
    assert result["risk_score"] >= 45
    codes  = [v["code"] for v in result["violations"]]
    assert "RULE-009" in codes


# ── TC-R-010 ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize("ip", ["203.0.113.99", "198.51.100.50", "8.8.8.8"])
def test_external_ip(ip):
    """TC-R-010: External/public source IP adds 40 points."""
    rec    = _event(source_ip=ip)
    result = score_event(rec)
    assert result["risk_score"] >= 40
    codes  = [v["code"] for v in result["violations"]]
    assert "RULE-011" in codes


# ── TC-R-011 ───────────────────────────────────────────────────────────────

def test_score_capped_at_100():
    """TC-R-011: Risk score never exceeds 100 regardless of rule accumulation."""
    rec = _event(
        timestamp=datetime(2026, 1, 10, 2, 0),  # after-hours
        username="UNKNOWN",                       # unknown user
        action="GRANT",
        sql_text="GRANT DBA TO attacker",
        source_ip="203.0.113.1",                  # external IP
        rows_affected=100000,                     # mass select
        object_name="SALARY",                     # sensitive table
        status="FAILED",
    )
    result = score_event(rec)
    assert result["risk_score"] <= 100


# ── TC-R-012 ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize("score,expected_level", [
    (0,  "low"),
    (39, "low"),
    (40, "medium"),
    (59, "medium"),
    (60, "high"),
    (79, "high"),
    (80, "critical"),
    (100,"critical"),
])
def test_risk_level_mapping(score, expected_level):
    """TC-R-012: Correct risk_level string is assigned from numeric score."""
    from src.risk_engine import RISK_THRESHOLDS
    if score >= RISK_THRESHOLDS["critical"]:
        level = "critical"
    elif score >= RISK_THRESHOLDS["high"]:
        level = "high"
    elif score >= RISK_THRESHOLDS["medium"]:
        level = "medium"
    else:
        level = "low"
    assert level == expected_level


# ── TC-R-013 ───────────────────────────────────────────────────────────────

def test_normal_event_scores_zero():
    """TC-R-013: A clean, low-risk event scores 0."""
    rec = _event(
        timestamp=datetime(2026, 1, 10, 10, 0),
        username="user1",
        action="SELECT",
        object_name="ORDERS",
        rows_affected=3,
        source_ip="192.168.1.5",
        status="SUCCESS",
        sql_text="SELECT ID FROM ORDERS WHERE ID=1",
    )
    result = score_event(rec)
    assert result["risk_score"] == 0
    assert result["risk_level"] == "low"
    assert result["violations"] == []


# ── TC-R-014 ───────────────────────────────────────────────────────────────

def test_get_risk_summary():
    """TC-R-014: get_risk_summary correctly counts by severity level."""
    records = [
        {"risk_level": "critical", "violations": [1, 2]},
        {"risk_level": "critical", "violations": [1]},
        {"risk_level": "high",     "violations": [1]},
        {"risk_level": "medium",   "violations": []},
        {"risk_level": "low",      "violations": []},
    ]
    summary = get_risk_summary(records)
    assert summary["critical"] == 2
    assert summary["high"]     == 1
    assert summary["medium"]   == 1
    assert summary["low"]      == 1
    assert summary["total"]    == 5
    assert summary["total_violations"] == 4


# ── TC-R-015 ───────────────────────────────────────────────────────────────

def test_export_operation_scored():
    """TC-R-015: EXPORT action adds 30 points."""
    rec    = _event(action="EXPORT", object_name="EMPLOYEE")
    result = score_event(rec)
    assert result["risk_score"] >= 30
    codes  = [v["code"] for v in result["violations"]]
    assert "RULE-012" in codes
