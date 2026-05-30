"""
test_compliance.py — Unit tests for src/compliance_reporter.py

Test cases:
  TC-C-001: PCI DSS report generated with correct structure
  TC-C-002: SOX report flags financial table violations
  TC-C-003: GDPR report flags PII access
  TC-C-004: HIPAA report flags PHI access
  TC-C-005: NON-COMPLIANT status set when critical violations exist
  TC-C-006: COMPLIANT status when no relevant events
  TC-C-007: format_report_markdown produces valid Markdown
  TC-C-008: Invalid framework raises ValueError
  TC-C-009: top_violators sorted by risk score descending
  TC-C-010: Recommendations list is non-empty for each framework
"""

import sys
from datetime import date, datetime
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.compliance_reporter import generate_report, format_report_markdown, FRAMEWORKS


# ── Fixtures ───────────────────────────────────────────────────────────────

def _event(user, obj, action, rows, risk_score, risk_level="high"):
    return {
        "timestamp":    datetime(2026, 1, 10, 10, 0),
        "username":     user,
        "db_name":      "TESTDB",
        "action":       action,
        "object_name":  obj,
        "rows_affected":rows,
        "risk_score":   risk_score,
        "risk_level":   risk_level,
        "status":       "SUCCESS",
    }


SAMPLE_EVENTS = [
    _event("admin1", "CREDIT_CARD",  "SELECT", 10000, 80, "critical"),
    _event("user2",  "SALARY",       "UPDATE", 1,     60, "high"),
    _event("admin2", "AUDIT_LOG",    "DELETE", 500,   90, "critical"),
    _event("user3",  "EMPLOYEE",     "SELECT", 25000, 70, "high"),
    _event("svc",    "TRANSACTIONS", "SELECT", 5,     20, "low"),
]


# ── TC-C-001 ────────────────────────────────────────────────────────────────

def test_pci_report_structure():
    """TC-C-001: PCI DSS report must have required keys."""
    report = generate_report(SAMPLE_EVENTS, "PCI_DSS")
    required = [
        "framework", "status", "violations_summary",
        "top_violators", "affected_assets", "recommendations", "raw_events",
    ]
    for key in required:
        assert key in report, f"Missing key: {key}"


# ── TC-C-002 ────────────────────────────────────────────────────────────────

def test_sox_flags_financial_events():
    """TC-C-002: SOX report should flag SALARY UPDATE."""
    report = generate_report(SAMPLE_EVENTS, "SOX")
    assert report["violations_summary"]["total"] >= 1
    assert any("SALARY" in str(e.get("object_name", "")) for e in report["raw_events"])


# ── TC-C-003 ────────────────────────────────────────────────────────────────

def test_gdpr_flags_pii_access():
    """TC-C-003: GDPR report should flag EMPLOYEE table access."""
    report = generate_report(SAMPLE_EVENTS, "GDPR")
    assert report["violations_summary"]["total"] >= 1
    # Employee is PII
    flagged_objects = [e.get("object_name") for e in report["raw_events"]]
    assert "EMPLOYEE" in flagged_objects


# ── TC-C-004 ────────────────────────────────────────────────────────────────

def test_hipaa_report_generated():
    """TC-C-004: HIPAA report should not crash even with non-PHI sample data."""
    report = generate_report(SAMPLE_EVENTS, "HIPAA")
    assert "framework" in report
    assert "Health Insurance" in report["framework"]


# ── TC-C-005 ────────────────────────────────────────────────────────────────

def test_non_compliant_status_when_violations_exist():
    """TC-C-005: Status should be NON-COMPLIANT when high/critical events flagged."""
    report = generate_report(SAMPLE_EVENTS, "PCI_DSS")
    assert report["status"] == "NON-COMPLIANT"


# ── TC-C-006 ────────────────────────────────────────────────────────────────

def test_compliant_status_no_relevant_events():
    """TC-C-006: Status should be COMPLIANT when no events match the framework."""
    clean_events = [_event("user1", "ORDERS", "SELECT", 5, 0, "low")]
    report = generate_report(clean_events, "PCI_DSS")
    assert report["status"] == "COMPLIANT"


# ── TC-C-007 ────────────────────────────────────────────────────────────────

def test_format_report_markdown_contains_sections():
    """TC-C-007: Markdown report should contain all major section headers."""
    report = generate_report(SAMPLE_EVENTS, "PCI_DSS")
    md     = format_report_markdown(report)
    assert "# PCI DSS" in md
    assert "## Executive Summary" in md
    assert "## Violations Summary" in md
    assert "## Recommendations" in md
    assert "## Requirements Status" in md


# ── TC-C-008 ────────────────────────────────────────────────────────────────

def test_invalid_framework_raises():
    """TC-C-008: Unknown framework string should raise ValueError."""
    with pytest.raises(ValueError, match="Unknown framework"):
        generate_report(SAMPLE_EVENTS, "UNKNOWN_FW")


# ── TC-C-009 ────────────────────────────────────────────────────────────────

def test_top_violators_sorted_by_risk():
    """TC-C-009: Top violators should be ordered by max risk score descending."""
    report    = generate_report(SAMPLE_EVENTS, "PCI_DSS")
    violators = report["top_violators"]
    if len(violators) >= 2:
        assert violators[0]["max_risk_score"] >= violators[1]["max_risk_score"]


# ── TC-C-010 ────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("fw", ["PCI_DSS", "SOX", "GDPR", "HIPAA"])
def test_recommendations_non_empty(fw):
    """TC-C-010: Every framework should produce at least one recommendation."""
    report = generate_report(SAMPLE_EVENTS, fw)
    assert len(report["recommendations"]) >= 1
