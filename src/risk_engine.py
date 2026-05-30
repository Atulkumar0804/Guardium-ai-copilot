"""
risk_engine.py — Rule-based risk scoring for Guardium events.

Each rule contributes a score delta and may produce a violation record.
The final score is clamped to [0, 100].
"""

from __future__ import annotations
from datetime import datetime
from typing import Any

from config.settings import (
    RISK_THRESHOLDS,
    SENSITIVE_TABLES,
    PRIVILEGED_ACTIONS,
    AFTER_HOURS_START,
    AFTER_HOURS_END,
    MASS_SELECT_ROWS,
    CRITICAL_SELECT_ROWS,
)


# ── Individual rule functions ──────────────────────────────────────────────

def _rule_after_hours(rec: dict, violations: list) -> int:
    ts: datetime | None = rec.get("timestamp")
    if ts and (ts.hour >= AFTER_HOURS_START or ts.hour < AFTER_HOURS_END):
        violations.append({
            "code":        "RULE-001",
            "description": f"Database access at {ts.strftime('%H:%M')} (outside business hours).",
            "severity":    "high",
            "policy":      "After-Hours Access Policy",
        })
        return 30
    return 0


def _rule_mass_select(rec: dict, violations: list) -> int:
    rows = rec.get("rows_affected", 0)
    action = rec.get("action", "")
    if action == "SELECT" and rows >= CRITICAL_SELECT_ROWS:
        violations.append({
            "code":        "RULE-002",
            "description": f"Mass data extraction: {rows:,} rows selected (critical threshold).",
            "severity":    "critical",
            "policy":      "Data Exfiltration Prevention Policy",
        })
        return 50
    if action == "SELECT" and rows >= MASS_SELECT_ROWS:
        violations.append({
            "code":        "RULE-003",
            "description": f"Large SELECT: {rows:,} rows selected.",
            "severity":    "high",
            "policy":      "Data Exfiltration Prevention Policy",
        })
        return 25
    return 0


def _rule_sensitive_table(rec: dict, violations: list) -> int:
    obj = (rec.get("object_name") or "").upper()
    if obj in SENSITIVE_TABLES:
        violations.append({
            "code":        "RULE-004",
            "description": f"Access to sensitive table: {obj}.",
            "severity":    "high",
            "policy":      "Sensitive Data Access Policy",
        })
        return 20
    return 0


def _rule_privileged_operation(rec: dict, violations: list) -> int:
    action = (rec.get("action") or "").upper()
    if action in PRIVILEGED_ACTIONS:
        violations.append({
            "code":        "RULE-005",
            "description": f"Privileged operation performed: {action}.",
            "severity":    "high",
            "policy":      "Privileged Access Management Policy",
        })
        return 25
    return 0


def _rule_privilege_escalation(rec: dict, violations: list) -> int:
    sql = (rec.get("sql_text") or "").upper()
    action = (rec.get("action") or "").upper()
    # GRANT DBA or GRANT ADMIN
    if action == "GRANT" and ("DBA" in sql or "ADMIN" in sql or "SYSADM" in sql):
        violations.append({
            "code":        "RULE-006",
            "description": "Privilege escalation detected: DBA/ADMIN role granted.",
            "severity":    "critical",
            "policy":      "Privilege Escalation Prevention Policy",
        })
        return 40
    return 0


def _rule_failed_access(rec: dict, violations: list) -> int:
    if rec.get("status") == "FAILED":
        violations.append({
            "code":        "RULE-007",
            "description": "Failed access attempt detected.",
            "severity":    "medium",
            "policy":      "Access Control Policy",
        })
        return 15
    return 0


def _rule_unknown_user(rec: dict, violations: list) -> int:
    username = (rec.get("username") or "").upper()
    if username in ("UNKNOWN", "UNKNOWN_USER", ""):
        violations.append({
            "code":        "RULE-008",
            "description": "Activity from unidentified / unknown user account.",
            "severity":    "critical",
            "policy":      "Identity Governance Policy",
        })
        return 50
    return 0


def _rule_audit_log_tampering(rec: dict, violations: list) -> int:
    obj    = (rec.get("object_name") or "").upper()
    action = (rec.get("action") or "").upper()
    if "AUDIT" in obj and action in ("DELETE", "TRUNCATE", "DROP", "UPDATE"):
        violations.append({
            "code":        "RULE-009",
            "description": f"Audit trail manipulation: {action} on {obj}.",
            "severity":    "critical",
            "policy":      "Audit Integrity Policy",
        })
        return 45
    return 0


def _rule_suspicious_object_name(rec: dict, violations: list) -> int:
    obj = (rec.get("object_name") or "").upper()
    sql = (rec.get("sql_text") or "").upper()
    suspicious_patterns = ["BACKDOOR", "ROOTKIT", "SHADOW", "EXPLOIT", "SHELL"]
    for pattern in suspicious_patterns:
        if pattern in obj or pattern in sql:
            violations.append({
                "code":        "RULE-010",
                "description": f"Suspicious object/SQL keyword detected: {pattern}.",
                "severity":    "critical",
                "policy":      "Threat Detection Policy",
            })
            return 45
    return 0


def _rule_external_ip(rec: dict, violations: list) -> int:
    ip = (rec.get("source_ip") or "")
    # Simple heuristic: RFC-1918 and localhost are "internal"
    internal_prefixes = (
        "10.", "172.16.", "172.17.", "172.18.", "172.19.",
        "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
        "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
        "172.30.", "172.31.", "192.168.", "127.", "::1",
    )
    if ip and not any(ip.startswith(p) for p in internal_prefixes):
        violations.append({
            "code":        "RULE-011",
            "description": f"Database access from external/public IP: {ip}.",
            "severity":    "critical",
            "policy":      "Network Access Control Policy",
        })
        return 40
    return 0


def _rule_export_operation(rec: dict, violations: list) -> int:
    action = (rec.get("action") or "").upper()
    if action == "EXPORT":
        violations.append({
            "code":        "RULE-012",
            "description": "Data export operation detected.",
            "severity":    "high",
            "policy":      "Data Loss Prevention Policy",
        })
        return 30
    return 0


# ── Rule registry ──────────────────────────────────────────────────────────

RULES = [
    _rule_after_hours,
    _rule_mass_select,
    _rule_sensitive_table,
    _rule_privileged_operation,
    _rule_privilege_escalation,
    _rule_failed_access,
    _rule_unknown_user,
    _rule_audit_log_tampering,
    _rule_suspicious_object_name,
    _rule_external_ip,
    _rule_export_operation,
]


# ── Public API ─────────────────────────────────────────────────────────────

def score_event(rec: dict) -> dict:
    """
    Apply all rules to a single parsed event record.
    Returns the original record augmented with:
      - risk_score  (0–100)
      - risk_level  (low / medium / high / critical)
      - violations  (list of violation dicts)
    """
    violations: list[dict] = []
    total_score = 0

    for rule in RULES:
        total_score += rule(rec, violations)

    total_score = min(total_score, 100)

    if total_score >= RISK_THRESHOLDS["critical"]:
        level = "critical"
    elif total_score >= RISK_THRESHOLDS["high"]:
        level = "high"
    elif total_score >= RISK_THRESHOLDS["medium"]:
        level = "medium"
    else:
        level = "low"

    return {
        **rec,
        "risk_score": total_score,
        "risk_level": level,
        "violations": violations,
    }


def score_events(records: list[dict]) -> list[dict]:
    """Score a batch of records."""
    return [score_event(r) for r in records]


def get_risk_summary(scored_records: list[dict]) -> dict:
    """Aggregate risk counts from a list of scored records."""
    summary: dict[str, Any] = {
        "total":    len(scored_records),
        "critical": 0,
        "high":     0,
        "medium":   0,
        "low":      0,
        "total_violations": 0,
    }
    for rec in scored_records:
        level = rec.get("risk_level", "low")
        summary[level] = summary.get(level, 0) + 1
        summary["total_violations"] += len(rec.get("violations", []))
    return summary
