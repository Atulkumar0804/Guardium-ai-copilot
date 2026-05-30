"""
compliance_reporter.py — Generates structured compliance reports
(PCI DSS, SOX, GDPR, HIPAA) from scored Guardium events.

The report text can be fed directly to the LLM for enrichment,
or used as a standalone structured report.
"""

from __future__ import annotations
import logging
from datetime import datetime, date
from typing import Any

from config.settings import SENSITIVE_TABLES

log = logging.getLogger(__name__)

# ── Compliance framework definitions ──────────────────────────────────────

FRAMEWORKS = {
    "PCI_DSS": {
        "full_name":    "PCI DSS v4.0",
        "focus":        "Payment Card Industry Data Security Standard",
        "sensitive_objects": {"CREDIT_CARD", "CARD_NUMBER", "CVV", "PAN", "PAYMENT"},
        "critical_actions":  {"SELECT", "EXPORT", "COPY"},
        "requirements": {
            "REQ-7":  "Restrict access to system components and cardholder data",
            "REQ-8":  "Identify users and authenticate access to system components",
            "REQ-10": "Log and monitor all access to system components and cardholder data",
        },
    },
    "SOX": {
        "full_name":    "Sarbanes-Oxley Act",
        "focus":        "Financial reporting integrity and internal controls",
        "sensitive_objects": {"FINANCIAL", "LEDGER", "ACCOUNT", "SALARY", "REVENUE", "AUDIT"},
        "critical_actions":  {"UPDATE", "DELETE", "TRUNCATE", "DROP"},
        "requirements": {
            "SEC-302": "CEO/CFO certification of financial statements",
            "SEC-404": "Internal controls over financial reporting",
            "SEC-802": "Criminal penalties for altering records",
        },
    },
    "GDPR": {
        "full_name":    "General Data Protection Regulation (EU) 2016/679",
        "focus":        "Protection of EU/EEA personal data",
        "sensitive_objects": {"SSN_DATA", "EMPLOYEE", "CUSTOMER", "PERSONAL", "PII"},
        "critical_actions":  {"SELECT", "EXPORT", "COPY", "DELETE"},
        "requirements": {
            "ART-5":  "Principles relating to processing of personal data",
            "ART-25": "Data protection by design and by default",
            "ART-32": "Security of processing",
            "ART-33": "Notification of personal data breach",
        },
    },
    "HIPAA": {
        "full_name":    "Health Insurance Portability and Accountability Act",
        "focus":        "Protected Health Information (PHI) security",
        "sensitive_objects": {"PATIENT", "DIAGNOSIS", "PRESCRIPTION", "MEDICAL", "PHI", "HEALTH"},
        "critical_actions":  {"SELECT", "UPDATE", "DELETE", "EXPORT"},
        "requirements": {
            "164.308": "Administrative safeguards",
            "164.312": "Technical safeguards",
            "164.314": "Organizational requirements",
        },
    },
}


# ── Helper functions ───────────────────────────────────────────────────────

def _filter_by_framework(events: list[dict], framework_key: str) -> list[dict]:
    fw = FRAMEWORKS[framework_key]
    sensitive = fw["sensitive_objects"]
    critical  = fw["critical_actions"]

    flagged = []
    for e in events:
        obj    = (e.get("object_name") or "").upper()
        action = (e.get("action") or "").upper()
        # Match if object name contains any sensitive keyword
        obj_match = any(s in obj for s in sensitive)
        act_match = action in critical
        if obj_match or act_match:
            flagged.append(e)
    return flagged


def _count_by_severity(violations: list[dict]) -> dict:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for v in violations:
        level = (v.get("risk_level") or "low").lower()
        counts[level] = counts.get(level, 0) + 1
    return counts


def _top_violators(events: list[dict], top_n: int = 5) -> list[dict]:
    from collections import Counter
    user_scores: dict[str, int] = {}
    for e in events:
        user = e.get("username", "UNKNOWN")
        user_scores[user] = max(user_scores.get(user, 0), e.get("risk_score", 0))
    return [
        {"username": u, "max_risk_score": s}
        for u, s in sorted(user_scores.items(), key=lambda x: -x[1])[:top_n]
    ]


def _affected_assets(events: list[dict]) -> list[str]:
    assets = set()
    for e in events:
        db  = e.get("db_name") or ""
        obj = e.get("object_name") or ""
        if db:
            assets.add(db)
        if obj:
            assets.add(obj)
    return sorted(assets)


# ── Report generator ───────────────────────────────────────────────────────

def generate_report(
    events: list[dict],
    framework: str = "PCI_DSS",
    period_start: date | None = None,
    period_end:   date | None = None,
) -> dict:
    """
    Generate a structured compliance report dict for the given framework.

    Returns a dict with keys:
      framework, period, executive_summary, violations_summary,
      top_violators, affected_assets, requirements_status, raw_events
    """
    framework = framework.upper()
    if framework not in FRAMEWORKS:
        raise ValueError(f"Unknown framework: {framework}. Choose from {list(FRAMEWORKS)}")

    fw_meta    = FRAMEWORKS[framework]
    flagged    = _filter_by_framework(events, framework)
    severity   = _count_by_severity(flagged)
    violators  = _top_violators(flagged)
    assets     = _affected_assets(flagged)

    period_str = ""
    if period_start and period_end:
        period_str = f"{period_start} to {period_end}"
    elif period_start:
        period_str = f"from {period_start}"
    else:
        period_str = "all available data"

    critical_count = severity["critical"] + severity["high"]
    status = "NON-COMPLIANT" if critical_count > 0 else "COMPLIANT"

    # Build human-readable summary sections
    violations_list = "\n".join(
        f"  - [{e.get('risk_level','?').upper()}] {e.get('username','?')} performed "
        f"{e.get('action','?')} on {e.get('object_name','?')} "
        f"at {e.get('timestamp','?')} — risk score {e.get('risk_score','?')}"
        for e in sorted(flagged, key=lambda x: -(x.get("risk_score") or 0))[:20]
    )

    violators_text = "\n".join(
        f"  {i+1}. {v['username']} — max risk score {v['max_risk_score']}"
        for i, v in enumerate(violators)
    )

    requirements_status = {
        req_id: ("FAILED" if critical_count > 0 else "PASSED")
        for req_id in fw_meta["requirements"]
    }

    report = {
        "framework":     fw_meta["full_name"],
        "focus":         fw_meta["focus"],
        "period":        period_str,
        "status":        status,
        "generated_at":  datetime.utcnow().isoformat(),
        "executive_summary": (
            f"{fw_meta['full_name']} Assessment — {status}\n"
            f"Period: {period_str}\n"
            f"Total events analysed: {len(events)}\n"
            f"Flagged events: {len(flagged)}\n"
            f"Critical/High violations: {critical_count}\n"
            f"Affected assets: {', '.join(assets[:10]) or 'None'}"
        ),
        "violations_summary": {
            "total":    len(flagged),
            "critical": severity["critical"],
            "high":     severity["high"],
            "medium":   severity["medium"],
            "low":      severity["low"],
        },
        "violations_detail": violations_list or "No violations found.",
        "top_violators":  violators,
        "affected_assets": assets,
        "requirements_status": requirements_status,
        "recommendations": _build_recommendations(framework, severity, violators),
        "raw_events": flagged[:50],
    }
    return report


def _build_recommendations(
    framework: str, severity: dict, violators: list[dict]
) -> list[str]:
    recs = []
    if severity["critical"] > 0:
        recs.append("Immediately investigate and remediate all CRITICAL violations.")
    if severity["high"] > 0:
        recs.append("Review and escalate HIGH severity events within 24 hours.")
    if violators:
        top = violators[0]["username"]
        recs.append(f"Conduct account review for high-risk user: {top}.")

    if framework == "PCI_DSS":
        recs += [
            "Enable column-level encryption for cardholder data tables.",
            "Implement tokenisation for PAN storage.",
            "Restrict database access to only necessary personnel (least privilege).",
            "Configure Guardium S-TAP to monitor all cardholder data access in real time.",
        ]
    elif framework == "SOX":
        recs += [
            "Enforce segregation of duties — no single user should have read+write on financial tables.",
            "Enable immutable audit trails for all financial record modifications.",
            "Implement change management controls for schema alterations.",
        ]
    elif framework == "GDPR":
        recs += [
            "Document lawful basis for all PII processing activities.",
            "Implement data minimisation — only select necessary columns.",
            "Configure data retention policies and automated purge schedules.",
            "Notify DPO of any high-volume PII access events within 72 hours.",
        ]
    elif framework == "HIPAA":
        recs += [
            "Enforce role-based access control (RBAC) for all PHI tables.",
            "Enable automatic session timeouts for database clients.",
            "Implement audit controls (164.312.b) — review logs weekly.",
            "Conduct annual risk assessment per 164.308(a)(1).",
        ]

    return recs


def format_report_markdown(report: dict) -> str:
    """Convert a report dict to a nicely formatted Markdown string."""
    lines = [
        f"# {report['framework']} Compliance Report",
        f"**Status:** {report['status']}  |  **Period:** {report['period']}  |  **Generated:** {report['generated_at']}",
        "",
        "## Executive Summary",
        f"```\n{report['executive_summary']}\n```",
        "",
        "## Violations Summary",
        f"| Severity | Count |",
        f"|----------|-------|",
        f"| Critical | {report['violations_summary']['critical']} |",
        f"| High     | {report['violations_summary']['high']} |",
        f"| Medium   | {report['violations_summary']['medium']} |",
        f"| Low      | {report['violations_summary']['low']} |",
        f"| **Total**| **{report['violations_summary']['total']}** |",
        "",
        "## Top Violators",
    ]
    for v in report["top_violators"]:
        lines.append(f"- **{v['username']}** — risk score {v['max_risk_score']}")

    lines += [
        "",
        "## Affected Assets",
        ", ".join(report["affected_assets"]) or "_None_",
        "",
        "## Violation Details",
        f"```\n{report['violations_detail']}\n```",
        "",
        "## Requirements Status",
    ]
    for req, status in report["requirements_status"].items():
        icon = "✅" if status == "PASSED" else "❌"
        lines.append(f"- {icon} `{req}` — {status}")

    lines += [
        "",
        "## Recommendations",
    ]
    for i, rec in enumerate(report["recommendations"], 1):
        lines.append(f"{i}. {rec}")

    return "\n".join(lines)
