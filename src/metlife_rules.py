"""
metlife_rules.py — MetLife-specific risk rules extending the base engine.

MetLife is subject to:
  - HIPAA  : Protected Health Information (PHI) in claims, policies, members
  - SOX    : Financial reporting integrity (publicly listed NYSE: MET)
  - PCI DSS: Premium payment processing
  - NYDFS  : New York Department of Financial Services Cybersecurity Regulation (23 NYCRR 500)
  - CCPA   : California Consumer Privacy Act

All MetLife-specific tables, rules, and violation codes live here so the
base engine remains framework-agnostic.
"""

from __future__ import annotations
from datetime import datetime

# ── MetLife sensitive table catalogue ────────────────────────────────────────

PHI_TABLES = {
    # Member / Beneficiary
    "MEMBER", "BENEFICIARY", "INSURED", "SUBSCRIBER", "DEPENDENT",
    "MEMBER_DEMOGRAPHICS", "MEMBER_ELIGIBILITY",
    # Clinical / Medical
    "CLAIM", "CLAIM_DETAIL", "CLAIM_LINE", "DIAGNOSIS", "PROCEDURE",
    "PRESCRIPTION", "MEDICATION", "TREATMENT", "AUTHORIZATION",
    "CLINICAL_NOTE", "LAB_RESULT", "MENTAL_HEALTH", "SUBSTANCE_ABUSE",
    # Financial
    "POLICY", "POLICY_DETAIL", "PREMIUM", "PAYMENT", "BILLING",
    "FINANCIAL_ACCOUNT", "BANK_ACCOUNT", "BENEFICIARY_PAYOUT",
    # Identity
    "SSN_DATA", "MEMBER_ID", "POLICY_NUMBER", "TAX_ID",
}

SOX_TABLES = {
    "GENERAL_LEDGER", "JOURNAL_ENTRY", "FINANCIAL_STATEMENT",
    "REVENUE", "EXPENSE", "AUDIT_LOG", "AUDIT_TRAIL",
    "CONTROL_LOG", "SEGREGATION_CONTROL", "RESERVE_CALCULATION",
    "ACTUARIAL_DATA", "LOSS_RESERVE",
}

PCI_TABLES = {
    "CREDIT_CARD", "PAYMENT_CARD", "CARD_TRANSACTION",
    "CARDHOLDER", "PAN_DATA", "CVV_DATA",
}

# Combined sensitive table list for the UI
ALL_SENSITIVE = PHI_TABLES | SOX_TABLES | PCI_TABLES

# ── NYDFS 23 NYCRR 500 privileged accounts that must be tracked ──────────────
PRIVILEGED_ACCOUNTS = {
    "DBA", "DBADMIN", "SYSADMIN", "SA", "ROOT", "ORACLE",
    "SYS", "SYSTEM", "SYSDBA", "ADMIN", "ADMINISTRATOR",
}

# ── MetLife-specific scoring rules ───────────────────────────────────────────

def rule_phi_access(rec: dict, violations: list) -> int:
    """HIPAA 45 CFR §164.312 — Access to Protected Health Information."""
    obj = (rec.get("object_name") or "").upper()
    if any(phi in obj for phi in PHI_TABLES):
        rows = rec.get("rows_affected", 0)
        score = 25
        desc  = f"HIPAA PHI access: {obj}"
        if rows >= 1000:
            score += 20
            desc += f" ({rows:,} records — bulk PHI extraction risk)"
        violations.append({
            "code":        "ML-HIPAA-001",
            "description": desc,
            "severity":    "critical" if rows >= 1000 else "high",
            "policy":      "HIPAA Minimum Necessary Standard (45 CFR §164.502(b))",
            "regulation":  "HIPAA",
        })
        return score
    return 0


def rule_phi_bulk_export(rec: dict, violations: list) -> int:
    """HIPAA — bulk PHI export is a potential breach (>500 individuals triggers HIPAA breach reporting)."""
    obj    = (rec.get("object_name") or "").upper()
    action = (rec.get("action") or "").upper()
    rows   = rec.get("rows_affected", 0)
    if any(phi in obj for phi in PHI_TABLES) and action in ("SELECT", "EXPORT") and rows >= 500:
        violations.append({
            "code":        "ML-HIPAA-002",
            "description": f"Bulk PHI export of {rows:,} records from {obj} — potential HIPAA breach notification required (>500 individuals).",
            "severity":    "critical",
            "policy":      "HIPAA Breach Notification Rule (45 CFR §164.400)",
            "regulation":  "HIPAA",
        })
        return 45
    return 0


def rule_mental_health_substance(rec: dict, violations: list) -> int:
    """42 CFR Part 2 — Substance abuse & mental health records have stricter protection than general PHI."""
    obj = (rec.get("object_name") or "").upper()
    if any(k in obj for k in ("MENTAL_HEALTH", "SUBSTANCE_ABUSE", "BEHAVIORAL")):
        violations.append({
            "code":        "ML-HIPAA-003",
            "description": f"Access to highly sensitive mental health/substance abuse records: {obj}. Requires special authorisation beyond standard HIPAA.",
            "severity":    "critical",
            "policy":      "42 CFR Part 2 — Confidentiality of SUD Patient Records",
            "regulation":  "HIPAA+42CFR",
        })
        return 50
    return 0


def rule_sox_financial_integrity(rec: dict, violations: list) -> int:
    """SOX §302/§404 — Unauthorised changes to financial records."""
    obj    = (rec.get("object_name") or "").upper()
    action = (rec.get("action") or "").upper()
    if any(sox in obj for sox in SOX_TABLES) and action in ("UPDATE", "DELETE", "TRUNCATE", "DROP", "INSERT"):
        violations.append({
            "code":        "ML-SOX-001",
            "description": f"SOX violation: {action} on financial table {obj} may compromise reporting integrity.",
            "severity":    "critical",
            "policy":      "SOX §404 — Management Assessment of Internal Controls",
            "regulation":  "SOX",
        })
        return 40
    return 0


def rule_sox_audit_trail(rec: dict, violations: list) -> int:
    """SOX §802 — Altering or destroying audit records is a federal crime."""
    obj    = (rec.get("object_name") or "").upper()
    action = (rec.get("action") or "").upper()
    if any(k in obj for k in ("AUDIT", "CONTROL_LOG", "JOURNAL")) and \
       action in ("DELETE", "UPDATE", "TRUNCATE", "DROP"):
        violations.append({
            "code":        "ML-SOX-002",
            "description": f"SOX §802 violation: {action} on audit/control table {obj}. Destruction of financial records carries criminal penalties.",
            "severity":    "critical",
            "policy":      "SOX §802 — Criminal Penalties for Altering Records",
            "regulation":  "SOX",
        })
        return 55
    return 0


def rule_nydfs_privileged_access(rec: dict, violations: list) -> int:
    """NYDFS 23 NYCRR 500.07 — Privileged account access must be logged and reviewed."""
    username = (rec.get("username") or "").upper()
    os_user  = (rec.get("os_user") or "").upper()
    if any(priv in username or priv in os_user for priv in PRIVILEGED_ACCOUNTS):
        ts: datetime | None = rec.get("timestamp")
        after_hours = ts and (ts.hour >= 20 or ts.hour < 6)
        if after_hours:
            violations.append({
                "code":        "ML-NYDFS-001",
                "description": f"NYDFS 500.07: Privileged account '{username}' accessed database outside business hours. Must be reviewed within 24 hours.",
                "severity":    "high",
                "policy":      "NYDFS 23 NYCRR §500.07 — Access Privileges",
                "regulation":  "NYDFS",
            })
            return 30
    return 0


def rule_cross_database_access(rec: dict, violations: list) -> int:
    """Detect when a single user accesses both PHI and financial databases in the same session."""
    db   = (rec.get("db_name") or "").upper()
    obj  = (rec.get("object_name") or "").upper()
    user = (rec.get("username") or "").upper()
    phi_db  = any(p in db for p in ("CLAIMS", "MEMBERS", "CLINICAL", "HEALTH"))
    fin_db  = any(f in db for f in ("FINANCE", "GL", "LEDGER", "RESERVE"))
    if phi_db and any(sox in obj for sox in SOX_TABLES):
        violations.append({
            "code":        "ML-SEG-001",
            "description": f"Segregation of duties violation: user '{user}' accessed both PHI and financial objects in one session.",
            "severity":    "high",
            "policy":      "MetLife Segregation of Duties Policy",
            "regulation":  "SOX+HIPAA",
        })
        return 35
    return 0


def rule_pci_cardholder_data(rec: dict, violations: list) -> int:
    """PCI DSS Req 7 — Access to cardholder data environment."""
    obj  = (rec.get("object_name") or "").upper()
    rows = rec.get("rows_affected", 0)
    if any(pci in obj for pci in PCI_TABLES):
        score = 30
        if rows > 100:
            violations.append({
                "code":        "ML-PCI-001",
                "description": f"PCI DSS: Access to cardholder data {obj} — {rows:,} records. Verify access is authorised and necessary.",
                "severity":    "critical" if rows > 1000 else "high",
                "policy":      "PCI DSS v4.0 Requirement 7.2 — Least-Privilege Access",
                "regulation":  "PCI_DSS",
            })
            score += 20
        return score
    return 0


def rule_service_account_interactive(rec: dict, violations: list) -> int:
    """Service accounts should never be used for interactive (human) sessions."""
    username = (rec.get("username") or "").upper()
    app      = (rec.get("app_name") or "").upper()
    is_svc   = username.startswith("SVC_") or username.startswith("SERVICE")
    is_interactive = any(tool in app for tool in ("SQL*PLUS", "SSMS", "TOAD", "DBEAVER", "NAVICAT"))
    if is_svc and is_interactive:
        violations.append({
            "code":        "ML-IAM-001",
            "description": f"Service account '{username}' used interactively via {app}. Service accounts must only be used by automated processes.",
            "severity":    "high",
            "policy":      "MetLife IAM Policy — Service Account Controls",
            "regulation":  "NYDFS",
        })
        return 35
    return 0


def rule_off_hours_claims_access(rec: dict, violations: list) -> int:
    """Claims data accessed outside processing windows is a major HIPAA risk."""
    obj = (rec.get("object_name") or "").upper()
    ts: datetime | None = rec.get("timestamp")
    if "CLAIM" in obj and ts and (ts.hour >= 22 or ts.hour < 5):
        violations.append({
            "code":        "ML-HIPAA-004",
            "description": f"Claims data accessed at {ts.strftime('%H:%M')} — far outside claims processing window (5 AM – 10 PM).",
            "severity":    "critical",
            "policy":      "MetLife Claims Data Access Policy + HIPAA Minimum Necessary",
            "regulation":  "HIPAA",
        })
        return 40
    return 0


# ── MetLife rule registry ─────────────────────────────────────────────────────

METLIFE_RULES = [
    rule_phi_access,
    rule_phi_bulk_export,
    rule_mental_health_substance,
    rule_sox_financial_integrity,
    rule_sox_audit_trail,
    rule_nydfs_privileged_access,
    rule_cross_database_access,
    rule_pci_cardholder_data,
    rule_service_account_interactive,
    rule_off_hours_claims_access,
]


def score_metlife(rec: dict) -> dict:
    """
    Run MetLife-specific rules on top of the base risk score.
    Call this AFTER base score_event() to get the combined score.
    """
    from src.risk_engine import score_event
    base = score_event(rec)

    ml_violations: list[dict] = []
    ml_score = 0
    for rule in METLIFE_RULES:
        ml_score += rule(rec, ml_violations)

    combined_score = min(base["risk_score"] + ml_score, 100)
    all_violations = base["violations"] + ml_violations

    # Re-determine risk level from combined score
    if combined_score >= 80:   level = "critical"
    elif combined_score >= 60: level = "high"
    elif combined_score >= 40: level = "medium"
    else:                      level = "low"

    return {
        **base,
        "risk_score":     combined_score,
        "risk_level":     level,
        "violations":     all_violations,
        "ml_violations":  ml_violations,
        "regulations":    list({v.get("regulation","") for v in ml_violations if v.get("regulation")}),
    }


def score_events_metlife(records: list[dict]) -> list[dict]:
    return [score_metlife(r) for r in records]
