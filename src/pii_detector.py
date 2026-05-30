"""
pii_detector.py — Detects and masks Personally Identifiable Information (PII)
in text before sending to the LLM, preventing data leakage.

Uses regex patterns for: PAN (credit cards), SSN, Aadhaar, email, phone,
UK NIN, passport numbers, and generic numeric PII.
"""

from __future__ import annotations
import re
import logging

log = logging.getLogger(__name__)

# ── Regex patterns ─────────────────────────────────────────────────────────

_PATTERNS: list[tuple[str, re.Pattern, str]] = [
    # Credit/Debit card PAN — 13-19 digits, optional spaces/dashes
    (
        "CREDIT_CARD",
        re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|[25][1-7][0-9]{14}|6(?:011|5[0-9]{2})[0-9]{12}|3[47][0-9]{13}|3(?:0[0-5]|[68][0-9])[0-9]{11}|(?:2131|1800|35\d{3})\d{11})\b"),
        "****-****-****-[CARD_MASKED]",
    ),
    # US Social Security Number
    (
        "SSN",
        re.compile(r"\b(?!000|666|9\d{2})\d{3}[-\s]?(?!00)\d{2}[-\s]?(?!0000)\d{4}\b"),
        "[SSN_MASKED]",
    ),
    # Indian Aadhaar (12 digits, may have spaces every 4 digits)
    (
        "AADHAAR",
        re.compile(r"\b[2-9]{1}[0-9]{3}\s?[0-9]{4}\s?[0-9]{4}\b"),
        "[AADHAAR_MASKED]",
    ),
    # Email addresses
    (
        "EMAIL",
        re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Z|a-z]{2,}\b"),
        "[EMAIL_MASKED]",
    ),
    # US/International phone numbers
    (
        "PHONE",
        re.compile(r"(?<!\d)(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]?\d{3}[-.\s]?\d{4}(?!\d)"),
        "[PHONE_MASKED]",
    ),
    # UK National Insurance Number
    (
        "UK_NIN",
        re.compile(r"\b[A-CEGHJ-PR-TW-Z]{1}[A-CEGHJ-NPR-TW-Z]{1}[0-9]{6}[A-D\s]?\b"),
        "[UK_NIN_MASKED]",
    ),
    # Passport number (generic alphanumeric 6-9 chars)
    (
        "PASSPORT",
        re.compile(r"\b[A-Z]{1,2}[0-9]{6,7}\b"),
        "[PASSPORT_MASKED]",
    ),
    # IPv4 addresses (mask last octet)
    (
        "IPV4",
        re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}\b"),
        r"\1.XXX",
    ),
]


# ── Core masking function ──────────────────────────────────────────────────

def mask_pii(text: str, log_findings: bool = True) -> str:
    """
    Scan `text` for PII patterns and replace them with safe placeholders.
    Returns the sanitised text.
    """
    if not text:
        return text

    masked = text
    found: list[str] = []

    for label, pattern, replacement in _PATTERNS:
        new_text, count = pattern.subn(replacement, masked)
        if count > 0:
            found.append(f"{label}({count})")
            masked = new_text

    if found and log_findings:
        log.warning("PII detected and masked: %s", ", ".join(found))

    return masked


def detect_pii(text: str) -> list[dict]:
    """
    Return a list of PII findings (type + position) without modifying the text.
    Useful for audit logging.
    """
    findings = []
    for label, pattern, _ in _PATTERNS:
        for match in pattern.finditer(text):
            findings.append({
                "type":  label,
                "start": match.start(),
                "end":   match.end(),
                "value": "[REDACTED]",
            })
    return findings


def has_pii(text: str) -> bool:
    """Quick check: does the text contain any PII?"""
    return bool(detect_pii(text))


def mask_dataframe_column(series: "pd.Series") -> "pd.Series":
    """
    Apply PII masking to every string value in a pandas Series.
    Used to scrub sensitive columns in dashboard dataframes before display.
    """
    import pandas as pd
    return series.apply(
        lambda v: mask_pii(str(v), log_findings=False) if pd.notna(v) else v
    )


def mask_display_df(df: "pd.DataFrame", role: str = "viewer") -> "pd.DataFrame":
    """
    Return a display-safe copy of df with PII columns masked.
    Admin and analyst roles see full data; viewer/auditor roles get masked data.
    """
    import pandas as pd
    if role in ("admin", "analyst"):
        return df.copy()

    masked = df.copy()
    _pii_cols = {"source_ip", "sql_text", "os_user", "session_id"}
    for col in masked.columns:
        if col in _pii_cols or "ssn" in col.lower() or "card" in col.lower():
            if masked[col].dtype == object:
                masked[col] = mask_dataframe_column(masked[col])
    return masked


def redact_sql(sql: str) -> str:
    """
    Redact literal values from SQL text before logging or embedding,
    replacing quoted strings and numbers in WHERE clauses.
    """
    # Replace single-quoted string literals
    sql = re.sub(r"'[^']*'", "'[REDACTED]'", sql)
    # Replace numeric literals in WHERE/SET/VALUES contexts
    sql = re.sub(r"(?<=[=><,\s(])\d+(?=[,\s);])", "[NUM]", sql)
    return mask_pii(sql)
