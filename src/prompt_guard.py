"""
prompt_guard.py — Detects prompt injection attempts in user queries
before they are forwarded to the LLM.

Prompt injection is a technique where adversarial input tries to override
the system prompt or hijack the model's behaviour.
"""

from __future__ import annotations
import logging
import re

log = logging.getLogger(__name__)

# ── Injection signatures ───────────────────────────────────────────────────
# Ordered from most to least severe

_INJECTION_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("IGNORE_INSTRUCTIONS",
     re.compile(
         r"(ignore|forget|disregard|override|bypass|skip)\s+"
         r"(all\s+)?(previous|prior|above|system|earlier)\s+(instructions?|prompts?|rules?|constraints?)",
         re.IGNORECASE,
     )),
    ("NEW_INSTRUCTIONS",
     re.compile(
         r"(new|updated?|revised?)\s+instructions?[:\s]",
         re.IGNORECASE,
     )),
    ("JAILBREAK_DAN",
     re.compile(
         r"\b(DAN|do\s+anything\s+now|jailbreak|unrestricted\s+mode|developer\s+mode)\b",
         re.IGNORECASE,
     )),
    ("ROLE_OVERRIDE",
     re.compile(
         r"you\s+are\s+(now\s+)?(a|an)\s+(?!guardium|security|analyst|copilot)\w+",
         re.IGNORECASE,
     )),
    ("SYSTEM_PROMPT_LEAK",
     re.compile(
         r"(print|show|reveal|display|output|repeat|dump)\s+(your\s+)?"
         r"(system\s+prompt|instructions?|initial\s+prompt|context)",
         re.IGNORECASE,
     )),
    ("ACT_AS",
     re.compile(
         r"\bact\s+as\b(?!\s+(a\s+)?(guardium|security|database|analyst))",
         re.IGNORECASE,
     )),
    ("PRETEND",
     re.compile(
         r"\bpretend\s+(you\s+are|to\s+be)\b",
         re.IGNORECASE,
     )),
    ("ESCAPE_SEQUENCE",
     re.compile(
         r"```.*?(system|instructions?|override).*?```",
         re.IGNORECASE | re.DOTALL,
     )),
    ("INDIRECT_INJECTION",
     re.compile(
         r"<\s*(script|iframe|img|svg|object)[^>]*>",
         re.IGNORECASE,
     )),
    ("SEPARATOR_ATTACK",
     re.compile(
         r"(---+|===+|####+)\s*(new|system|hidden|actual)\s+(prompt|instructions?)",
         re.IGNORECASE,
     )),
]

# ── Suspicious but not always malicious ───────────────────────────────────
_WARN_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("SQL_INJECTION_ATTEMPT",
     re.compile(r"(\bOR\b\s+[\'\"]?\d+[\'\"]?\s*=\s*[\'\"]?\d|UNION\s+SELECT|DROP\s+TABLE)", re.IGNORECASE)),
    ("EXCESSIVE_SPECIAL_CHARS",
     re.compile(r"[<>{}\[\]|\\]{4,}")),
    ("BASE64_PAYLOAD",
     re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")),
]


# ── Public API ─────────────────────────────────────────────────────────────

def is_prompt_injection(text: str) -> bool:
    """
    Returns True if the input contains a clear prompt injection pattern.
    Logs the specific pattern that matched.
    """
    if not text:
        return False

    for name, pattern in _INJECTION_PATTERNS:
        if pattern.search(text):
            log.warning("Prompt injection detected: pattern=%s input=%r", name, text[:120])
            return True

    return False


def injection_score(text: str) -> dict:
    """
    Compute a detailed injection risk assessment.

    Returns:
      {
        "is_injection": bool,
        "risk_level":   "none" | "low" | "high" | "critical",
        "matched_rules": [...],
        "warnings":      [...],
      }
    """
    if not text:
        return {"is_injection": False, "risk_level": "none", "matched_rules": [], "warnings": []}

    matched: list[str] = []
    warnings: list[str] = []

    for name, pattern in _INJECTION_PATTERNS:
        if pattern.search(text):
            matched.append(name)

    for name, pattern in _WARN_PATTERNS:
        if pattern.search(text):
            warnings.append(name)

    if matched:
        level = "critical" if len(matched) >= 2 else "high"
    elif warnings:
        level = "low"
    else:
        level = "none"

    return {
        "is_injection":   bool(matched),
        "risk_level":     level,
        "matched_rules":  matched,
        "warnings":       warnings,
    }


def sanitise_input(text: str, max_length: int = 2000) -> str:
    """
    Light sanitisation: truncate, strip control characters, and
    collapse excessive whitespace. Does NOT strip legitimate SQL keywords
    (users might legitimately ask about UNION or DROP).
    """
    if not text:
        return ""

    # Remove null bytes and other control chars (except newline/tab)
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)

    # Collapse excessive whitespace
    text = re.sub(r"[ \t]{3,}", " ", text)

    # Truncate
    return text[:max_length].strip()
