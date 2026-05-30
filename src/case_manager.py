# -*- coding: utf-8 -*-
"""
Security investigation case management.

Cases are persisted as a JSON file in data/cases.json so they survive
dashboard restarts without requiring a database. Status workflow:
  OPEN -> INVESTIGATING -> PENDING_REVIEW -> RESOLVED | CLOSED
"""

import json
import uuid
from datetime import datetime
from pathlib import Path
from typing import Optional

_CASES_FILE = Path("data/cases.json")

VALID_STATUSES = ("OPEN", "INVESTIGATING", "PENDING_REVIEW", "RESOLVED", "CLOSED")
VALID_SEVERITIES = ("critical", "high", "medium", "low")


# ── Persistence helpers ───────────────────────────────────────────────────

def _load() -> list[dict]:
    if _CASES_FILE.exists():
        try:
            return json.loads(_CASES_FILE.read_text(encoding="utf-8"))
        except Exception:
            return []
    return []


def _save(cases: list[dict]) -> None:
    _CASES_FILE.parent.mkdir(parents=True, exist_ok=True)
    _CASES_FILE.write_text(
        json.dumps(cases, indent=2, default=str, ensure_ascii=False),
        encoding="utf-8",
    )


# ── CRUD ──────────────────────────────────────────────────────────────────

def create_case(
    title:          str,
    description:    str,
    severity:       str,
    assignee:       str,
    related_user:   str = "",
    related_events: Optional[list] = None,
) -> dict:
    """Create a new investigation case and persist it."""
    severity = severity.lower()
    if severity not in VALID_SEVERITIES:
        severity = "medium"

    case = {
        "id":              str(uuid.uuid4())[:8].upper(),
        "title":           title,
        "description":     description,
        "severity":        severity,
        "status":          "OPEN",
        "assignee":        assignee,
        "related_user":    related_user,
        "related_events":  related_events or [],
        "notes":           [],
        "created_at":      datetime.now().isoformat(),
        "updated_at":      datetime.now().isoformat(),
    }
    cases = _load()
    cases.append(case)
    _save(cases)
    return case


def get_all_cases(status_filter: Optional[str] = None) -> list[dict]:
    """Return all cases, optionally filtered by status."""
    cases = _load()
    if status_filter:
        cases = [c for c in cases if c.get("status") == status_filter.upper()]
    # Sort: open/investigating first, then by created_at desc
    _order = {s: i for i, s in enumerate(VALID_STATUSES)}
    cases.sort(key=lambda c: (_order.get(c.get("status",""), 9),
                               -(c.get("created_at") or "").__hash__()))
    return cases


def get_case(case_id: str) -> Optional[dict]:
    return next((c for c in _load() if c["id"] == case_id), None)


def update_status(case_id: str, status: str) -> bool:
    status = status.upper()
    if status not in VALID_STATUSES:
        return False
    cases = _load()
    for c in cases:
        if c["id"] == case_id:
            c["status"]     = status
            c["updated_at"] = datetime.now().isoformat()
            _save(cases)
            return True
    return False


def add_note(case_id: str, author: str, note: str) -> bool:
    cases = _load()
    for c in cases:
        if c["id"] == case_id:
            c["notes"].append({
                "author":    author,
                "note":      note,
                "timestamp": datetime.now().isoformat(),
            })
            c["updated_at"] = datetime.now().isoformat()
            _save(cases)
            return True
    return False


def attach_events(case_id: str, event_ids: list) -> bool:
    cases = _load()
    for c in cases:
        if c["id"] == case_id:
            existing = set(c.get("related_events") or [])
            c["related_events"] = list(existing | set(event_ids))
            c["updated_at"] = datetime.now().isoformat()
            _save(cases)
            return True
    return False


def delete_case(case_id: str) -> bool:
    cases = _load()
    new   = [c for c in cases if c["id"] != case_id]
    if len(new) == len(cases):
        return False
    _save(new)
    return True


# ── Summary stats ─────────────────────────────────────────────────────────

def case_summary() -> dict:
    cases = _load()
    counts = {s: 0 for s in VALID_STATUSES}
    for c in cases:
        counts[c.get("status", "OPEN")] = counts.get(c.get("status","OPEN"), 0) + 1
    return {
        "total":  len(cases),
        "open":   counts["OPEN"] + counts["INVESTIGATING"],
        "review": counts["PENDING_REVIEW"],
        "closed": counts["RESOLVED"] + counts["CLOSED"],
        "by_severity": {
            sev: sum(1 for c in cases if c.get("severity") == sev)
            for sev in VALID_SEVERITIES
        },
    }
