# -*- coding: utf-8 -*-
"""
User-defined custom risk rules.

Admins define rules via the dashboard UI. Each rule specifies:
  - which event field to inspect
  - a comparison operator (equals, contains, gt, lt, regex)
  - a target value
  - how many risk points to add when the condition fires

Custom rules are merged with the built-in engine at scoring time.
Rules are stored in data/custom_rules.json.
"""

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Optional

_RULES_FILE = Path("data/custom_rules.json")

CONDITION_OPS = ("equals", "contains", "starts_with", "not_contains", "gt", "lt", "regex")

FIELD_OPTIONS = (
    "username", "db_name", "db_type", "action",
    "object_name", "object_type", "source_ip",
    "os_user", "app_name", "status", "sql_text",
    "rows_affected", "event_type",
)


# ── Persistence ────────────────────────────────────────────────────────────

def _load() -> list[dict]:
    if _RULES_FILE.exists():
        try:
            return json.loads(_RULES_FILE.read_text(encoding="utf-8"))
        except Exception:
            return []
    return []


def _save(rules: list[dict]) -> None:
    _RULES_FILE.parent.mkdir(parents=True, exist_ok=True)
    _RULES_FILE.write_text(
        json.dumps(rules, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


# ── CRUD ──────────────────────────────────────────────────────────────────

def get_rules() -> list[dict]:
    return _load()


def add_rule(
    rule_id:   str,
    label:     str,
    field:     str,
    op:        str,
    value:     str,
    points:    int,
    author:    str = "admin",
) -> dict:
    """Add or replace a custom rule."""
    rules = [r for r in _load() if r["rule_id"] != rule_id]
    rule = {
        "rule_id":    rule_id,
        "label":      label,
        "field":      field,
        "op":         op,
        "value":      value,
        "points":     int(points),
        "enabled":    True,
        "author":     author,
        "created_at": datetime.now().isoformat(),
    }
    rules.append(rule)
    _save(rules)
    return rule


def delete_rule(rule_id: str) -> bool:
    rules = _load()
    new   = [r for r in rules if r["rule_id"] != rule_id]
    if len(new) == len(rules):
        return False
    _save(new)
    return True


def toggle_rule(rule_id: str, enabled: bool) -> bool:
    rules = _load()
    for r in rules:
        if r["rule_id"] == rule_id:
            r["enabled"] = enabled
            _save(rules)
            return True
    return False


# ── Evaluation ────────────────────────────────────────────────────────────

def _match(field_val, op: str, target: str) -> bool:
    val = str(field_val or "").upper()
    tgt = str(target or "").upper()

    if op == "equals":       return val == tgt
    if op == "contains":     return tgt in val
    if op == "not_contains": return tgt not in val
    if op == "starts_with":  return val.startswith(tgt)
    if op == "gt":
        try: return float(field_val or 0) > float(target)
        except (ValueError, TypeError): return False
    if op == "lt":
        try: return float(field_val or 0) < float(target)
        except (ValueError, TypeError): return False
    if op == "regex":
        try: return bool(re.search(target, str(field_val or ""), re.IGNORECASE))
        except re.error: return False
    return False


def apply_custom_rules(event: dict) -> tuple[int, list[str]]:
    """
    Evaluate all enabled custom rules against an event.
    Returns (total_extra_points, list_of_fired_rule_ids).
    """
    extra  = 0
    fired: list[str] = []
    for rule in _load():
        if not rule.get("enabled", True):
            continue
        if _match(event.get(rule["field"]), rule["op"], rule["value"]):
            extra += rule["points"]
            fired.append(rule["rule_id"])
    return extra, fired
