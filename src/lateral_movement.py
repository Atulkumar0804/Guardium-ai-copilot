# -*- coding: utf-8 -*-
"""
Graph-based lateral movement detection.

Builds a bipartite access graph (user -> database) from historical events and
compares it against the current window. New edges indicate that a user has
accessed a database they have never touched before — a classic lateral-movement
or privilege-abuse signal.
"""

from collections import defaultdict


# ── Graph construction ─────────────────────────────────────────────────────

def build_access_graph(events: list[dict]) -> dict[str, set]:
    """
    Return { username: set(db_names) } from a list of scored events.
    """
    graph: dict[str, set] = defaultdict(set)
    for ev in events:
        user = ev.get("username") or "UNKNOWN"
        db   = ev.get("db_name")
        if db:
            graph[user].add(db)
    return dict(graph)


# ── Lateral movement alerts ────────────────────────────────────────────────

def detect_lateral_movement(
    baseline_events: list[dict],
    current_events:  list[dict],
) -> list[dict]:
    """
    Compare current-window access graph against the baseline graph.
    Returns one alert dict per user who touched a new database.
    """
    baseline = build_access_graph(baseline_events)
    current  = build_access_graph(current_events)

    alerts: list[dict] = []
    for user, dbs in current.items():
        known    = baseline.get(user, set())
        new_dbs  = sorted(dbs - known)
        if not new_dbs:
            continue

        severity = "critical" if len(new_dbs) >= 3 else (
                   "high"     if len(new_dbs) == 2 else "medium")
        alerts.append({
            "username":          user,
            "new_databases":     new_dbs,
            "baseline_databases":sorted(known),
            "severity":          severity,
            "details": (
                f"{user} accessed {len(new_dbs)} new database(s) "
                f"not seen in baseline: {', '.join(new_dbs)}"
            ),
        })

    # Highest severity first
    _order = {"critical": 0, "high": 1, "medium": 2}
    alerts.sort(key=lambda a: _order.get(a["severity"], 9))
    return alerts


# ── Access breadth ─────────────────────────────────────────────────────────

def get_most_connected_users(events: list[dict], top_n: int = 10) -> list[dict]:
    """
    Return the users who access the most distinct databases — useful for
    identifying over-privileged accounts.
    """
    graph = build_access_graph(events)
    ranked = sorted(graph.items(), key=lambda x: len(x[1]), reverse=True)
    return [
        {
            "username":       u,
            "database_count": len(dbs),
            "databases":      sorted(dbs),
        }
        for u, dbs in ranked[:top_n]
    ]


def summarise_graph(events: list[dict]) -> dict:
    """High-level stats about the access graph."""
    graph  = build_access_graph(events)
    all_db = set(db for dbs in graph.values() for db in dbs)
    return {
        "total_users":      len(graph),
        "total_databases":  len(all_db),
        "total_edges":      sum(len(dbs) for dbs in graph.values()),
        "avg_dbs_per_user": round(
            sum(len(dbs) for dbs in graph.values()) / max(len(graph), 1), 1
        ),
        "databases":        sorted(all_db),
    }
