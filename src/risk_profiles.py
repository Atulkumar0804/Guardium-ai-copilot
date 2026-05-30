# -*- coding: utf-8 -*-
"""
Persistent per-user risk profiling with trend scoring.

build_risk_profiles() aggregates all scored events into a dict keyed by
username. Each profile carries totals, daily breakdowns, trend direction,
and a 7-day rolling score so analysts can see whether a user is escalating.
"""

import statistics
from collections import defaultdict
from datetime import datetime


def build_risk_profiles(scored_events: list[dict]) -> dict[str, dict]:
    """
    Aggregate scored events into one risk profile per user.
    Returns { username: profile_dict }.
    """
    raw: dict[str, dict] = {}

    for ev in scored_events:
        user  = ev.get("username") or "UNKNOWN"
        score = ev.get("risk_score", 0)
        level = ev.get("risk_level", "low")
        ts    = ev.get("timestamp")
        ip    = ev.get("source_ip") or ""

        p = raw.setdefault(user, {
            "username":          user,
            "total_events":      0,
            "total_violations":  0,
            "max_score":         0,
            "_scores":           [],          # raw list for stats
            "_daily":            defaultdict(list),
            "level_counts":      {"critical":0,"high":0,"medium":0,"low":0},
            "databases":         set(),
            "actions":           defaultdict(int),
            "app_names":         set(),
            "after_hours_count": 0,
            "failed_count":      0,
            "external_ip_count": 0,
            "first_seen":        None,
            "last_seen":         None,
        })

        p["total_events"]     += 1
        p["total_violations"] += len(ev.get("violations") or [])
        p["max_score"]         = max(p["max_score"], score)
        p["_scores"].append(score)
        p["level_counts"][level] = p["level_counts"].get(level, 0) + 1

        if ev.get("db_name"):   p["databases"].add(ev["db_name"])
        if ev.get("action"):    p["actions"][ev["action"]] += 1
        if ev.get("app_name"):  p["app_names"].add(ev["app_name"])
        if ev.get("status") == "FAILED":  p["failed_count"] += 1

        # External IP (non-RFC-1918)
        if ip and not any(ip.startswith(pfx) for pfx in
                          ("192.168.", "10.", "172.16.", "172.17.",
                           "172.18.", "172.19.", "172.20.", "172.21.",
                           "172.22.", "172.23.", "172.24.", "172.25.",
                           "172.26.", "172.27.", "172.28.", "172.29.",
                           "172.30.", "172.31.", "127.", "::1")):
            p["external_ip_count"] += 1

        if isinstance(ts, datetime):
            day_key = ts.strftime("%Y-%m-%d")
            p["_daily"][day_key].append(score)
            if ts.hour < 6 or ts.hour >= 20:
                p["after_hours_count"] += 1
            ts_iso = ts.isoformat()
            if p["first_seen"] is None or ts_iso < p["first_seen"]:
                p["first_seen"] = ts_iso
            if p["last_seen"] is None or ts_iso > p["last_seen"]:
                p["last_seen"] = ts_iso

    # ── Derive computed fields ─────────────────────────────────────────────
    profiles: dict[str, dict] = {}
    for user, p in raw.items():
        scores = p.pop("_scores")
        daily  = dict(p.pop("_daily"))

        avg_score = round(statistics.mean(scores), 1) if scores else 0.0

        # Daily avg scores (for sparkline / trend chart)
        daily_avg = {day: round(statistics.mean(vals), 1)
                     for day, vals in sorted(daily.items())}

        # Risk trend: slope of last-3-days avg vs first-3-days avg
        days = list(daily_avg.keys())
        trend_value = 0.0
        trend_label = "stable"
        if len(days) >= 4:
            early  = statistics.mean([daily_avg[d] for d in days[:3]])
            recent = statistics.mean([daily_avg[d] for d in days[-3:]])
            trend_value = round(recent - early, 1)
            if trend_value > 20:
                trend_label = "escalating"
            elif trend_value > 8:
                trend_label = "rising"
            elif trend_value < -10:
                trend_label = "declining"

        profiles[user] = {
            "username":          user,
            "total_events":      p["total_events"],
            "total_violations":  p["total_violations"],
            "max_score":         p["max_score"],
            "avg_score":         avg_score,
            "level_counts":      p["level_counts"],
            "databases":         sorted(p["databases"]),
            "top_actions":       dict(sorted(p["actions"].items(),
                                             key=lambda x: x[1], reverse=True)[:5]),
            "app_names":         sorted(p["app_names"]),
            "after_hours_count": p["after_hours_count"],
            "failed_count":      p["failed_count"],
            "external_ip_count": p["external_ip_count"],
            "first_seen":        p["first_seen"],
            "last_seen":         p["last_seen"],
            "daily_avg_scores":  daily_avg,
            "risk_trend":        trend_value,
            "trend_label":       trend_label,
        }

    return profiles


def get_top_profiles(profiles: dict[str, dict], n: int = 10,
                     sort_by: str = "max_score") -> list[dict]:
    """Return the top-n profiles sorted by the given field."""
    return sorted(profiles.values(),
                  key=lambda p: p.get(sort_by, 0),
                  reverse=True)[:n]


def get_escalating_users(profiles: dict[str, dict]) -> list[dict]:
    """Return profiles whose trend_label is 'escalating' or 'rising'."""
    return [p for p in profiles.values()
            if p["trend_label"] in ("escalating", "rising")]
