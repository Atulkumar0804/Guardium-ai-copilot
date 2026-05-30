# -*- coding: utf-8 -*-
"""
Time-series anomaly detection using per-user, per-hour rolling baselines.

Approach: for each (user, hour_of_day) bucket we store the mean and standard
deviation of rows_affected across historical events. An event is flagged when
its row count deviates more than z_threshold standard deviations from that
bucket's mean. This catches "user always runs a 3 AM batch job but tonight's
volume is 50x larger" without flagging it as anomalous on time alone.
"""

import statistics
from collections import defaultdict
from datetime import datetime


# ── Baseline construction ──────────────────────────────────────────────────

def build_hourly_baselines(events: list[dict]) -> dict[str, dict[int, dict]]:
    """
    Build { username: { hour: { mean, std, count } } } from historical events.
    Requires at least 3 data points per bucket before flagging.
    """
    buckets: dict[str, dict[int, list]] = defaultdict(lambda: defaultdict(list))

    for ev in events:
        ts   = ev.get("timestamp")
        if not isinstance(ts, datetime):
            continue
        user = ev.get("username") or "UNKNOWN"
        rows = ev.get("rows_affected") or 0
        buckets[user][ts.hour].append(int(rows))

    baselines: dict[str, dict[int, dict]] = {}
    for user, hours in buckets.items():
        baselines[user] = {}
        for hour, vals in hours.items():
            mean = statistics.mean(vals)
            std  = (statistics.stdev(vals)
                    if len(vals) > 1 else max(mean * 0.3, 1.0))
            baselines[user][hour] = {
                "mean":  round(mean, 1),
                "std":   round(max(std, 1.0), 1),
                "count": len(vals),
            }
    return baselines


# ── Anomaly detection ──────────────────────────────────────────────────────

def detect_temporal_anomalies(
    events:       list[dict],
    baselines:    dict[str, dict[int, dict]],
    z_threshold:  float = 2.5,
    min_baseline: int   = 3,
) -> list[dict]:
    """
    Flag events whose row count is z_threshold std-devs above the user's
    per-hour baseline. Requires min_baseline observations before flagging.

    Returns a list of event dicts augmented with:
      - temporal_z_score
      - temporal_reason
    """
    flagged: list[dict] = []

    for ev in events:
        ts   = ev.get("timestamp")
        if not isinstance(ts, datetime):
            continue
        user   = ev.get("username") or "UNKNOWN"
        rows   = ev.get("rows_affected") or 0
        hour   = ts.hour

        bucket = baselines.get(user, {}).get(hour)
        if not bucket or bucket["count"] < min_baseline:
            continue

        mean = bucket["mean"]
        std  = bucket["std"]
        z    = (rows - mean) / std

        if z > z_threshold:
            flagged.append({
                **ev,
                "temporal_z_score": round(z, 2),
                "temporal_reason": (
                    f"{user} accessed {rows:,} rows at {hour:02d}:xx "
                    f"vs baseline {mean:.0f} ± {std:.0f} rows "
                    f"(z-score {z:.2f})"
                ),
            })

    return sorted(flagged, key=lambda x: x["temporal_z_score"], reverse=True)


# ── Summary helper ─────────────────────────────────────────────────────────

def baseline_coverage(baselines: dict[str, dict[int, dict]]) -> dict:
    """Return stats about how well-calibrated the baselines are."""
    total_buckets  = sum(len(h) for h in baselines.values())
    covered_users  = len(baselines)
    well_calibrated = sum(
        1 for hours in baselines.values()
        for b in hours.values() if b["count"] >= 5
    )
    return {
        "users_with_baseline": covered_users,
        "total_buckets":       total_buckets,
        "well_calibrated":     well_calibrated,
    }
