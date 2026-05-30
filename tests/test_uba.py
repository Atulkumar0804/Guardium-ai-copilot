"""
test_uba.py — Unit tests for User Behavior Analytics (src/uba.py).

Test cases:
  TC-UBA-001: UBAModel.fit does not raise on valid events
  TC-UBA-002: score_events returns anomaly_score for each record
  TC-UBA-003: Clearly abnormal event is flagged as anomaly
  TC-UBA-004: Normal event is NOT flagged as anomaly by trained model
  TC-UBA-005: get_top_anomalies returns at most top_n results
  TC-UBA-006: compute_baselines calculates avg_daily_rows > 0
  TC-UBA-007: check_velocity detects high-frequency users
  TC-UBA-008: check_impossible_travel detects IP switching
  TC-UBA-009: UBAModel with no events returns events unscored (no crash)
  TC-UBA-010: _build_anomaly_reason includes after-hours detail
"""

import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.uba import (
    UBAModel,
    compute_baselines,
    check_velocity,
    check_impossible_travel,
    _build_anomaly_reason,
)


# ── Fixtures ───────────────────────────────────────────────────────────────

def _normal_event(ts: datetime, user: str = "alice", rows: int = 10) -> dict:
    return {
        "timestamp":     ts,
        "username":      user,
        "action":        "SELECT",
        "object_name":   "ORDERS",
        "db_name":       "APPDB",
        "rows_affected": rows,
        "source_ip":     "192.168.1.10",
        "status":        "SUCCESS",
    }


def _make_baseline_events(n_days: int = 7) -> list[dict]:
    """Generate a week of normal business-hours SELECT events for two users."""
    base = datetime(2026, 1, 1, 9, 0)
    events = []
    for day in range(n_days):
        for hour_offset in range(0, 8):
            ts = base + timedelta(days=day, hours=hour_offset)
            events.append(_normal_event(ts, user="alice", rows=20))
            events.append(_normal_event(ts, user="bob",   rows=15))
    return events


# ── TC-UBA-001 ────────────────────────────────────────────────────────────

def test_uba_fit_no_error():
    """TC-UBA-001: fit() on valid events should not raise."""
    events = _make_baseline_events()
    model  = UBAModel()
    model.fit(events)
    assert model._is_fitted is True


# ── TC-UBA-002 ────────────────────────────────────────────────────────────

def test_score_events_adds_anomaly_fields():
    """TC-UBA-002: Every scored event should have anomaly_score and is_anomaly."""
    events = _make_baseline_events(3)
    model  = UBAModel()
    model.fit(events)
    scored = model.score_events(events[:5])
    for s in scored:
        assert "anomaly_score"  in s
        assert "is_anomaly"     in s
        assert "anomaly_reason" in s
        assert 0.0 <= s["anomaly_score"] <= 1.0


# ── TC-UBA-003 ────────────────────────────────────────────────────────────

def test_abnormal_event_flagged():
    """TC-UBA-003: An extreme outlier event should be flagged as anomaly."""
    baseline = _make_baseline_events(14)
    model    = UBAModel(contamination=0.1)
    model.fit(baseline)

    # Outlier: midnight, 1M rows, unknown user
    outlier = [_normal_event(datetime(2026, 1, 15, 2, 0), user="UNKNOWN", rows=1_000_000)]
    scored  = model.score_events(outlier)
    assert scored[0]["anomaly_score"] > 0.5, "Extreme outlier should have high anomaly score"


# ── TC-UBA-004 ────────────────────────────────────────────────────────────

def test_normal_events_low_anomaly_score():
    """TC-UBA-004: After training on baseline, similar events should have low anomaly scores."""
    baseline = _make_baseline_events(14)
    model    = UBAModel()
    model.fit(baseline)

    # Test on events identical to training distribution
    test_events = _make_baseline_events(2)
    scored = model.score_events(test_events)
    avg_score = sum(s["anomaly_score"] for s in scored) / len(scored)
    # Most should be low-score (inliers)
    assert avg_score < 0.8, f"Average anomaly score too high for normal events: {avg_score:.2f}"


# ── TC-UBA-005 ────────────────────────────────────────────────────────────

def test_get_top_anomalies_respects_top_n():
    """TC-UBA-005: get_top_anomalies returns ≤ top_n results."""
    baseline = _make_baseline_events(7)
    model    = UBAModel(contamination=0.2)
    model.fit(baseline)
    top = model.get_top_anomalies(baseline, top_n=5)
    assert len(top) <= 5


# ── TC-UBA-006 ────────────────────────────────────────────────────────────

def test_compute_baselines_avg_daily_rows():
    """TC-UBA-006: compute_baselines should produce positive avg_daily_rows for active users."""
    events    = _make_baseline_events(5)
    baselines = compute_baselines(events)
    assert "alice" in baselines
    assert baselines["alice"]["avg_daily_rows"] > 0
    assert baselines["bob"]["avg_daily_rows"]   > 0


# ── TC-UBA-007 ────────────────────────────────────────────────────────────

def test_check_velocity_detects_burst():
    """TC-UBA-007: A burst of 60 queries within 5 min should be flagged."""
    base = datetime(2026, 1, 10, 14, 0)
    events = [
        _normal_event(base + timedelta(seconds=i * 4), user="attacker")
        for i in range(60)  # 60 queries in 4 minutes
    ]
    anomalies = check_velocity(events, window_minutes=5, threshold=50)
    assert len(anomalies) >= 1
    assert anomalies[0]["username"] == "attacker"
    assert anomalies[0]["anomaly_type"] == "QUERY_VELOCITY"


# ── TC-UBA-008 ────────────────────────────────────────────────────────────

def test_check_impossible_travel():
    """TC-UBA-008: Internal → external IP switch within 30 min should be flagged."""
    base = datetime(2026, 1, 10, 14, 0)
    events = [
        {**_normal_event(base, user="traveller"),              "source_ip": "192.168.1.10"},
        {**_normal_event(base + timedelta(minutes=15), user="traveller"), "source_ip": "203.0.113.5"},
    ]
    anomalies = check_impossible_travel(events)
    assert len(anomalies) >= 1
    assert anomalies[0]["anomaly_type"] == "IMPOSSIBLE_TRAVEL"
    assert anomalies[0]["username"]     == "traveller"


# ── TC-UBA-009 ────────────────────────────────────────────────────────────

def test_uba_model_unfitted_no_crash():
    """TC-UBA-009: Scoring without fitting should not crash; returns events unscored."""
    model  = UBAModel()
    events = [_normal_event(datetime(2026, 1, 10, 10, 0))]
    scored = model.score_events(events)
    assert len(scored) == 1
    assert scored[0]["is_anomaly"] is False


# ── TC-UBA-010 ────────────────────────────────────────────────────────────

def test_build_anomaly_reason_after_hours():
    """TC-UBA-010: Anomaly reason should mention after-hours for 2AM access."""
    event  = _normal_event(datetime(2026, 1, 10, 2, 0))
    reason = _build_anomaly_reason(event, score=0.9)
    assert "after hours" in reason.lower() or "02:00" in reason
