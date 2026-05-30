"""
uba.py — User Behavior Analytics (UBA) module.

Uses IsolationForest (unsupervised ML) to detect anomalous user behaviour
by comparing current activity against historical baselines.
"""

from __future__ import annotations
import logging
from datetime import datetime, timedelta
from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import LabelEncoder

from config.settings import ANOMALY_CONTAMINATION

log = logging.getLogger(__name__)


# ── Feature extraction ─────────────────────────────────────────────────────

def _extract_features(df: pd.DataFrame) -> pd.DataFrame:
    """
    Build a feature matrix from the events DataFrame.
    Features per event:
      - rows_affected (numeric)
      - hour_of_day   (0-23)
      - is_after_hours (bool)
      - is_privileged  (bool)
      - is_sensitive_table (bool)
      - action_code    (label-encoded)
      - status_code    (label-encoded, FAILED=1)
    """
    from config.settings import SENSITIVE_TABLES, PRIVILEGED_ACTIONS

    features = pd.DataFrame()
    features["rows_affected"] = pd.to_numeric(df["rows_affected"], errors="coerce").fillna(0)

    if "timestamp" in df.columns:
        ts = pd.to_datetime(df["timestamp"], errors="coerce")
        features["hour_of_day"]   = ts.dt.hour.fillna(12)
        features["is_after_hours"] = ((ts.dt.hour >= 20) | (ts.dt.hour < 6)).astype(int)
    else:
        features["hour_of_day"]   = 12
        features["is_after_hours"] = 0

    actions = df.get("action", pd.Series(dtype=str)).str.upper().fillna("UNKNOWN")
    features["is_privileged"] = actions.isin(PRIVILEGED_ACTIONS).astype(int)

    objects = df.get("object_name", pd.Series(dtype=str)).str.upper().fillna("")
    features["is_sensitive_table"] = objects.isin(SENSITIVE_TABLES).astype(int)

    status = df.get("status", pd.Series(dtype=str)).str.upper().fillna("UNKNOWN")
    features["is_failed"] = (status == "FAILED").astype(int)

    le_action = LabelEncoder()
    features["action_code"] = le_action.fit_transform(actions)

    return features


# ── Baseline computation ───────────────────────────────────────────────────

def compute_baselines(events: list[dict]) -> dict[str, dict]:
    """
    Compute per-user baseline statistics from historical events.
    Returns a dict keyed by username.
    """
    if not events:
        return {}

    df = pd.DataFrame(events)
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df["rows_affected"] = pd.to_numeric(df["rows_affected"], errors="coerce").fillna(0)

    baselines: dict[str, dict] = {}
    for user, grp in df.groupby("username"):
        days = max((grp["timestamp"].max() - grp["timestamp"].min()).days, 1)
        baselines[str(user)] = {
            "avg_daily_rows":  float(grp["rows_affected"].sum() / days),
            "avg_query_count": float(len(grp) / days),
            "max_rows_single": float(grp["rows_affected"].max()),
            "usual_hours":     sorted(grp["timestamp"].dt.hour.dropna().unique().tolist()),
            "usual_databases": grp["db_name"].dropna().unique().tolist(),
            "usual_ips":       grp["source_ip"].dropna().unique().tolist(),
            "computed_at":     datetime.utcnow().isoformat(),
        }
    return baselines


# ── IsolationForest model ──────────────────────────────────────────────────

class UBAModel:
    """
    Trains an IsolationForest per user (or globally) and scores new events.
    """

    def __init__(self, contamination: float = ANOMALY_CONTAMINATION):
        self.contamination = contamination
        self._global_model: IsolationForest | None = None
        self._user_models:  dict[str, IsolationForest] = {}
        self._is_fitted = False

    def fit(self, events: list[dict]) -> "UBAModel":
        """Train the global model on historical events."""
        if not events:
            log.warning("UBAModel.fit called with no events.")
            return self

        df = pd.DataFrame(events)
        X  = _extract_features(df).values.astype(float)

        self._global_model = IsolationForest(
            contamination=self.contamination,
            random_state=42,
            n_estimators=100,
        )
        self._global_model.fit(X)
        self._is_fitted = True
        log.info("UBAModel fitted on %d events.", len(events))
        return self

    def fit_per_user(self, events: list[dict], min_events: int = 10) -> "UBAModel":
        """Train per-user models for users with enough history."""
        df = pd.DataFrame(events)
        for user, grp in df.groupby("username"):
            if len(grp) < min_events:
                continue
            X = _extract_features(grp).values.astype(float)
            model = IsolationForest(
                contamination=self.contamination,
                random_state=42,
                n_estimators=100,
            )
            model.fit(X)
            self._user_models[str(user)] = model
        log.info("Per-user models trained for %d users.", len(self._user_models))
        return self

    def score_events(self, events: list[dict]) -> list[dict]:
        """
        Score a list of events. Returns events augmented with:
          - anomaly_score  (-1 = anomaly, 1 = normal from IsolationForest,
                            converted to 0–1 float probability)
          - is_anomaly     (bool)
          - anomaly_reason (str)
        """
        if not events:
            return []
        if not self._is_fitted:
            log.warning("UBAModel not fitted — returning events unscored.")
            for e in events:
                e.update({"anomaly_score": 0.0, "is_anomaly": False, "anomaly_reason": ""})
            return events

        df = pd.DataFrame(events)
        X  = _extract_features(df).values.astype(float)

        # IsolationForest: -1 = outlier, 1 = inlier
        raw_scores = self._global_model.score_samples(X)
        # Normalise to [0,1] (higher = more anomalous)
        norm_scores = 1 - (raw_scores - raw_scores.min()) / (raw_scores.max() - raw_scores.min() + 1e-9)
        preds = self._global_model.predict(X)  # -1 or 1

        results = []
        for i, (event, score, pred) in enumerate(zip(events, norm_scores, preds)):
            is_anomaly = (pred == -1)
            reason     = _build_anomaly_reason(event, score) if is_anomaly else ""
            results.append({
                **event,
                "anomaly_score":  round(float(score), 4),
                "is_anomaly":     bool(is_anomaly),
                "anomaly_reason": reason,
            })

        return results

    def get_top_anomalies(self, events: list[dict], top_n: int = 10) -> list[dict]:
        scored = self.score_events(events)
        anomalies = [e for e in scored if e["is_anomaly"]]
        return sorted(anomalies, key=lambda x: x["anomaly_score"], reverse=True)[:top_n]


# ── Anomaly reason builder ─────────────────────────────────────────────────

def _build_anomaly_reason(event: dict, score: float) -> str:
    reasons = []
    rows = event.get("rows_affected", 0)
    if rows and rows > 10_000:
        reasons.append(f"unusually large row count ({rows:,})")
    ts = event.get("timestamp")
    if ts:
        hour = ts.hour if isinstance(ts, datetime) else pd.to_datetime(ts).hour
        if hour >= 20 or hour < 6:
            reasons.append(f"access at {hour:02d}:00 (after hours)")
    if event.get("status") == "FAILED":
        reasons.append("failed access attempt")
    action = (event.get("action") or "").upper()
    from config.settings import PRIVILEGED_ACTIONS
    if action in PRIVILEGED_ACTIONS:
        reasons.append(f"privileged operation ({action})")
    if not reasons:
        reasons.append("statistical outlier vs. baseline behaviour")
    return "; ".join(reasons).capitalize() + f" (score={score:.2f})"


# ── Rule-based additional checks ──────────────────────────────────────────

def check_velocity(events: list[dict], window_minutes: int = 5, threshold: int = 50) -> list[dict]:
    """
    Detect users who execute more than `threshold` queries in `window_minutes`.
    Returns a list of anomaly dicts.
    """
    df = pd.DataFrame(events)
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df = df.dropna(subset=["timestamp"]).sort_values("timestamp")

    anomalies = []
    for user, grp in df.groupby("username"):
        grp = grp.set_index("timestamp").sort_index()
        rolling = grp.rolling(f"{window_minutes}min").count()
        peak    = int(rolling["action"].max()) if not rolling.empty else 0
        if peak >= threshold:
            anomalies.append({
                "username":     user,
                "anomaly_type": "QUERY_VELOCITY",
                "details":      f"{peak} queries in {window_minutes}-minute window (threshold={threshold}).",
                "severity":     "high",
            })
    return anomalies


# ── Peer-group comparison ──────────────────────────────────────────────────

def compare_peer_groups(events: list[dict]) -> list[dict]:
    """
    Segment users by their primary app_name (proxy for job role) and train a
    separate IsolationForest per segment. Returns events augmented with:
      - peer_group       (str)
      - peer_anomaly     (bool)
      - peer_z_score     (float 0-1)
      - peer_reason      (str)
    so analysts can see "this analyst is 3x more active than other analysts".
    """
    if not events:
        return events

    df = pd.DataFrame(events)

    # Determine primary app per user (most frequent)
    if "app_name" not in df.columns:
        df["app_name"] = "Unknown"
    user_app = (
        df.groupby("username")["app_name"]
        .agg(lambda s: s.mode()[0] if len(s) else "Unknown")
        .to_dict()
    )
    df["peer_group"] = df["username"].map(user_app).fillna("Unknown")

    results = []
    for group_name, grp in df.groupby("peer_group"):
        if len(grp) < 5:
            # Not enough data for a per-group model — just tag the group
            for _, row in grp.iterrows():
                ev = events[row.name] if row.name < len(events) else {}
                results.append({
                    **ev,
                    "peer_group":   str(group_name),
                    "peer_anomaly": False,
                    "peer_z_score": 0.0,
                    "peer_reason":  "Insufficient peer data",
                })
            continue

        X = _extract_features(grp).values.astype(float)
        model = IsolationForest(contamination=0.1, random_state=42, n_estimators=50)
        model.fit(X)
        raw = model.score_samples(X)
        norm = 1 - (raw - raw.min()) / (raw.max() - raw.min() + 1e-9)
        preds = model.predict(X)

        for i, (idx, row) in enumerate(grp.iterrows()):
            ev = events[idx] if idx < len(events) else {}
            is_peer_anomaly = preds[i] == -1
            peer_reason = ""
            if is_peer_anomaly:
                rows = row.get("rows_affected", 0)
                peer_reason = (
                    f"Outlier within {group_name} peer group "
                    f"(score={norm[i]:.2f})"
                )
                if rows:
                    grp_mean = grp["rows_affected"].mean()
                    if rows > grp_mean * 2:
                        peer_reason += f"; accessed {rows:,} rows vs peer avg {grp_mean:.0f}"
            results.append({
                **ev,
                "peer_group":   str(group_name),
                "peer_anomaly": bool(is_peer_anomaly),
                "peer_z_score": round(float(norm[i]), 4),
                "peer_reason":  peer_reason,
            })

    return results


def check_impossible_travel(events: list[dict], max_speed_km_h: float = 900) -> list[dict]:
    """
    Detect same user logging in from two geographically distant IPs
    within a short time window (placeholder — real geo lookup needs MaxMind).
    """
    anomalies = []
    df = pd.DataFrame(events)
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")

    for user, grp in df.groupby("username"):
        ips = grp.dropna(subset=["source_ip"]).sort_values("timestamp")
        if len(ips) < 2:
            continue
        # Detect switching between external and internal IPs rapidly
        for i in range(1, len(ips)):
            prev = ips.iloc[i - 1]
            curr = ips.iloc[i]
            time_diff = (curr["timestamp"] - prev["timestamp"]).total_seconds() / 3600
            if time_diff < 0.5 and prev["source_ip"] != curr["source_ip"]:
                # IPs changed within 30 min
                internal = lambda ip: any(
                    ip.startswith(p) for p in ("10.", "192.168.", "172.")
                )
                if internal(prev["source_ip"]) != internal(curr["source_ip"]):
                    anomalies.append({
                        "username":     user,
                        "anomaly_type": "IMPOSSIBLE_TRAVEL",
                        "details": (
                            f"IP switched from {prev['source_ip']} to {curr['source_ip']} "
                            f"within {time_diff*60:.0f} minutes."
                        ),
                        "severity": "critical",
                    })
    return anomalies
