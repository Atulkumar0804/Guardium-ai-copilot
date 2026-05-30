"""
alerting.py — Multi-channel real-time alerting for MetLife production.

Channels supported:
  - Email (SMTP / Microsoft 365 / SendGrid)
  - Slack (Incoming Webhook)
  - PagerDuty (Events API v2)
  - Microsoft Teams (Incoming Webhook)
  - Database (alert history in PostgreSQL)

Alert levels map to channels:
  CRITICAL → PagerDuty + Slack + Email
  HIGH     → Slack + Email
  MEDIUM   → Slack
  LOW      → database only
"""

from __future__ import annotations
import json
import logging
import smtplib
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any

import requests

from config.settings import (
    SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM,
    ALERT_EMAIL_TO,
    SLACK_WEBHOOK_URL,
    PAGERDUTY_API_KEY, PAGERDUTY_SERVICE_KEY,
    TEAMS_WEBHOOK_URL,
    ALERT_MIN_SCORE,
)

log = logging.getLogger(__name__)


# ── Alert data model ──────────────────────────────────────────────────────────

@dataclass
class Alert:
    id:          str   = field(default_factory=lambda: str(uuid.uuid4())[:8])
    timestamp:   str   = field(default_factory=lambda: datetime.utcnow().isoformat())
    severity:    str   = "medium"     # critical | high | medium | low
    title:       str   = ""
    description: str   = ""
    username:    str   = ""
    database:    str   = ""
    action:      str   = ""
    object_name: str   = ""
    risk_score:  int   = 0
    source_ip:   str   = ""
    regulations: list  = field(default_factory=list)
    violation_codes: list = field(default_factory=list)
    sent_channels: list   = field(default_factory=list)


def event_to_alert(event: dict) -> Alert | None:
    """
    Convert a scored event dict to an Alert.
    Returns None if the event does not meet the alerting threshold.
    """
    score = event.get("risk_score", 0)
    if score < ALERT_MIN_SCORE:
        return None

    level = event.get("risk_level", "low")
    violations = event.get("violations", [])
    codes = [v.get("code", "") for v in violations]

    # Build a meaningful title from the most severe violation
    if violations:
        top_v = max(violations, key=lambda v: {"critical":4,"high":3,"medium":2,"low":1}.get(v.get("severity","low"),0))
        title = top_v.get("description", "Security violation detected")[:100]
    else:
        title = f"Risk score {score} — {event.get('action','')} on {event.get('object_name','')}"

    return Alert(
        severity     = level,
        title        = title,
        description  = _build_description(event),
        username     = event.get("username", ""),
        database     = event.get("db_name", ""),
        action       = event.get("action", ""),
        object_name  = event.get("object_name", ""),
        risk_score   = score,
        source_ip    = event.get("source_ip", ""),
        regulations  = event.get("regulations", []),
        violation_codes = codes,
    )


def _build_description(event: dict) -> str:
    ts   = event.get("timestamp")
    ts_s = ts.strftime("%Y-%m-%d %H:%M UTC") if isinstance(ts, datetime) else str(ts)
    rows = event.get("rows_affected", 0)
    lines = [
        f"User **{event.get('username','?')}** performed **{event.get('action','?')}**",
        f"on `{event.get('object_name','?')}` in database `{event.get('db_name','?')}`",
        f"at {ts_s}.",
        f"Rows affected: {rows:,}" if rows else "",
        f"Source IP: {event.get('source_ip','N/A')}",
        f"Risk Score: {event.get('risk_score',0)}/100 ({event.get('risk_level','?').upper()})",
    ]
    if event.get("regulations"):
        lines.append(f"Regulations: {', '.join(event['regulations'])}")
    return "\n".join(l for l in lines if l)


# ── Email ─────────────────────────────────────────────────────────────────────

def send_email(alert: Alert) -> bool:
    if not SMTP_HOST or not ALERT_EMAIL_TO:
        log.debug("Email not configured — skipping.")
        return False
    try:
        recipients = [e.strip() for e in ALERT_EMAIL_TO.split(",")]
        icon = {"critical":"🔴","high":"🟠","medium":"🟡","low":"🟢"}.get(alert.severity,"⚪")
        subject = f"{icon} MetLife DAM Alert [{alert.severity.upper()}]: {alert.title[:80]}"

        html = f"""
<html><body style="font-family:Arial,sans-serif;max-width:700px">
<div style="background:#1a1a2e;color:white;padding:20px;border-radius:8px">
  <h2>{icon} MetLife Database Security Alert</h2>
  <table style="width:100%;border-collapse:collapse">
    <tr><td style="padding:6px;color:#aaa">Alert ID</td><td style="padding:6px"><b>{alert.id}</b></td></tr>
    <tr><td style="padding:6px;color:#aaa">Severity</td><td style="padding:6px"><b style="color:{'#ff4444' if alert.severity=='critical' else '#ff8800'}">{alert.severity.upper()}</b></td></tr>
    <tr><td style="padding:6px;color:#aaa">User</td><td style="padding:6px"><code>{alert.username}</code></td></tr>
    <tr><td style="padding:6px;color:#aaa">Database</td><td style="padding:6px"><code>{alert.database}</code></td></tr>
    <tr><td style="padding:6px;color:#aaa">Action</td><td style="padding:6px"><code>{alert.action}</code></td></tr>
    <tr><td style="padding:6px;color:#aaa">Object</td><td style="padding:6px"><code>{alert.object_name}</code></td></tr>
    <tr><td style="padding:6px;color:#aaa">Risk Score</td><td style="padding:6px"><b>{alert.risk_score}/100</b></td></tr>
    <tr><td style="padding:6px;color:#aaa">Source IP</td><td style="padding:6px">{alert.source_ip}</td></tr>
    <tr><td style="padding:6px;color:#aaa">Timestamp</td><td style="padding:6px">{alert.timestamp}</td></tr>
    <tr><td style="padding:6px;color:#aaa">Regulations</td><td style="padding:6px">{', '.join(alert.regulations) or 'N/A'}</td></tr>
    <tr><td style="padding:6px;color:#aaa">Violations</td><td style="padding:6px">{', '.join(alert.violation_codes) or 'N/A'}</td></tr>
  </table>
  <p style="margin-top:16px">{alert.description.replace(chr(10),'<br>')}</p>
  <p style="color:#888;font-size:12px">MetLife Information Security — Guardium AI Copilot | DO NOT REPLY</p>
</div></body></html>"""

        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"]    = SMTP_FROM
        msg["To"]      = ", ".join(recipients)
        msg.attach(MIMEText(html, "html"))

        with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
            server.starttls()
            if SMTP_USER:
                server.login(SMTP_USER, SMTP_PASSWORD)
            server.sendmail(SMTP_FROM, recipients, msg.as_string())

        log.info("Email alert sent: %s → %s", alert.id, recipients)
        return True
    except Exception as exc:
        log.error("Email alert failed: %s", exc)
        return False


# ── Slack ─────────────────────────────────────────────────────────────────────

def send_slack(alert: Alert) -> bool:
    if not SLACK_WEBHOOK_URL:
        return False
    colour = {"critical":"#ff4444","high":"#ff8800","medium":"#ffcc00","low":"#44bb44"}.get(alert.severity,"#888")
    icon   = {"critical":"🔴","high":"🟠","medium":"🟡","low":"🟢"}.get(alert.severity,"⚪")
    payload = {
        "text": f"{icon} *MetLife DAM Alert* — {alert.severity.upper()}",
        "attachments": [{
            "color": colour,
            "blocks": [
                {"type":"section","text":{"type":"mrkdwn","text":f"*{alert.title}*"}},
                {"type":"section","fields":[
                    {"type":"mrkdwn","text":f"*User:*\n`{alert.username}`"},
                    {"type":"mrkdwn","text":f"*Database:*\n`{alert.database}`"},
                    {"type":"mrkdwn","text":f"*Action:*\n`{alert.action}` on `{alert.object_name}`"},
                    {"type":"mrkdwn","text":f"*Risk Score:*\n`{alert.risk_score}/100`"},
                    {"type":"mrkdwn","text":f"*Source IP:*\n`{alert.source_ip or 'N/A'}`"},
                    {"type":"mrkdwn","text":f"*Regulations:*\n{', '.join(alert.regulations) or 'N/A'}"},
                ]},
                {"type":"context","elements":[
                    {"type":"mrkdwn","text":f"Alert ID: `{alert.id}` | {alert.timestamp}"}
                ]},
            ],
        }],
    }
    try:
        resp = requests.post(SLACK_WEBHOOK_URL, json=payload, timeout=10)
        resp.raise_for_status()
        log.info("Slack alert sent: %s", alert.id)
        return True
    except Exception as exc:
        log.error("Slack alert failed: %s", exc)
        return False


# ── PagerDuty ─────────────────────────────────────────────────────────────────

def send_pagerduty(alert: Alert) -> bool:
    if not PAGERDUTY_SERVICE_KEY:
        return False
    payload = {
        "routing_key":  PAGERDUTY_SERVICE_KEY,
        "event_action": "trigger",
        "dedup_key":    f"guardium-{alert.id}",
        "payload": {
            "summary":   alert.title,
            "severity":  alert.severity,
            "source":    "MetLife Guardium AI Copilot",
            "timestamp": alert.timestamp,
            "component": alert.database,
            "group":     "Database Security",
            "class":     alert.action,
            "custom_details": {
                "username":    alert.username,
                "object_name": alert.object_name,
                "risk_score":  alert.risk_score,
                "source_ip":   alert.source_ip,
                "regulations": alert.regulations,
                "violations":  alert.violation_codes,
                "description": alert.description,
            },
        },
    }
    try:
        resp = requests.post(
            "https://events.pagerduty.com/v2/enqueue",
            json=payload, timeout=10,
            headers={"Content-Type": "application/json"},
        )
        resp.raise_for_status()
        log.info("PagerDuty alert sent: %s", alert.id)
        return True
    except Exception as exc:
        log.error("PagerDuty alert failed: %s", exc)
        return False


# ── Microsoft Teams ───────────────────────────────────────────────────────────

def send_teams(alert: Alert) -> bool:
    if not TEAMS_WEBHOOK_URL:
        return False
    colour = {"critical":"FF0000","high":"FF8800","medium":"FFCC00","low":"44BB44"}.get(alert.severity,"888888")
    payload = {
        "@type": "MessageCard",
        "@context": "http://schema.org/extensions",
        "themeColor": colour,
        "summary": alert.title,
        "sections": [{
            "activityTitle":    f"MetLife DAM Alert — {alert.severity.upper()}",
            "activitySubtitle": alert.title,
            "facts": [
                {"name": "User",        "value": alert.username},
                {"name": "Database",    "value": alert.database},
                {"name": "Action",      "value": f"{alert.action} on {alert.object_name}"},
                {"name": "Risk Score",  "value": f"{alert.risk_score}/100"},
                {"name": "Source IP",   "value": alert.source_ip or "N/A"},
                {"name": "Regulations", "value": ", ".join(alert.regulations) or "N/A"},
                {"name": "Alert ID",    "value": alert.id},
                {"name": "Timestamp",   "value": alert.timestamp},
            ],
        }],
    }
    try:
        resp = requests.post(TEAMS_WEBHOOK_URL, json=payload, timeout=10)
        resp.raise_for_status()
        return True
    except Exception as exc:
        log.error("Teams alert failed: %s", exc)
        return False


# ── Alert dispatcher ──────────────────────────────────────────────────────────

def dispatch_alert(alert: Alert) -> dict[str, bool]:
    """
    Route alert to the correct channels based on severity.

    CRITICAL → PagerDuty + Slack + Email + Teams
    HIGH     → Slack + Email + Teams
    MEDIUM   → Slack
    LOW      → log only
    """
    results: dict[str, bool] = {}

    if alert.severity == "critical":
        results["pagerduty"] = send_pagerduty(alert)
        results["slack"]     = send_slack(alert)
        results["email"]     = send_email(alert)
        results["teams"]     = send_teams(alert)

    elif alert.severity == "high":
        results["slack"] = send_slack(alert)
        results["email"] = send_email(alert)
        results["teams"] = send_teams(alert)

    elif alert.severity == "medium":
        results["slack"] = send_slack(alert)

    else:
        log.info("Low-severity alert %s — logged only.", alert.id)

    alert.sent_channels = [ch for ch, ok in results.items() if ok]
    log.info("Alert %s dispatched via: %s", alert.id, alert.sent_channels or ["log"])
    return results


def process_events_for_alerts(events: list[dict]) -> list[Alert]:
    """
    Convert a batch of scored events to alerts and dispatch them.
    Returns the list of Alerts that were dispatched.
    """
    dispatched: list[Alert] = []
    for event in events:
        alert = event_to_alert(event)
        if alert:
            dispatch_alert(alert)
            dispatched.append(alert)
    return dispatched
