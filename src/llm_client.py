"""
llm_client.py — Unified LLM interface.
Providers: ollama | openai | azure | groq | anthropic | mock

The 'mock' provider is a smart, data-driven analyser — it parses the
retrieved ChromaDB context and formats a real security-analyst response
without needing any external service. Perfect for demos and testing.
"""

from __future__ import annotations
import logging
import re
from collections import defaultdict
from datetime import datetime

import requests

from config.settings import (
    LLM_PROVIDER,
    OLLAMA_BASE_URL, OLLAMA_MODEL,
    OPENAI_API_KEY, OPENAI_MODEL,
    AZURE_OPENAI_ENDPOINT, AZURE_OPENAI_KEY, AZURE_DEPLOYMENT_NAME,
    GROQ_API_KEY, GROQ_MODEL,
    ANTHROPIC_API_KEY, ANTHROPIC_MODEL,
)

log = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are Guardium AI Copilot, an expert IBM Guardium database security analyst.
Analyse database audit logs, identify violations, detect anomalies, and give concise actionable
security summaries. Base all answers strictly on provided context. Never fabricate data."""

# ─────────────────────────────────────────────────────────────────────────────
# Smart Mock — parses context and generates structured security analysis
# ─────────────────────────────────────────────────────────────────────────────

def _parse_context_events(context: str) -> list[dict]:
    """Extract structured data from the RAG context string."""
    events: list[dict] = []
    blocks = re.split(r"\[Event \d+\]", context)
    for block in blocks[1:]:
        e: dict = {}
        def _get(pattern: str, default: str = "") -> str:
            m = re.search(pattern, block)
            return m.group(1).strip() if m else default

        e["username"]   = _get(r"User (\S+) performed")
        e["action"]     = _get(r"performed (\S+) on")
        e["object"]     = _get(r"on (\S+) in database")
        e["database"]   = _get(r"in database (\S+) at")
        e["timestamp"]  = _get(r"at ([\d\-]+ [\d:]+)")
        e["rows"]       = _get(r"Rows affected: ([\d,]+)").replace(",", "")
        e["ip"]         = _get(r"Source IP: ([\d\.]+)")
        e["risk_level"] = _get(r"Risk: (\w+)")
        e["risk_score"] = int(_get(r"Score: (\d+)", "0"))
        e["relevance"]  = float(_get(r"relevance=([\d.]+)%", "0"))
        e["after_hours"]= "outside business hours" in block.lower()
        e["failed"]     = "operation FAILED" in block or "FAILED" in block
        e["sql"]        = _get(r"SQL: (.+)")
        if e["username"]:
            events.append(e)
    return events


def _risk_icon(level: str) -> str:
    return {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}.get(level.upper(), "⚪")


def _fmt_top_users(events: list[dict], prompt: str) -> str:
    users: dict[str, dict] = {}
    for e in events:
        u = e["username"]
        if u not in users or e["risk_score"] > users[u]["score"]:
            users[u] = {
                "score": e["risk_score"],
                "level": e["risk_level"],
                "action": e["action"],
                "object": e["object"],
                "db": e["database"],
            }
    ranked = sorted(users.items(), key=lambda x: -x[1]["score"])
    lines = ["**Top Risky Users — Guardium AI Analysis**\n"]
    for i, (user, d) in enumerate(ranked[:10], 1):
        icon = _risk_icon(d["level"])
        lines.append(f"{i}. {icon} **{user}**")
        lines.append(f"   › Risk Score: `{d['score']}/100` | Level: **{d['level']}**")
        lines.append(f"   › Highest-risk action: `{d['action']}` on `{d['object']}` in `{d['db']}`")
        lines.append("")
    lines.append(f"*{len(ranked)} unique users found in retrieved events.*")
    return "\n".join(lines)


def _fmt_violations(events: list[dict], prompt: str) -> str:
    critical = [e for e in events if e["risk_level"].upper() == "CRITICAL"]
    high     = [e for e in events if e["risk_level"].upper() == "HIGH"]
    lines = ["**Critical & High Violations — Security Summary**\n"]
    if critical:
        lines.append(f"### 🔴 Critical ({len(critical)})")
        for e in critical:
            ah = " _(after hours)_" if e["after_hours"] else ""
            lines.append(f"- **{e['username']}** | `{e['action']}` on `{e['object']}` | {e['timestamp']}{ah} | Score: {e['risk_score']}")
        lines.append("")
    if high:
        lines.append(f"### 🟠 High ({len(high)})")
        for e in high:
            lines.append(f"- **{e['username']}** | `{e['action']}` on `{e['object']}` | {e['timestamp']} | Score: {e['risk_score']}")
        lines.append("")
    if not critical and not high:
        lines.append("✅ No critical or high violations found in the retrieved events.")
    return "\n".join(lines)


def _fmt_user_access(events: list[dict], prompt: str) -> str:
    obj_match = re.search(r"(?:accessed?|on|table)\s+(\w+)", prompt, re.IGNORECASE)
    obj = obj_match.group(1).upper() if obj_match else ""
    relevant = [e for e in events if not obj or obj in e["object"].upper()]
    lines = [f"**Access Audit{f' — {obj} Table' if obj else ''}**\n"]
    if not relevant:
        lines.append(f"No access events found for `{obj or 'the specified object'}`.")
        return "\n".join(lines)
    lines.append(f"| # | User | Action | Timestamp | Rows | IP | Status |")
    lines.append(f"|---|------|--------|-----------|------|----|--------|")
    for i, e in enumerate(relevant[:20], 1):
        st = "❌ FAILED" if e["failed"] else "✅ OK"
        lines.append(f"| {i} | {e['username']} | {e['action']} | {e['timestamp']} | {e['rows'] or '—'} | {e['ip'] or '—'} | {st} |")
    lines.append(f"\n*{len(relevant)} access event(s) retrieved.*")
    return "\n".join(lines)


def _fmt_after_hours(events: list[dict], prompt: str) -> str:
    ah_events = [e for e in events if e["after_hours"]]
    lines = ["**After-Hours Database Access Events**\n"]
    if not ah_events:
        lines.append("✅ No after-hours access found in the retrieved events.")
        return "\n".join(lines)
    lines.append(f"⚠️ **{len(ah_events)} after-hours event(s) detected**\n")
    for e in ah_events:
        icon = _risk_icon(e["risk_level"])
        lines.append(f"{icon} **{e['username']}** accessed `{e['object']}` at **{e['timestamp']}**")
        lines.append(f"   Action: `{e['action']}` | Rows: {e['rows'] or '—'} | IP: {e['ip'] or '—'} | Score: {e['risk_score']}")
        lines.append("")
    return "\n".join(lines)


def _fmt_privilege_escalation(events: list[dict], prompt: str) -> str:
    priv = [e for e in events if e["action"].upper() in ("GRANT", "REVOKE", "ALTER", "DROP")]
    lines = ["**Privilege Operations Audit**\n"]
    if not priv:
        lines.append("✅ No privilege escalation events found in the retrieved events.")
        return "\n".join(lines)
    lines.append(f"⚠️ **{len(priv)} privileged operation(s) detected**\n")
    for e in priv:
        icon = _risk_icon(e["risk_level"])
        lines.append(f"{icon} **{e['username']}** performed `{e['action']}` on `{e['object']}` at {e['timestamp']}")
        if e["sql"]:
            lines.append(f"   SQL: `{e['sql'][:80]}`")
        lines.append(f"   Risk Score: {e['risk_score']} | IP: {e['ip'] or '—'}")
        lines.append("")
    return "\n".join(lines)


def _fmt_data_export(events: list[dict], prompt: str) -> str:
    exports = [e for e in events if e["action"].upper() in ("EXPORT", "SELECT")
               and int(e["rows"] or 0) > 5000]
    lines = ["**Data Export / Large Extraction Events**\n"]
    if not exports:
        lines.append("No large-scale data export events found.")
        return "\n".join(lines)
    for e in exports:
        rows = int(e["rows"] or 0)
        lines.append(f"🟠 **{e['username']}** — `{e['action']}` on `{e['object']}`")
        lines.append(f"   Rows: **{rows:,}** | Time: {e['timestamp']} | IP: {e['ip'] or '—'}")
        lines.append("")
    return "\n".join(lines)


def _fmt_compliance(events: list[dict], prompt: str) -> str:
    critical = [e for e in events if e["risk_level"].upper() in ("CRITICAL", "HIGH")]
    status = "**NON-COMPLIANT** ❌" if critical else "**COMPLIANT** ✅"
    fw = "PCI DSS"
    for f in ("SOX", "GDPR", "HIPAA", "PCI"):
        if f.lower() in prompt.lower():
            fw = f.replace("PCI", "PCI DSS")
            break
    lines = [
        f"## {fw} Compliance Report\n",
        f"**Overall Status:** {status}\n",
        f"**Events Analysed:** {len(events)}  |  **Flagged:** {len(critical)}\n",
        "### Violation Summary",
    ]
    if critical:
        for e in critical[:10]:
            icon = _risk_icon(e["risk_level"])
            lines.append(f"{icon} `{e['username']}` — `{e['action']}` on `{e['object']}` at {e['timestamp']} (Score: {e['risk_score']})")
    else:
        lines.append("No critical violations detected.")
    lines += [
        "\n### Recommendations",
        "1. Review all critical user accounts immediately.",
        "2. Enable real-time Guardium policy alerts for sensitive tables.",
        "3. Implement least-privilege access and rotate credentials.",
        "4. Schedule quarterly access reviews and penetration tests.",
    ]
    return "\n".join(lines)


def _fmt_anomaly(events: list[dict], prompt: str) -> str:
    anomalies = [e for e in events if e["after_hours"] or int(e["rows"] or 0) > 10000
                 or e["failed"]]
    lines = ["**Anomaly & Unusual Pattern Analysis**\n"]
    if not anomalies:
        lines.append("✅ No anomalous patterns detected in the retrieved events.")
        return "\n".join(lines)
    lines.append(f"⚠️ **{len(anomalies)} potentially anomalous event(s)**\n")
    for e in anomalies:
        reasons = []
        if e["after_hours"]:     reasons.append("after-hours access")
        if int(e["rows"] or 0) > 10000: reasons.append(f"large volume ({e['rows']} rows)")
        if e["failed"]:          reasons.append("failed attempt")
        icon = _risk_icon(e["risk_level"])
        lines.append(f"{icon} **{e['username']}** at {e['timestamp']}")
        lines.append(f"   Reason: {'; '.join(reasons)}")
        lines.append(f"   Action: `{e['action']}` on `{e['object']}` | Score: {e['risk_score']}")
        lines.append("")
    return "\n".join(lines)


def _fmt_explain(events: list[dict], prompt: str) -> str:
    if not events:
        return "No violation details found. Please be more specific about the user or event."
    e = events[0]
    lines = [
        f"## Violation Explanation — {e['username']}\n",
        f"**What happened:**",
        f"User **{e['username']}** performed a `{e['action']}` operation on the `{e['object']}` "
        f"table in database `{e['database']}` at **{e['timestamp']}**.",
        "",
        f"**Why it is a risk:**",
    ]
    reasons = []
    if e["after_hours"]:          reasons.append("The access occurred **outside approved business hours** (before 6 AM or after 8 PM).")
    if int(e["rows"] or 0) > 10000: reasons.append(f"A large volume of **{int(e['rows']):,} rows** was accessed, indicating potential data exfiltration.")
    if e["failed"]:               reasons.append("The operation **failed**, which may indicate an unauthorised access attempt.")
    if e["action"].upper() in ("GRANT","DROP","TRUNCATE"): reasons.append(f"The `{e['action']}` operation is a **privileged action** that can permanently alter data or permissions.")
    if not reasons: reasons.append("The combination of user, time, and data volume is statistically abnormal.")
    for r in reasons:
        lines.append(f"- {r}")
    lines += [
        "",
        f"**Risk Assessment:** Score `{e['risk_score']}/100` — **{e['risk_level']}**",
        "",
        "**Recommended Actions:**",
        f"1. Investigate why **{e['username']}** accessed `{e['object']}` at this time.",
        "2. Verify this was an authorised and documented operation.",
        "3. Review access privileges — apply least-privilege principle.",
        "4. Enable a Guardium policy alert to notify on future similar events.",
    ]
    return "\n".join(lines)


def _fmt_general(events: list[dict], prompt: str) -> str:
    if not events:
        return "No relevant events found in the audit database matching your query."
    lines = [f"**Security Analysis — {len(events)} relevant event(s) found**\n"]
    for e in events[:8]:
        icon = _risk_icon(e["risk_level"])
        lines.append(f"{icon} **{e['username']}** | `{e['action']}` on `{e['object']}` | {e['timestamp']} | Score: {e['risk_score']}")
    if len(events) > 8:
        lines.append(f"\n_...and {len(events)-8} more events._")
    return "\n".join(lines)


def _call_smart_mock(prompt: str, context: str, intent: str = "general") -> str:
    events = _parse_context_events(context)
    dispatch = {
        "top_risky_users":       _fmt_top_users,
        "critical_violations":   _fmt_violations,
        "user_access":           _fmt_user_access,
        "after_hours":           _fmt_after_hours,
        "privilege_escalation":  _fmt_privilege_escalation,
        "data_export":           _fmt_data_export,
        "compliance_pci":        _fmt_compliance,
        "compliance_sox":        _fmt_compliance,
        "compliance_gdpr":       _fmt_compliance,
        "compliance_hipaa":      _fmt_compliance,
        "anomaly_report":        _fmt_anomaly,
        "explain_violation":     _fmt_explain,
    }
    handler = dispatch.get(intent, _fmt_general)
    return handler(events, prompt)


# ─────────────────────────────────────────────────────────────────────────────
# Cloud/local providers
# ─────────────────────────────────────────────────────────────────────────────

def _call_ollama(prompt: str, context: str) -> str:
    full = f"{SYSTEM_PROMPT}\n\nContext:\n{context}\n\nQuestion: {prompt}\n\nAnswer:"
    try:
        resp = requests.post(
            f"{OLLAMA_BASE_URL}/api/generate",
            json={"model": OLLAMA_MODEL, "prompt": full, "stream": False,
                  "options": {"temperature": 0.2, "num_predict": 1024}},
            timeout=120,
        )
        resp.raise_for_status()
        return resp.json().get("response", "").strip()
    except requests.RequestException as exc:
        return (f"**Ollama unavailable.** Start it with `ollama run {OLLAMA_MODEL}`.\n\n"
                f"Error: {exc}\n\n_Tip: Set `LLM_PROVIDER=mock` in .env to use the built-in analyser._")


def _call_openai(prompt: str, context: str) -> str:
    try:
        from openai import OpenAI
        client = OpenAI(api_key=OPENAI_API_KEY)
        resp = client.chat.completions.create(
            model=OPENAI_MODEL,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user",   "content": f"Context:\n{context}\n\nQuestion: {prompt}"},
            ],
            temperature=0.2, max_tokens=1024,
        )
        return resp.choices[0].message.content.strip()
    except Exception as exc:
        return f"**OpenAI error:** {exc}"


def _call_azure(prompt: str, context: str) -> str:
    try:
        from openai import AzureOpenAI
        client = AzureOpenAI(
            api_key=AZURE_OPENAI_KEY, api_version="2024-02-01",
            azure_endpoint=AZURE_OPENAI_ENDPOINT,
        )
        resp = client.chat.completions.create(
            model=AZURE_DEPLOYMENT_NAME,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user",   "content": f"Context:\n{context}\n\nQuestion: {prompt}"},
            ],
            temperature=0.2, max_tokens=1024,
        )
        return resp.choices[0].message.content.strip()
    except Exception as exc:
        return f"**Azure OpenAI error:** {exc}"


def _call_groq(prompt: str, context: str) -> str:
    """Groq API — free tier, extremely fast, supports Llama3/Mixtral.
    Get a free key at https://console.groq.com"""
    try:
        from groq import Groq
        client = Groq(api_key=GROQ_API_KEY)
        resp = client.chat.completions.create(
            model=GROQ_MODEL,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user",   "content": f"Context:\n{context}\n\nQuestion: {prompt}"},
            ],
            temperature=0.2, max_tokens=1024,
        )
        return resp.choices[0].message.content.strip()
    except ImportError:
        return ("**groq package not installed.** Run: `pip install groq`\n\n"
                "_Tip: Set `LLM_PROVIDER=mock` in .env to use the built-in analyser._")
    except Exception as exc:
        return f"**Groq error:** {exc}"


def _call_anthropic(prompt: str, context: str) -> str:
    """Anthropic Claude — set ANTHROPIC_API_KEY in .env"""
    try:
        import anthropic
        client = anthropic.Anthropic(api_key=ANTHROPIC_API_KEY)
        msg = client.messages.create(
            model=ANTHROPIC_MODEL,
            max_tokens=1024,
            system=SYSTEM_PROMPT,
            messages=[{"role": "user",
                       "content": f"Context:\n{context}\n\nQuestion: {prompt}"}],
        )
        return msg.content[0].text.strip()
    except ImportError:
        return ("**anthropic package not installed.** Run: `pip install anthropic`\n\n"
                "_Tip: Set `LLM_PROVIDER=mock` in .env to use the built-in analyser._")
    except Exception as exc:
        return f"**Anthropic error:** {exc}"


# ─────────────────────────────────────────────────────────────────────────────
# Public API
# ─────────────────────────────────────────────────────────────────────────────

def query_llm(prompt: str, context: str, intent: str = "general") -> str:
    """
    Send prompt + context to the configured LLM provider.
    `intent` is used by the smart mock to route to the correct formatter.
    """
    provider = LLM_PROVIDER.lower()
    log.debug("LLM query provider=%s intent=%s", provider, intent)

    if provider == "ollama":      return _call_ollama(prompt, context)
    if provider == "openai":      return _call_openai(prompt, context)
    if provider == "azure":       return _call_azure(prompt, context)
    if provider == "groq":        return _call_groq(prompt, context)
    if provider == "anthropic":   return _call_anthropic(prompt, context)
    if provider == "mock":        return _call_smart_mock(prompt, context, intent)
    raise ValueError(f"Unknown LLM_PROVIDER: {provider!r}. "
                     "Use: ollama | openai | azure | groq | anthropic | mock")


def provider_label() -> str:
    """Human-readable label for the active provider (shown in UI)."""
    labels = {
        "ollama":    f"🦙 Ollama ({OLLAMA_MODEL})",
        "openai":    f"🤖 OpenAI ({OPENAI_MODEL})",
        "azure":     f"☁️ Azure OpenAI ({AZURE_DEPLOYMENT_NAME})",
        "groq":      f"⚡ Groq ({GROQ_MODEL})",
        "anthropic": f"🧠 Anthropic ({ANTHROPIC_MODEL})",
        "mock":      "🔬 Smart Mock Analyser (no API key needed)",
    }
    return labels.get(LLM_PROVIDER.lower(), LLM_PROVIDER)


def is_llm_available() -> bool:
    provider = LLM_PROVIDER.lower()
    if provider == "mock":        return True
    if provider == "ollama":
        try:
            return requests.get(f"{OLLAMA_BASE_URL}/api/tags", timeout=3).status_code == 200
        except Exception:
            return False
    if provider == "openai":      return bool(OPENAI_API_KEY)
    if provider == "azure":       return bool(AZURE_OPENAI_KEY and AZURE_OPENAI_ENDPOINT)
    if provider == "groq":        return bool(GROQ_API_KEY)
    if provider == "anthropic":   return bool(ANTHROPIC_API_KEY)
    return False
