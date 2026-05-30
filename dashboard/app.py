# -*- coding: utf-8 -*-
"""
MetLife Guardium AI Copilot — Full-Feature Dashboard
8 pages, all gaps implemented.
Run: python run.py  (or streamlit run dashboard/app.py)
"""

import sys, os, io
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("LLM_PROVIDER", "mock")

import streamlit as st
import pandas as pd
import plotly.graph_objects as go
from datetime import datetime, date, timedelta

from config.settings import APP_TITLE, APP_ICON, COMPANY_NAME, AUTH_ENABLED
from src.parser import parse_csv
from src.metlife_rules import score_events_metlife
from src.risk_engine import get_risk_summary
from src.uba import (UBAModel, compute_baselines, check_velocity,
                     check_impossible_travel, compare_peer_groups)
from src.compliance_reporter import generate_report, format_report_markdown, FRAMEWORKS
from src.rag_chain import ask, _detect_intent
from src.pii_detector import mask_pii, mask_display_df
from src.prompt_guard import injection_score
from src.llm_client import query_llm, is_llm_available, provider_label
from src.vector_store import embed_and_store, delete_collection
from src.conversation_memory import ConversationMemory
from src.risk_profiles import build_risk_profiles, get_top_profiles, get_escalating_users
from src.lateral_movement import detect_lateral_movement, get_most_connected_users, summarise_graph
from src.temporal_anomaly import build_hourly_baselines, detect_temporal_anomalies, baseline_coverage
from src.case_manager import (create_case, get_all_cases, get_case,
                               update_status, add_note, delete_case, case_summary)
from src.custom_rules import get_rules, add_rule, delete_rule, toggle_rule, FIELD_OPTIONS, CONDITION_OPS
from src.auth import (render_login_page, render_user_header,
                      is_authenticated, get_current_user, require_permission)

# ══════════════════════════════════════════════════════════════════════════
# PAGE CONFIG
# ══════════════════════════════════════════════════════════════════════════
st.set_page_config(
    page_title=f"MetLife {APP_TITLE}",
    page_icon=APP_ICON,
    layout="wide",
    initial_sidebar_state="expanded",
)

# ══════════════════════════════════════════════════════════════════════════
# MASTER CSS  (same design system as before — abbreviated for brevity)
# ══════════════════════════════════════════════════════════════════════════
st.markdown("""<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&family=Space+Grotesk:wght@400;500;600;700&display=swap');
:root{--bg:#030712;--card:#0d1929;--surf:#111f33;--hover:#162740;
      --border:rgba(148,163,184,.08);--borderb:rgba(99,179,237,.2);
      --blue:#3b82f6;--bluel:#60a5fa;--cyan:#22d3ee;--pur:#a78bfa;
      --crit:#ef4444;--high:#f97316;--med:#fbbf24;--low:#4ade80;
      --t1:#f0f6ff;--t2:#94a3b8;--t3:#475569;--r:14px;--rs:8px;}
*{box-sizing:border-box;}
#MainMenu,footer,header,[data-testid="stToolbar"],[data-testid="stDecoration"],.stDeployButton{display:none!important;visibility:hidden!important;}
.stApp{background:var(--bg)!important;font-family:'Inter',sans-serif!important;}
.block-container{padding:1.5rem 2rem 3rem!important;max-width:1600px!important;}
[data-testid="stSidebar"]{background:linear-gradient(180deg,#0a1628,#060e1a,#030712)!important;border-right:1px solid var(--borderb)!important;}
.page-hero{border-radius:var(--r);padding:28px 36px 24px;margin-bottom:24px;border:1px solid var(--borderb);position:relative;overflow:hidden;}
.page-hero::after{content:'';position:absolute;top:0;right:0;width:350px;height:100%;background:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='80' height='80'%3E%3Cpolygon points='40,4 76,22 76,58 40,76 4,58 4,22' fill='none' stroke='rgba(99,179,237,0.07)' stroke-width='1'/%3E%3C/svg%3E") repeat;pointer-events:none;}
.hero-dashboard{background:radial-gradient(ellipse at 10% 50%,rgba(56,189,248,.12),transparent 55%),radial-gradient(ellipse at 90% 20%,rgba(168,85,247,.1),transparent 50%),linear-gradient(135deg,#0a1628,#060e1a);}
.hero-chat{background:radial-gradient(ellipse at 90% 50%,rgba(56,189,248,.15),transparent 55%),radial-gradient(ellipse at 10% 20%,rgba(99,102,241,.12),transparent 50%),linear-gradient(135deg,#0f0d22,#060e1a);}
.hero-compliance{background:radial-gradient(ellipse at 50% 0%,rgba(16,185,129,.12),transparent 60%),linear-gradient(135deg,#07150f,#060e1a);}
.hero-uba{background:radial-gradient(ellipse at 0% 50%,rgba(239,68,68,.12),transparent 50%),radial-gradient(ellipse at 100% 50%,rgba(245,158,11,.08),transparent 50%),linear-gradient(135deg,#170a0a,#060e1a);}
.hero-investigate{background:radial-gradient(ellipse at 50% 0%,rgba(96,165,250,.15),transparent 60%),linear-gradient(135deg,#0a1428,#060e1a);}
.hero-cases{background:radial-gradient(ellipse at 0% 100%,rgba(167,139,250,.12),transparent 55%),linear-gradient(135deg,#100d22,#060e1a);}
.hero-rules{background:radial-gradient(ellipse at 100% 0%,rgba(251,191,36,.1),transparent 50%),linear-gradient(135deg,#18130a,#060e1a);}
.hero-admin{background:radial-gradient(ellipse at 100% 0%,rgba(99,102,241,.12),transparent 50%),linear-gradient(135deg,#0d0f22,#060e1a);}
.hero-title{font-family:'Space Grotesk',sans-serif!important;font-size:26px!important;font-weight:700!important;color:var(--t1)!important;margin:0 0 4px!important;letter-spacing:-.5px!important;position:relative;z-index:1;}
.hero-sub{font-size:13px!important;color:var(--t2)!important;margin:0!important;position:relative;z-index:1;}
.hero-badge{display:inline-flex;align-items:center;gap:6px;background:rgba(239,68,68,.15);border:1px solid rgba(239,68,68,.3);color:#fca5a5;padding:4px 12px;border-radius:20px;font-size:12px;font-weight:600;position:relative;z-index:1;}
.hero-badge.ok{background:rgba(74,222,128,.1);border-color:rgba(74,222,128,.25);color:#86efac;}
.hero-badge.warn{background:rgba(251,191,36,.1);border-color:rgba(251,191,36,.25);color:#fde68a;}
.kpi-card{background:var(--card);border:1px solid var(--border);border-radius:var(--r);padding:20px;position:relative;overflow:hidden;transition:all .25s;}
.kpi-card:hover{transform:translateY(-3px);border-color:var(--borderb);box-shadow:0 4px 32px rgba(0,0,0,.5);}
.kpi-card::before{content:'';position:absolute;top:0;left:0;right:0;height:3px;border-radius:var(--r) var(--r) 0 0;}
.kpi-total::before{background:linear-gradient(90deg,var(--blue),var(--cyan));}
.kpi-crit::before{background:linear-gradient(90deg,#ef4444,#dc2626);}
.kpi-high::before{background:linear-gradient(90deg,#f97316,#ea580c);}
.kpi-medium::before{background:linear-gradient(90deg,#fbbf24,#d97706);}
.kpi-low::before{background:linear-gradient(90deg,#4ade80,#16a34a);}
.kpi-icon{font-size:22px;margin-bottom:10px;display:block;}
.kpi-val{font-family:'Space Grotesk',sans-serif;font-size:36px;font-weight:700;color:var(--t1);line-height:1;margin-bottom:4px;letter-spacing:-1px;}
.kpi-lbl{font-size:12px;font-weight:500;color:var(--t2);text-transform:uppercase;letter-spacing:.8px;}
.kpi-pulse::after{content:'';position:absolute;top:16px;right:16px;width:8px;height:8px;border-radius:50%;background:var(--crit);animation:pdot 2s infinite;}
@keyframes pdot{0%,100%{box-shadow:0 0 0 0 rgba(239,68,68,.5);}50%{box-shadow:0 0 0 6px rgba(239,68,68,0);}}
.chart-container{background:var(--card);border:1px solid var(--border);border-radius:var(--r);padding:20px;margin-bottom:16px;}
.chart-title{font-family:'Space Grotesk',sans-serif;font-size:15px;font-weight:600;color:var(--t1);margin:0 0 12px;display:flex;align-items:center;gap:8px;}
[data-testid="stDataFrame"] th{background:var(--surf)!important;color:var(--t2)!important;font-size:11px!important;font-weight:600!important;text-transform:uppercase!important;letter-spacing:.8px!important;}
[data-testid="stDataFrame"] td{color:var(--t1)!important;font-size:13px!important;border-bottom:1px solid var(--border)!important;background:var(--card)!important;}
[data-testid="stDataFrame"] tr:hover td{background:var(--hover)!important;}
.stButton>button[kind="primary"]{background:linear-gradient(135deg,#2563eb,#3b82f6)!important;border:none!important;border-radius:var(--rs)!important;color:white!important;font-weight:600!important;transition:all .2s!important;box-shadow:0 4px 16px rgba(59,130,246,.35)!important;}
.stButton>button[kind="primary"]:hover{transform:translateY(-1px)!important;box-shadow:0 6px 24px rgba(59,130,246,.5)!important;}
.stButton>button:not([kind="primary"]){background:var(--surf)!important;border:1px solid var(--borderb)!important;border-radius:var(--rs)!important;color:var(--t2)!important;font-weight:500!important;transition:all .2s!important;}
.stButton>button:not([kind="primary"]):hover{border-color:var(--bluel)!important;color:var(--t1)!important;background:var(--hover)!important;}
.stSelectbox>div>div,.stTextInput>div>div>input,[data-testid="stDateInput"] input{background:var(--surf)!important;border:1px solid var(--borderb)!important;border-radius:var(--rs)!important;color:var(--t1)!important;font-size:13px!important;}
.stSelectbox label,.stTextInput label,[data-testid="stDateInput"] label,.stCheckbox label,.stFileUploader label,[data-testid="stRadio"] label,.stNumberInput label,.stTextArea label{color:var(--t2)!important;font-size:13px!important;font-weight:500!important;}
.stTextArea textarea{background:var(--surf)!important;border:1px solid var(--borderb)!important;color:var(--t1)!important;}
[data-testid="stChatMessage"]{background:var(--card)!important;border:1px solid var(--border)!important;border-radius:var(--r)!important;padding:16px 20px!important;margin-bottom:10px!important;}
[data-testid="stChatInput"] input{color:var(--t1)!important;font-size:14px!important;}
.alert-card{border-radius:var(--rs);padding:14px 16px;margin-bottom:10px;display:flex;align-items:flex-start;gap:12px;border:1px solid;}
.alert-critical{background:rgba(239,68,68,.08);border-color:rgba(239,68,68,.25);color:#fca5a5;}
.alert-warning{background:rgba(251,191,36,.08);border-color:rgba(251,191,36,.25);color:#fde68a;}
.alert-success{background:rgba(74,222,128,.08);border-color:rgba(74,222,128,.25);color:#86efac;}
.alert-info{background:rgba(59,130,246,.08);border-color:rgba(59,130,246,.25);color:#93c5fd;}
.badge{display:inline-flex;align-items:center;gap:5px;padding:3px 10px;border-radius:20px;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.5px;}
.badge-critical{background:rgba(239,68,68,.15);color:#fca5a5;border:1px solid rgba(239,68,68,.3);}
.badge-high{background:rgba(249,115,22,.15);color:#fdba74;border:1px solid rgba(249,115,22,.3);}
.badge-medium{background:rgba(251,191,36,.12);color:#fde68a;border:1px solid rgba(251,191,36,.3);}
.badge-low{background:rgba(74,222,128,.1);color:#86efac;border:1px solid rgba(74,222,128,.25);}
.badge-ok{background:rgba(34,211,238,.1);color:#67e8f9;border:1px solid rgba(34,211,238,.25);}
.anomaly-card{background:var(--card);border:1px solid var(--border);border-left:3px solid var(--crit);border-radius:var(--rs);padding:14px 16px;margin-bottom:10px;transition:all .2s;}
.anomaly-card:hover{background:var(--hover);}
.case-card{background:var(--card);border:1px solid var(--border);border-radius:var(--r);padding:16px 18px;margin-bottom:10px;transition:all .2s;}
.case-card:hover{border-color:var(--borderb);background:var(--hover);}
.compliance-box{border-radius:var(--r);padding:20px 24px;margin-bottom:20px;border:1px solid;display:flex;align-items:center;gap:16px;}
.compliance-nok{background:rgba(239,68,68,.06);border-color:rgba(239,68,68,.25);}
.compliance-ok{background:rgba(74,222,128,.06);border-color:rgba(74,222,128,.2);}
.compliance-status-text{font-family:'Space Grotesk',sans-serif;font-size:22px;font-weight:700;}
.compliance-nok .compliance-status-text{color:#fca5a5;}
.compliance-ok .compliance-status-text{color:#86efac;}
.sidebar-logo{background:linear-gradient(135deg,rgba(59,130,246,.1),rgba(34,211,238,.05));border:1px solid rgba(59,130,246,.15);border-radius:var(--r);padding:20px 16px;text-align:center;margin-bottom:8px;}
.status-dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px;}
.status-green{background:var(--low);box-shadow:0 0 6px rgba(74,222,128,.5);}
.status-red{background:var(--crit);box-shadow:0 0 6px rgba(239,68,68,.5);}
[data-testid="stMetric"]{background:var(--card)!important;border:1px solid var(--border)!important;border-radius:var(--r)!important;padding:16px!important;}
[data-testid="stMetricLabel"]{color:var(--t2)!important;font-size:12px!important;font-weight:600!important;text-transform:uppercase!important;letter-spacing:.6px!important;}
[data-testid="stMetricValue"]{color:var(--t1)!important;font-family:'Space Grotesk',sans-serif!important;font-size:28px!important;}
[data-testid="stExpander"]{background:var(--card)!important;border:1px solid var(--border)!important;border-radius:var(--rs)!important;}
[data-testid="stExpander"] summary{color:var(--t2)!important;font-weight:500!important;}
[data-testid="stTabs"] button[role="tab"]{color:var(--t3)!important;font-weight:500!important;font-size:13px!important;}
[data-testid="stTabs"] button[role="tab"][aria-selected="true"]{color:var(--bluel)!important;border-bottom:2px solid var(--blue)!important;background:rgba(59,130,246,.06)!important;}
[data-testid="stDivider"]{border-color:var(--border)!important;}
::-webkit-scrollbar{width:6px;height:6px;}
::-webkit-scrollbar-thumb{background:var(--surf);border-radius:3px;}
</style>""", unsafe_allow_html=True)

# ══════════════════════════════════════════════════════════════════════════
# CHART DEFAULTS
# ══════════════════════════════════════════════════════════════════════════
_CL = dict(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
           font=dict(family="Inter", color="#94a3b8", size=12),
           margin=dict(l=0, r=0, t=20, b=0),
           colorway=["#3b82f6","#22d3ee","#a78bfa","#f97316","#4ade80","#fbbf24"])
_LB = dict(bgcolor="rgba(0,0,0,0)", bordercolor="rgba(255,255,255,0.08)")
_RC = {"critical":"#ef4444","high":"#f97316","medium":"#fbbf24","low":"#4ade80",
       "Critical":"#ef4444","High":"#f97316","Medium":"#fbbf24","Low":"#4ade80"}


# ══════════════════════════════════════════════════════════════════════════
# SESSION STATE
# ══════════════════════════════════════════════════════════════════════════
_DEFAULTS = dict(
    events=[], scored_events=[], uba_model=None,
    chat_history=[], vector_loaded=False, data_loaded=False,
    alert_count=0, last_ingest="Never",
    selected_user=None,
    date_from=None, date_to=None,
    conv_memory=ConversationMemory(max_turns=6),
    risk_profiles={},
)
for k, v in _DEFAULTS.items():
    if k not in st.session_state:
        st.session_state[k] = v

# ══════════════════════════════════════════════════════════════════════════
# AUTH
# ══════════════════════════════════════════════════════════════════════════
if AUTH_ENABLED and not is_authenticated():
    render_login_page()
    st.stop()
user = get_current_user()
user_role = getattr(user, "role", "admin") if user else "admin"


# ══════════════════════════════════════════════════════════════════════════
# SIDEBAR
# ══════════════════════════════════════════════════════════════════════════
with st.sidebar:
    crit_n = sum(1 for e in st.session_state.scored_events if e.get("risk_level") == "critical")
    badge  = (f'<span class="hero-badge">🔴 {crit_n} Critical</span>'
              if crit_n else '<span class="hero-badge ok">✅ Clear</span>')
    st.markdown(f"""<div class="sidebar-logo">
        <span style="font-size:40px;display:block;margin-bottom:8px;filter:drop-shadow(0 0 12px rgba(59,130,246,.5))">{APP_ICON}</span>
        <div style="font-family:'Space Grotesk',sans-serif;font-size:15px;font-weight:700;color:#f0f6ff">{COMPANY_NAME}</div>
        <div style="font-size:11px;color:#475569;margin-top:2px">GUARDIUM AI COPILOT</div>
    </div><div style="text-align:center;margin:-4px 0 12px">{badge}</div>""", unsafe_allow_html=True)

    if user:
        render_user_header()
    st.divider()

    page = st.radio("Nav", [
        "📊 Dashboard", "🤖 AI Copilot Chat",
        "📋 Compliance Reports", "🔬 UBA / Anomaly",
        "👤 User Investigation", "📁 Case Management",
        "⚙️ Custom Rules", "🔧 Ingestion & Admin",
    ], label_visibility="collapsed")

    st.divider()

    # ── Global date filter ────────────────────────────────────────────────
    st.markdown('<p style="color:#60a5fa;font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:1px;margin-bottom:6px">Date Filter</p>', unsafe_allow_html=True)
    col_d1, col_d2 = st.columns(2)
    with col_d1:
        st.session_state.date_from = st.date_input("From", value=date(2026,1,1), label_visibility="collapsed", key="df_from")
    with col_d2:
        st.session_state.date_to   = st.date_input("To",   value=date.today(),   label_visibility="collapsed", key="df_to")

    st.divider()

    # ── Data loading ──────────────────────────────────────────────────────
    st.markdown('<p style="color:#60a5fa;font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:1px;margin-bottom:6px">Audit Log Source</p>', unsafe_allow_html=True)
    uploaded   = st.file_uploader("CSV", type=["csv"], label_visibility="collapsed")
    use_sample = st.checkbox("Use sample data", value=True)

    if st.button("🔍 Load & Analyse", type="primary", use_container_width=True):
        with st.spinner("Parsing · Scoring · Profiling · Indexing…"):
            try:
                if uploaded:
                    raw = parse_csv(uploaded.getvalue())
                elif use_sample:
                    raw = parse_csv(str(Path(__file__).parent.parent / "data" / "sample_logs" / "guardium_sample.csv"))
                else:
                    st.warning("Select a source."); raw = []

                if raw:
                    scored = score_events_metlife(raw)
                    st.session_state.events        = raw
                    st.session_state.scored_events = scored
                    st.session_state.data_loaded   = True
                    st.session_state.vector_loaded = False
                    st.session_state.last_ingest   = datetime.now().strftime("%H:%M:%S")
                    st.session_state.risk_profiles = build_risk_profiles(scored)

                    uba = UBAModel(contamination=0.1)
                    uba.fit(raw)
                    st.session_state.uba_model = uba

                    delete_collection()
                    n = embed_and_store(scored)
                    st.session_state.vector_loaded = True

                    crit = sum(1 for e in scored if e.get("risk_level") == "critical")
                    st.session_state.alert_count = crit
                    st.success(f"✅ {len(raw)} events · {n} indexed · {crit} critical")
            except Exception as exc:
                st.error(f"Error: {exc}")

    if st.session_state.data_loaded:
        t = len(st.session_state.scored_events)
        c = sum(1 for e in st.session_state.scored_events if e.get("risk_level") == "critical")
        st.markdown(f"""<div style="background:rgba(59,130,246,.06);border:1px solid rgba(59,130,246,.15);border-radius:8px;padding:10px 12px;margin-top:8px">
            <div style="color:#60a5fa;font-size:12px;font-weight:600">{t} events loaded</div>
            <div style="color:#475569;font-size:11px;margin-top:2px">Last: {st.session_state.last_ingest}</div>
        </div>""", unsafe_allow_html=True)
        if c:
            st.markdown(f'<div class="alert-card alert-critical" style="margin-top:8px"><span>🚨</span><span><strong>{c} CRITICAL</strong> — immediate action required</span></div>', unsafe_allow_html=True)

    # ── Escalating users alert feed ───────────────────────────────────────
    if st.session_state.risk_profiles:
        escalating = get_escalating_users(st.session_state.risk_profiles)
        if escalating:
            st.divider()
            st.markdown('<p style="color:#fbbf24;font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:1px;margin-bottom:6px">Risk Escalation Alerts</p>', unsafe_allow_html=True)
            for p in escalating[:3]:
                st.markdown(f'<div class="alert-card alert-warning" style="padding:8px 12px;margin-bottom:4px"><span>⬆️</span><span style="font-size:12px"><strong>{p["username"]}</strong> — {p["trend_label"]} (+{p["risk_trend"]}pts)</span></div>', unsafe_allow_html=True)

    st.divider()
    llm_ok = is_llm_available()
    dot    = "status-green" if llm_ok else "status-red"
    st.markdown(f'<div style="font-size:12.5px;color:#94a3b8"><span class="status-dot {dot}"></span>{provider_label()}</div>', unsafe_allow_html=True)


# ══════════════════════════════════════════════════════════════════════════
# HELPERS
# ══════════════════════════════════════════════════════════════════════════

def _require_data() -> bool:
    if not st.session_state.data_loaded:
        st.markdown('<div class="alert-card alert-info" style="margin-top:24px"><span style="font-size:24px">👈</span><div><strong>No data loaded</strong><br><span style="font-size:12.5px">Click <strong>Load &amp; Analyse</strong> in the sidebar.</span></div></div>', unsafe_allow_html=True)
        return False
    return True

def _auto_index() -> bool:
    if not st.session_state.vector_loaded and st.session_state.data_loaded:
        with st.spinner("Indexing into vector store…"):
            try:
                delete_collection()
                embed_and_store(st.session_state.scored_events)
                st.session_state.vector_loaded = True
                st.rerun()
            except Exception as exc:
                st.error(f"Indexing error: {exc}")
        return False
    return st.session_state.vector_loaded

def _hero(title, sub, cls, badge=""):
    st.markdown(f"""<div class="page-hero {cls}">
        <div style="display:flex;justify-content:space-between;align-items:flex-start">
            <div><h2 class="hero-title">{title}</h2><p class="hero-sub">{sub}</p></div>
            <div style="padding-top:4px">{badge}</div>
        </div></div>""", unsafe_allow_html=True)

def _kpi(value, label, variant, icon, pulse=False):
    p = "kpi-pulse" if pulse else ""
    st.markdown(f'<div class="kpi-card kpi-{variant} {p}"><span class="kpi-icon">{icon}</span><div class="kpi-val">{value}</div><div class="kpi-lbl">{label}</div></div>', unsafe_allow_html=True)

def _score_color(val):
    if not isinstance(val, (int, float)): return ""
    if val >= 80: return "background-color:#ef444422;color:#fca5a5;font-weight:600"
    if val >= 60: return "background-color:#f9731622;color:#fdba74;font-weight:600"
    if val >= 40: return "background-color:#fbbf2422;color:#fde68a"
    return "color:#4ade80"

def _filter_by_date(events: list[dict]) -> list[dict]:
    d_from = st.session_state.date_from
    d_to   = st.session_state.date_to
    if not d_from and not d_to:
        return events
    out = []
    for ev in events:
        ts = ev.get("timestamp")
        if not isinstance(ts, datetime):
            out.append(ev); continue
        ev_date = ts.date()
        if d_from and ev_date < d_from: continue
        if d_to   and ev_date > d_to:   continue
        out.append(ev)
    return out

def _excel_export(df: pd.DataFrame, sheet: str = "Events") -> bytes:
    buf = io.BytesIO()
    with pd.ExcelWriter(buf, engine="openpyxl") as w:
        df.to_excel(w, index=False, sheet_name=sheet)
    return buf.getvalue()

def _pdf_export(title: str, body: str) -> bytes:
    from fpdf import FPDF
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 12, title, ln=True)
    pdf.set_font("Helvetica", size=10)
    pdf.ln(4)
    for line in body.splitlines():
        safe = line.encode("latin-1", "replace").decode("latin-1")
        pdf.multi_cell(0, 6, safe)
    return pdf.output(dest="S").encode("latin-1")


# ══════════════════════════════════════════════════════════════════════════
# CHARTS
# ══════════════════════════════════════════════════════════════════════════

def _donut(summary):
    labels = ["Critical","High","Medium","Low"]
    vals   = [summary.get("critical",0),summary.get("high",0),summary.get("medium",0),summary.get("low",0)]
    colors = ["#ef4444","#f97316","#fbbf24","#4ade80"]
    fig = go.Figure(go.Pie(labels=labels, values=vals, hole=0.62,
                           marker=dict(colors=colors, line=dict(color="#030712",width=3)),
                           textinfo="label+value", textfont=dict(size=11,color="#94a3b8"),
                           hovertemplate="<b>%{label}</b><br>%{value} events<br>%{percent}<extra></extra>"))
    total = sum(vals)
    fig.add_annotation(text=f"<b>{total}</b>", x=0.5, y=0.52,
                       font=dict(size=28,color="#f0f6ff",family="Space Grotesk"), showarrow=False)
    fig.add_annotation(text="TOTAL", x=0.5, y=0.38,
                       font=dict(size=11,color="#475569"), showarrow=False)
    fig.update_layout(**_CL, height=220, showlegend=True,
                      legend=dict(**_LB, orientation="v", x=1.02, y=0.5,
                                  font=dict(size=12,color="#94a3b8")))
    return fig

def _hbar_users(df):
    top = (df.groupby("username").agg(max_risk=("risk_score","max"),events=("action","count"))
             .sort_values("max_risk",ascending=False).head(8).reset_index())
    colors = [_RC.get("critical" if s>=80 else "high" if s>=60 else "medium" if s>=40 else "low","#60a5fa")
              for s in top["max_risk"]]
    fig = go.Figure(go.Bar(x=top["max_risk"], y=top["username"], orientation="h",
                           marker=dict(color=colors, opacity=0.85, line=dict(width=0)),
                           text=top["max_risk"], textposition="outside",
                           textfont=dict(color="#94a3b8", size=11),
                           hovertemplate="<b>%{y}</b><br>Risk: %{x}<extra></extra>"))
    fig.update_layout(**_CL, height=280, legend=_LB,
                      xaxis=dict(range=[0,115],gridcolor="rgba(255,255,255,0.05)",color="#475569"),
                      yaxis=dict(autorange="reversed",gridcolor="rgba(0,0,0,0)",color="#94a3b8"),
                      bargap=0.35)
    return fig

def _area_timeline(df):
    if "timestamp" not in df.columns: return None
    df2 = df.copy()
    df2["ts"] = pd.to_datetime(df2["timestamp"], errors="coerce")
    tl = df2.groupby(df2["ts"].dt.date).size().reset_index()
    tl.columns = ["Date","Events"]
    fig = go.Figure(go.Scatter(x=tl["Date"], y=tl["Events"], mode="lines+markers",
                               fill="tozeroy", fillcolor="rgba(59,130,246,0.08)",
                               line=dict(color="#3b82f6",width=2),
                               marker=dict(color="#60a5fa",size=7,line=dict(color="#030712",width=2)),
                               hovertemplate="<b>%{x}</b><br>%{y} events<extra></extra>"))
    fig.update_layout(**_CL, height=160,
                      xaxis=dict(gridcolor="rgba(255,255,255,0.04)",color="#475569"),
                      yaxis=dict(gridcolor="rgba(255,255,255,0.04)",color="#475569"))
    return fig

def _scatter_anomaly(anomalies):
    if not anomalies: return None
    adf = pd.DataFrame([{"User":a.get("username","?"),"Score":round(a.get("anomaly_score",0),3),
                          "Rows":a.get("rows_affected",0) or 0,
                          "Reason":a.get("anomaly_reason","")} for a in anomalies])
    fig = go.Figure(go.Scatter(
        x=adf["Score"], y=adf["Rows"], mode="markers+text",
        marker=dict(size=[max(10,min(40,int(s*50))) for s in adf["Score"]],
                    color=adf["Score"], colorscale=[[0,"#fbbf24"],[0.5,"#f97316"],[1,"#ef4444"]],
                    showscale=True, colorbar=dict(title="Anomaly",thickness=10,len=0.8,
                        tickfont=dict(color="#94a3b8"),title_font=dict(color="#94a3b8")),
                    line=dict(color="rgba(0,0,0,0.3)",width=1), opacity=0.85),
        text=adf["User"], textposition="top center",
        textfont=dict(size=11,color="#94a3b8"),
        hovertemplate="<b>%{text}</b><br>Score: %{x:.3f}<br>Rows: %{y:,}<extra></extra>"))
    fig.add_vline(x=0.5, line=dict(color="rgba(239,68,68,0.3)",dash="dash",width=1))
    fig.update_layout(**_CL, height=280,
                      xaxis=dict(title="Anomaly Score",range=[0,1.1],gridcolor="rgba(255,255,255,0.04)",color="#475569"),
                      yaxis=dict(title="Rows Affected",gridcolor="rgba(255,255,255,0.04)",color="#475569"))
    return fig

def _risk_trend_sparkline(daily: dict):
    if not daily: return None
    days = list(daily.keys())
    vals = list(daily.values())
    fig  = go.Figure(go.Scatter(x=days, y=vals, mode="lines",
                                fill="tozeroy", fillcolor="rgba(239,68,68,0.08)",
                                line=dict(color="#ef4444",width=2),
                                hovertemplate="%{x}<br>Avg score: %{y}<extra></extra>"))
    fig.update_layout(**_CL, height=100, showlegend=False,
                      xaxis=dict(visible=False), yaxis=dict(visible=False))
    return fig

def _user_timeline(events: list[dict]):
    if not events: return None
    df = pd.DataFrame(events)
    df["ts"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df["rs"] = df["risk_score"].fillna(0)
    colors = [_RC.get(str(r).lower(),"#60a5fa") for r in df.get("risk_level", ["low"]*len(df))]
    fig = go.Figure(go.Scatter(
        x=df["ts"], y=df["rs"], mode="markers+lines",
        marker=dict(color=colors, size=9, line=dict(color="#030712",width=1.5)),
        line=dict(color="rgba(96,165,250,0.3)",width=1),
        customdata=df[["action","object_name","db_name"]].values,
        hovertemplate="<b>%{x}</b><br>Risk: %{y}<br>%{customdata[0]} on %{customdata[1]} (%{customdata[2]})<extra></extra>"))
    fig.update_layout(**_CL, height=200,
                      xaxis=dict(gridcolor="rgba(255,255,255,0.04)",color="#475569"),
                      yaxis=dict(title="Risk",gridcolor="rgba(255,255,255,0.04)",color="#475569",range=[-5,105]))
    return fig


# ══════════════════════════════════════════════════════════════════════════
# PAGE 1 — DASHBOARD
# ══════════════════════════════════════════════════════════════════════════
def show_dashboard():
    scored  = _filter_by_date(st.session_state.scored_events)
    summary = get_risk_summary(scored) if scored else {}
    crit_n  = summary.get("critical",0)

    badge = (f'<span class="hero-badge">🔴 {crit_n} Critical</span>'
             if crit_n else '<span class="hero-badge ok">✅ All Clear</span>')
    _hero("📊 Database Security Overview",
          f"{COMPANY_NAME} · Guardium AI Monitoring · {datetime.now().strftime('%A, %d %B %Y %H:%M')}",
          "hero-dashboard", badge)

    if not _require_data():
        c1,c2,c3,c4,c5 = st.columns(5)
        for c,l,v,i in zip([c1,c2,c3,c4,c5],
                           ["Total Events","Critical","High","Medium","Violations"],
                           ["total","crit","high","medium","low"],
                           ["🗃️","🔴","🟠","🟡","⚡"]):
            with c: _kpi("—",l,v,i)
        return

    df = pd.DataFrame(scored)

    c1,c2,c3,c4,c5 = st.columns(5)
    with c1: _kpi(summary.get("total",0),"Total Events","total","🗃️")
    with c2: _kpi(crit_n,"Critical","crit","🔴",pulse=bool(crit_n))
    with c3: _kpi(summary.get("high",0),"High Risk","high","🟠")
    with c4: _kpi(summary.get("medium",0),"Medium","medium","🟡")
    with c5: _kpi(summary.get("total_violations",0),"Violations","low","⚡")

    st.markdown('<div style="height:8px"></div>', unsafe_allow_html=True)

    col_l, col_r = st.columns([1,1.6])
    with col_l:
        st.markdown('<div class="chart-container"><div class="chart-title">🎯 Risk Distribution</div>', unsafe_allow_html=True)
        st.plotly_chart(_donut(summary), use_container_width=True, config={"displayModeBar":False})
        st.markdown('</div>', unsafe_allow_html=True)
    with col_r:
        st.markdown('<div class="chart-container"><div class="chart-title">🏆 Top Risky Users</div>', unsafe_allow_html=True)
        st.plotly_chart(_hbar_users(df), use_container_width=True, config={"displayModeBar":False})
        st.markdown('</div>', unsafe_allow_html=True)

    # Escalating users strip
    if st.session_state.risk_profiles:
        esc = get_escalating_users(st.session_state.risk_profiles)
        if esc:
            st.markdown('<div class="chart-title" style="margin-top:8px">⬆️ Risk Escalation — Users Trending Up</div>', unsafe_allow_html=True)
            esc_cols = st.columns(min(len(esc), 4))
            for i, p in enumerate(esc[:4]):
                with esc_cols[i]:
                    _kpi(p["max_score"], p["username"], "high" if p["risk_trend"]<25 else "crit", "⬆️")

    fig_tl = _area_timeline(df)
    if fig_tl:
        st.markdown('<div class="chart-container" style="margin-top:16px"><div class="chart-title">📅 Event Timeline</div>', unsafe_allow_html=True)
        st.plotly_chart(fig_tl, use_container_width=True, config={"displayModeBar":False})
        st.markdown('</div>', unsafe_allow_html=True)

    st.markdown('<div class="chart-title" style="margin:20px 0 12px">🚨 Critical & High Risk Events</div>', unsafe_allow_html=True)
    hr_cols = [c for c in ["timestamp","username","db_name","action","object_name",
                            "rows_affected","source_ip","risk_score","risk_level"] if c in df.columns]
    hr = df[df["risk_score"]>=60][hr_cols].sort_values("risk_score",ascending=False).head(25)
    if hr.empty:
        st.markdown('<div class="alert-card alert-success">✅ No high-risk events in selected date range.</div>', unsafe_allow_html=True)
    else:
        display_hr = mask_display_df(hr, role=user_role)
        st.dataframe(display_hr.style.map(_score_color, subset=["risk_score"] if "risk_score" in hr.columns else []),
                     use_container_width=True, hide_index=True)
        st.download_button("⬇️ Export Excel", data=_excel_export(hr), file_name="high_risk_events.xlsx",
                           mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


# ══════════════════════════════════════════════════════════════════════════
# PAGE 2 — AI COPILOT CHAT  (with conversation memory + audit log)
# ══════════════════════════════════════════════════════════════════════════
def show_ai_chat():
    n_idx = len(st.session_state.scored_events) if st.session_state.vector_loaded else 0
    mem   = st.session_state.conv_memory
    llm_b = f'<span class="hero-badge {"ok" if is_llm_available() else ""}">{"🟢" if is_llm_available() else "🔴"} {provider_label()} · {n_idx} indexed</span>'
    _hero("🤖 AI Security Copilot", f"Context-aware analysis with {mem.max_turns}-turn memory · All queries audited", "hero-chat", llm_b)

    if not _require_data(): return
    if not _auto_index():   return

    # Quick query buttons
    st.markdown('<div class="chart-title">💡 Quick Queries</div>', unsafe_allow_html=True)
    examples = [
        ("👑 Top risky users","Show me the top risky users"),
        ("🔴 Critical violations","List all critical violations"),
        ("💰 Salary table","Who accessed the salary table?"),
        ("🌙 After-hours","Show all after-hours database access"),
        ("🔑 Privilege escalation","Show all privilege escalation events"),
        ("📤 Data exports","Show all data export events"),
        ("🧩 Anomaly report","Detect any unusual or anomalous activity"),
        ("💳 PCI DSS","Generate a PCI DSS compliance report"),
        ("📋 GDPR","Generate a GDPR compliance report"),
        ("🏛 SOX","Generate a SOX compliance report"),
        ("🏥 HIPAA","Generate a HIPAA compliance report"),
        ("📊 Risk summary","Summarise the overall security posture"),
    ]
    cols = st.columns(4)
    for i,(label,query) in enumerate(examples):
        if cols[i%4].button(label, key=f"q_{i}", use_container_width=True):
            st.session_state.chat_history.append({"role":"user","content":query})
            mem.add_user(query)

    st.divider()

    # Replay history
    for msg in st.session_state.chat_history:
        with st.chat_message(msg["role"]):
            st.markdown(msg["content"])

    # Input
    if prompt := st.chat_input("Ask about your audit logs…"):
        guard = injection_score(prompt)
        if guard["is_injection"]:
            st.markdown(f'<div class="alert-card alert-critical"><span>🛡️</span><div><strong>Prompt injection blocked</strong><br><span style="font-size:12px">{", ".join(guard["matched_rules"])}</span></div></div>', unsafe_allow_html=True)
        else:
            mem.add_user(prompt)
            st.session_state.chat_history.append({"role":"user","content":prompt})
            with st.chat_message("user"):
                st.markdown(prompt)
            with st.chat_message("assistant"):
                with st.spinner("Thinking…"):
                    try:
                        # Build conversation-aware prompt
                        ctx_prefix = mem.build_context_prefix()
                        augmented  = f"{ctx_prefix}\n\nCurrent question: {prompt}" if ctx_prefix else prompt
                        resp       = ask(augmented)
                        st.markdown(resp.answer)
                        mem.add_assistant(resp.answer)
                        # Audit log
                        analyst = getattr(user,"username","unknown") if user else "unknown"
                        mem.log_query(prompt, resp.intent, resp.context_used, resp.answer, analyst)
                        if resp.sources:
                            with st.expander(f"📎 {resp.context_used} sources · intent: `{resp.intent}`"):
                                for i,src in enumerate(resp.sources,1):
                                    m   = src.get("metadata",{})
                                    rel = round((1-src.get("distance",1))*100,1)
                                    st.markdown(f"**[{i}]** {rel}% · `{m.get('username','-')}` · {m.get('risk_level','-').upper()} · Score {m.get('risk_score','-')}")
                                    st.caption(f"> {src['document'][:180]}…")
                    except Exception as exc:
                        resp = type("R",(),{"answer":str(exc),"intent":"error","context_used":0,"sources":[]})()
                        st.error(str(exc))
                        mem.add_assistant(str(exc))
            st.session_state.chat_history.append({"role":"assistant","content":resp.answer})

    col_cl, col_dl = st.columns([1,1])
    with col_cl:
        if st.session_state.chat_history and st.button("🗑️ Clear Chat"):
            st.session_state.chat_history = []
            mem.clear()
            st.rerun()
    with col_dl:
        audit_log = mem.get_audit_log()
        if audit_log:
            import json
            st.download_button("⬇️ Download Audit Log",
                               data=json.dumps(audit_log, indent=2),
                               file_name=f"copilot_audit_{date.today()}.json",
                               mime="application/json")


# ══════════════════════════════════════════════════════════════════════════
# PAGE 3 — COMPLIANCE REPORTS  (with PDF + Excel export)
# ══════════════════════════════════════════════════════════════════════════
def show_compliance():
    _hero("📋 Compliance Reports",
          f"{COMPANY_NAME} · PCI DSS · SOX · GDPR · HIPAA · NYDFS 23 NYCRR 500",
          "hero-compliance")
    if not _require_data(): return

    scored = _filter_by_date(st.session_state.scored_events)
    fw_icons = {"PCI_DSS":"💳","SOX":"🏛","GDPR":"📋","HIPAA":"🏥","NYDFS":"🗽"}

    c1,c2,c3 = st.columns(3)
    with c1: framework  = st.selectbox("Framework", list(FRAMEWORKS.keys()),
                                       format_func=lambda k: f"{fw_icons.get(k,'📋')} {FRAMEWORKS[k]['full_name']}")
    with c2: start_date = st.date_input("Period Start", value=date(2026,1,1))
    with c3: end_date   = st.date_input("Period End",   value=date.today())

    llm_enhance = st.checkbox("✨ AI-enhanced narrative", value=True)

    if st.button("📄 Generate Report", type="primary"):
        with st.spinner("Generating…"):
            try:
                report = generate_report(scored, framework, start_date, end_date)
                md     = format_report_markdown(report)
                v      = report["violations_summary"]
                is_ok  = report["status"] == "COMPLIANT"
                cls    = "compliance-ok" if is_ok else "compliance-nok"
                icon   = "✅" if is_ok else "❌"
                fwname = FRAMEWORKS[framework]["full_name"]

                st.markdown(f"""<div class="compliance-box {cls}">
                    <span style="font-size:40px">{icon}</span>
                    <div><div class="compliance-status-text">{report['status']}</div>
                    <div style="font-size:13px;color:#94a3b8">{fwname} · {start_date} to {end_date}</div></div>
                </div>""", unsafe_allow_html=True)

                c1,c2,c3,c4,c5 = st.columns(5)
                with c1: _kpi(v["total"],"Flagged","total","⚡")
                with c2: _kpi(v["critical"],"Critical","crit","🔴",pulse=bool(v["critical"]))
                with c3: _kpi(v["high"],"High","high","🟠")
                with c4: _kpi(v["medium"],"Medium","medium","🟡")
                with c5: _kpi(len(report["affected_assets"]),"Assets","low","🗄️")

                st.markdown('<div style="height:12px"></div>', unsafe_allow_html=True)
                tab1, tab2, tab3 = st.tabs(["📊 Report","📝 Markdown","⬇️ Export"])

                with tab1:
                    ca, cb = st.columns([1.4,1])
                    with ca:
                        st.markdown('<div class="chart-title">📝 Executive Summary</div>', unsafe_allow_html=True)
                        st.markdown(f'<div class="alert-card alert-info"><pre style="margin:0;font-size:12.5px;color:#93c5fd;white-space:pre-wrap">{report["executive_summary"]}</pre></div>', unsafe_allow_html=True)
                        if report["top_violators"]:
                            st.markdown('<div class="chart-title" style="margin-top:16px">👤 Top Violators</div>', unsafe_allow_html=True)
                            vdf = pd.DataFrame(report["top_violators"])
                            st.dataframe(vdf.style.map(_score_color, subset=["risk_score"] if "risk_score" in vdf.columns else []),
                                         use_container_width=True, hide_index=True)
                    with cb:
                        st.markdown('<div class="chart-title">✅ Requirements Status</div>', unsafe_allow_html=True)
                        for req_id, status in report["requirements_status"].items():
                            ok  = status == "PASSED"
                            cls2= "alert-success" if ok else "alert-critical"
                            ico2= "✅" if ok else "❌"
                            desc= FRAMEWORKS[framework]["requirements"].get(req_id,"")
                            st.markdown(f'<div class="alert-card {cls2}" style="padding:10px 14px;margin-bottom:6px"><span>{ico2}</span><span><strong>{req_id}</strong> — {desc}</span></div>', unsafe_allow_html=True)

                    st.markdown('<div class="chart-title" style="margin-top:16px">💡 Recommendations</div>', unsafe_allow_html=True)
                    for i,rec in enumerate(report["recommendations"],1):
                        st.markdown(f'<div style="display:flex;gap:12px;align-items:flex-start;padding:10px 0;border-bottom:1px solid rgba(255,255,255,.05)"><span style="background:#3b82f6;color:white;border-radius:50%;width:22px;height:22px;display:flex;align-items:center;justify-content:center;font-size:11px;font-weight:700;flex-shrink:0">{i}</span><span style="color:#94a3b8;font-size:13px">{rec}</span></div>', unsafe_allow_html=True)

                    if llm_enhance and st.session_state.vector_loaded:
                        st.divider()
                        st.markdown(f'<div class="chart-title">🤖 {provider_label()} AI Analysis</div>', unsafe_allow_html=True)
                        with st.spinner("Generating AI narrative…"):
                            r = ask(f"Generate a {fwname} compliance report")
                            st.markdown(r.answer)

                with tab2:
                    st.markdown(md)

                with tab3:
                    ec1, ec2, ec3 = st.columns(3)
                    with ec1:
                        st.download_button("⬇️ Markdown (.md)", data=md,
                                           file_name=f"MetLife_{framework}_{start_date}.md",
                                           mime="text/markdown")
                    with ec2:
                        viol_df = pd.DataFrame(report["top_violators"]) if report["top_violators"] else pd.DataFrame()
                        if not viol_df.empty:
                            st.download_button("⬇️ Excel (.xlsx)", data=_excel_export(viol_df, "Violations"),
                                               file_name=f"MetLife_{framework}_{start_date}.xlsx",
                                               mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
                    with ec3:
                        try:
                            st.download_button("⬇️ PDF (.pdf)", data=_pdf_export(f"{fwname} Report", md),
                                               file_name=f"MetLife_{framework}_{start_date}.pdf",
                                               mime="application/pdf")
                        except Exception:
                            st.caption("PDF requires fpdf2 — pip install fpdf2")

            except Exception as exc:
                st.error(f"Report error: {exc}")


# ══════════════════════════════════════════════════════════════════════════
# PAGE 4 — UBA / ANOMALY  (IsolationForest + peer groups + temporal + lateral)
# ══════════════════════════════════════════════════════════════════════════
def show_uba():
    _hero("🔬 User Behaviour Analytics",
          "IsolationForest · Peer-Group Comparison · Temporal Baseline · Lateral Movement · Velocity",
          "hero-uba")
    if not _require_data(): return

    scored = _filter_by_date(st.session_state.scored_events)
    model  = st.session_state.uba_model

    if not model or not model._is_fitted:
        with st.spinner("Training IsolationForest…"):
            model = UBAModel(contamination=0.1)
            model.fit(scored)
            st.session_state.uba_model = model

    anomalies = model.get_top_anomalies(scored, top_n=20)
    vel        = check_velocity(scored, window_minutes=5, threshold=5)
    travel     = check_impossible_travel(scored)

    c1,c2,c3,c4 = st.columns(4)
    with c1: _kpi(len(anomalies),"ML Anomalies","crit" if anomalies else "low","🤖",pulse=bool(anomalies))
    with c2: _kpi(len(vel),"Velocity Alerts","high" if vel else "low","⚡",pulse=bool(vel))
    with c3: _kpi(len(travel),"Impossible Travel","crit" if travel else "low","✈️",pulse=bool(travel))
    with c4: _kpi(len(scored),"Events Analysed","total","🗃️")

    tab_iso, tab_peer, tab_temp, tab_lat = st.tabs(
        ["🤖 IsolationForest","👥 Peer Groups","⏱ Temporal","🔗 Lateral Movement"])

    # ── IsolationForest ────────────────────────────────────────────────────
    with tab_iso:
        col_sc, col_ca = st.columns([1.2,1])
        with col_sc:
            fig_sc = _scatter_anomaly(anomalies)
            if fig_sc:
                st.markdown('<div class="chart-container"><div class="chart-title">🎯 Anomaly Score vs Volume</div>', unsafe_allow_html=True)
                st.plotly_chart(fig_sc, use_container_width=True, config={"displayModeBar":False})
                st.markdown('</div>', unsafe_allow_html=True)
        with col_ca:
            st.markdown('<div class="chart-title">🚨 Top Anomalous Events</div>', unsafe_allow_html=True)
            if anomalies:
                for a in anomalies[:6]:
                    s   = a.get("anomaly_score",0)
                    lvl = "critical" if s>0.7 else "high" if s>0.5 else "medium"
                    bc  = {"critical":"#ef4444","high":"#f97316","medium":"#fbbf24"}.get(lvl,"#60a5fa")
                    st.markdown(f"""<div class="anomaly-card" style="border-left-color:{bc}">
                        <div style="display:flex;justify-content:space-between;align-items:center">
                            <div><strong style="color:#f0f6ff">👤 {a.get('username','?')}</strong> <span class="badge badge-{lvl}">{lvl}</span></div>
                            <div style="font-family:'Space Grotesk',sans-serif;font-size:22px;font-weight:700;color:{bc}">{s:.2f}</div>
                        </div>
                        <div style="color:#94a3b8;font-size:12.5px;margin-top:4px">{a.get('anomaly_reason','')}</div>
                        <div style="color:#475569;font-size:11px;margin-top:6px">{str(a.get('timestamp',''))[:16]} · {a.get('action','?')} · {a.get('rows_affected',0):,} rows</div>
                    </div>""", unsafe_allow_html=True)
                if st.button("🤖 Explain with AI", type="primary"):
                    top_txt = "\n".join(f"- {a.get('username')} score={a.get('anomaly_score',0):.2f}: {a.get('anomaly_reason','')}" for a in anomalies[:5])
                    with st.spinner("Generating AI explanation…"):
                        exp = query_llm("Explain anomalous behaviours and their compliance implications.", f"Top anomalies:\n{top_txt}", intent="anomaly_report")
                        st.markdown(f'<div class="alert-card alert-info">{exp}</div>', unsafe_allow_html=True)
            else:
                st.markdown('<div class="alert-card alert-success">✅ No anomalies detected.</div>', unsafe_allow_html=True)

        cv1, cv2 = st.columns(2)
        with cv1:
            st.markdown('<div class="chart-title">⚡ Query Velocity</div>', unsafe_allow_html=True)
            if vel:
                for a in vel:
                    st.markdown(f'<div class="alert-card alert-warning"><span>⚡</span><div><strong>{a["username"]}</strong><br><span style="font-size:12px">{a["details"]}</span></div></div>', unsafe_allow_html=True)
            else:
                st.markdown('<div class="alert-card alert-success">✅ No velocity anomalies.</div>', unsafe_allow_html=True)
        with cv2:
            st.markdown('<div class="chart-title">✈️ Impossible Travel</div>', unsafe_allow_html=True)
            if travel:
                for a in travel:
                    st.markdown(f'<div class="alert-card alert-critical"><span>✈️</span><div><strong>{a["username"]}</strong><br><span style="font-size:12px">{a["details"]}</span></div></div>', unsafe_allow_html=True)
            else:
                st.markdown('<div class="alert-card alert-success">✅ No impossible travel.</div>', unsafe_allow_html=True)

    # ── Peer Groups ────────────────────────────────────────────────────────
    with tab_peer:
        st.markdown('<div class="chart-title">👥 Peer-Group Comparison (by application role)</div>', unsafe_allow_html=True)
        with st.spinner("Running peer-group analysis…"):
            peer_results = compare_peer_groups(scored[:200])   # cap for performance
        peer_anomalies = [e for e in peer_results if e.get("peer_anomaly")]
        if peer_anomalies:
            st.markdown(f'<div class="alert-card alert-warning" style="margin-bottom:12px"><span>⚠️</span><span><strong>{len(peer_anomalies)} peer-group outliers</strong> — these users behave differently from their role cohort</span></div>', unsafe_allow_html=True)
            pdf = pd.DataFrame([{
                "User": e.get("username"), "Peer Group": e.get("peer_group"),
                "Peer Score": round(e.get("peer_z_score",0),3),
                "Reason": e.get("peer_reason",""),
            } for e in peer_anomalies[:15]])
            st.dataframe(pdf, use_container_width=True, hide_index=True)
        else:
            st.markdown('<div class="alert-card alert-success">✅ No peer-group outliers detected.</div>', unsafe_allow_html=True)

        st.markdown('<div class="chart-title" style="margin-top:16px">📈 User Baselines</div>', unsafe_allow_html=True)
        baselines = compute_baselines(scored)
        if baselines:
            bdf = pd.DataFrame([{
                "User": u, "Avg Rows/Day": round(b["avg_daily_rows"],1),
                "Avg Queries/Day": round(b["avg_query_count"],1),
                "Max Single": int(b["max_rows_single"]),
                "Usual DBs": ", ".join(str(x) for x in b["usual_databases"][:3]),
            } for u,b in baselines.items()])
            st.dataframe(bdf, use_container_width=True, hide_index=True)

    # ── Temporal Anomaly ──────────────────────────────────────────────────
    with tab_temp:
        st.markdown('<div class="chart-title">⏱ Temporal Baseline Anomalies (rolling z-score)</div>', unsafe_allow_html=True)
        hourly_bl = build_hourly_baselines(scored)
        cov       = baseline_coverage(hourly_bl)
        st.markdown(f'<div class="alert-card alert-info" style="margin-bottom:12px"><span>ℹ️</span><span>Baseline covers <strong>{cov["users_with_baseline"]} users</strong>, <strong>{cov["total_buckets"]} hour-buckets</strong>, <strong>{cov["well_calibrated"]} well-calibrated</strong> (≥5 observations)</span></div>', unsafe_allow_html=True)

        temp_anom = detect_temporal_anomalies(scored, hourly_bl, z_threshold=2.5)
        if temp_anom:
            st.markdown(f'<div class="alert-card alert-warning" style="margin-bottom:12px"><span>⚠️</span><span><strong>{len(temp_anom)} events</strong> exceed 2.5σ from per-user hourly baseline</span></div>', unsafe_allow_html=True)
            tdf = pd.DataFrame([{
                "User": e.get("username"), "Timestamp": str(e.get("timestamp",""))[:16],
                "Rows": e.get("rows_affected",0),
                "Z-Score": e.get("temporal_z_score",0),
                "Reason": e.get("temporal_reason",""),
            } for e in temp_anom[:15]])
            st.dataframe(tdf, use_container_width=True, hide_index=True)
        else:
            st.markdown('<div class="alert-card alert-success">✅ No temporal outliers — all user activity within hourly baseline bounds.</div>', unsafe_allow_html=True)

    # ── Lateral Movement ──────────────────────────────────────────────────
    with tab_lat:
        st.markdown('<div class="chart-title">🔗 Lateral Movement — New Database Access</div>', unsafe_allow_html=True)
        half = max(len(scored)//2, 1)
        baseline_ev = scored[:half]
        current_ev  = scored[half:]
        lat_alerts  = detect_lateral_movement(baseline_ev, current_ev)

        g_stats = summarise_graph(scored)
        gc1, gc2, gc3 = st.columns(3)
        with gc1: _kpi(g_stats["total_users"],"Users","total","👤")
        with gc2: _kpi(g_stats["total_databases"],"Databases","total","🗄️")
        with gc3: _kpi(g_stats["total_edges"],"Access Edges","total","🔗")

        st.markdown('<div style="height:12px"></div>', unsafe_allow_html=True)
        if lat_alerts:
            st.markdown(f'<div class="alert-card alert-critical" style="margin-bottom:12px"><span>⚠️</span><span><strong>{len(lat_alerts)} lateral movement alerts</strong> — users accessing databases not in their baseline</span></div>', unsafe_allow_html=True)
            for a in lat_alerts:
                sev = a["severity"]
                bc  = {"critical":"#ef4444","high":"#f97316","medium":"#fbbf24"}.get(sev,"#60a5fa")
                st.markdown(f"""<div class="anomaly-card" style="border-left-color:{bc}">
                    <div style="display:flex;justify-content:space-between">
                        <strong style="color:#f0f6ff">👤 {a["username"]}</strong>
                        <span class="badge badge-{sev}">{sev}</span>
                    </div>
                    <div style="color:#94a3b8;font-size:12.5px;margin-top:4px">{a["details"]}</div>
                    <div style="font-size:11px;color:#475569;margin-top:4px">
                        Baseline: {', '.join(a['baseline_databases']) or 'none'} →
                        New: <strong style="color:#fbbf24">{', '.join(a['new_databases'])}</strong>
                    </div>
                </div>""", unsafe_allow_html=True)
        else:
            st.markdown('<div class="alert-card alert-success">✅ No new database access patterns detected.</div>', unsafe_allow_html=True)

        st.markdown('<div class="chart-title" style="margin-top:16px">🏆 Most Connected Users (broadest access)</div>', unsafe_allow_html=True)
        connected = get_most_connected_users(scored, top_n=8)
        cdf = pd.DataFrame([{"User":c["username"],"# Databases":c["database_count"],"Databases":c["databases"]} for c in connected])
        st.dataframe(cdf, use_container_width=True, hide_index=True)


# ══════════════════════════════════════════════════════════════════════════
# PAGE 5 — USER INVESTIGATION  (click-through drill-down + timeline)
# ══════════════════════════════════════════════════════════════════════════
def show_investigate():
    _hero("👤 User Investigation",
          "Drill into any user's complete activity — timeline, risk trend, violations, peer comparison",
          "hero-investigate")
    if not _require_data(): return

    scored   = _filter_by_date(st.session_state.scored_events)
    profiles = st.session_state.risk_profiles
    df_all   = pd.DataFrame(scored)

    all_users = sorted(df_all["username"].dropna().unique().tolist()) if "username" in df_all.columns else []
    if not all_users:
        st.markdown('<div class="alert-card alert-info">No users found in loaded data.</div>', unsafe_allow_html=True)
        return

    col_sel, col_badge = st.columns([2,3])
    with col_sel:
        selected = st.selectbox("Select user to investigate", all_users,
                                index=all_users.index(st.session_state.selected_user)
                                if st.session_state.selected_user in all_users else 0)
        st.session_state.selected_user = selected

    if not selected:
        return

    udf  = df_all[df_all["username"] == selected].copy()
    prof = profiles.get(selected, {})

    # Profile KPIs
    uc1,uc2,uc3,uc4,uc5 = st.columns(5)
    with uc1: _kpi(prof.get("total_events",len(udf)),"Events","total","🗃️")
    with uc2: _kpi(prof.get("max_score",0),"Max Score","crit" if prof.get("max_score",0)>=80 else "high","🔴",pulse=prof.get("max_score",0)>=80)
    with uc3: _kpi(prof.get("avg_score",0),"Avg Score","medium","📊")
    with uc4: _kpi(prof.get("total_violations",0),"Violations","high","⚡")
    with uc5:
        tl = prof.get("trend_label","stable")
        tv = prof.get("risk_trend",0)
        icon = "⬆️" if tl in ("escalating","rising") else "➡️" if tl=="stable" else "⬇️"
        variant = "crit" if tl=="escalating" else "high" if tl=="rising" else "low"
        _kpi(f"{'+' if tv>=0 else ''}{tv}", "7-Day Trend", variant, icon)

    st.markdown('<div style="height:12px"></div>', unsafe_allow_html=True)

    # Timeline + risk trend side by side
    col_tl, col_rt = st.columns([1.6,1])
    with col_tl:
        st.markdown('<div class="chart-container"><div class="chart-title">📅 Activity Timeline</div>', unsafe_allow_html=True)
        fig_ut = _user_timeline(udf.to_dict("records"))
        if fig_ut:
            st.plotly_chart(fig_ut, use_container_width=True, config={"displayModeBar":False})
        st.markdown('</div>', unsafe_allow_html=True)
    with col_rt:
        st.markdown('<div class="chart-container"><div class="chart-title">📈 Daily Risk Trend</div>', unsafe_allow_html=True)
        fig_trend = _risk_trend_sparkline(prof.get("daily_avg_scores",{}))
        if fig_trend:
            st.plotly_chart(fig_trend, use_container_width=True, config={"displayModeBar":False})
        tl2 = prof.get("trend_label","stable")
        col = {"escalating":"#ef4444","rising":"#f97316","stable":"#4ade80","declining":"#22d3ee"}.get(tl2,"#94a3b8")
        st.markdown(f'<div style="text-align:center;font-family:Space Grotesk,sans-serif;font-size:18px;font-weight:700;color:{col};margin-top:8px">{tl2.upper()}</div>', unsafe_allow_html=True)
        st.markdown('</div>', unsafe_allow_html=True)

    # Profile detail cards
    col_p1, col_p2 = st.columns(2)
    with col_p1:
        st.markdown('<div class="chart-title">📋 Profile Details</div>', unsafe_allow_html=True)
        lc = prof.get("level_counts",{})
        st.markdown(f"""<div class="case-card">
            <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">
                <div><div style="color:#475569;font-size:11px;text-transform:uppercase;margin-bottom:2px">Databases</div><div style="color:#f0f6ff;font-size:13px">{', '.join(prof.get('databases',[]) or ['—'])}</div></div>
                <div><div style="color:#475569;font-size:11px;text-transform:uppercase;margin-bottom:2px">Applications</div><div style="color:#f0f6ff;font-size:13px">{', '.join(prof.get('app_names',[]) or ['—'])}</div></div>
                <div><div style="color:#475569;font-size:11px;text-transform:uppercase;margin-bottom:2px">After-Hours Events</div><div style="color:#fbbf24;font-size:13px;font-weight:600">{prof.get('after_hours_count',0)}</div></div>
                <div><div style="color:#475569;font-size:11px;text-transform:uppercase;margin-bottom:2px">Failed Attempts</div><div style="color:#f97316;font-size:13px;font-weight:600">{prof.get('failed_count',0)}</div></div>
                <div><div style="color:#475569;font-size:11px;text-transform:uppercase;margin-bottom:2px">External IP Events</div><div style="color:#ef4444;font-size:13px;font-weight:600">{prof.get('external_ip_count',0)}</div></div>
                <div><div style="color:#475569;font-size:11px;text-transform:uppercase;margin-bottom:2px">First / Last Seen</div><div style="color:#94a3b8;font-size:11px">{(prof.get('first_seen') or '—')[:10]}<br>{(prof.get('last_seen') or '—')[:10]}</div></div>
            </div>
        </div>""", unsafe_allow_html=True)
    with col_p2:
        st.markdown('<div class="chart-title">🎯 Risk Level Breakdown</div>', unsafe_allow_html=True)
        lc = prof.get("level_counts",{"critical":0,"high":0,"medium":0,"low":0})
        fig_lc = go.Figure(go.Bar(
            x=["Critical","High","Medium","Low"],
            y=[lc.get("critical",0),lc.get("high",0),lc.get("medium",0),lc.get("low",0)],
            marker=dict(color=["#ef4444","#f97316","#fbbf24","#4ade80"],opacity=0.85),
            hovertemplate="%{x}: %{y} events<extra></extra>"))
        fig_lc.update_layout(**_CL, height=200, bargap=0.4,
                             xaxis=dict(color="#94a3b8"), yaxis=dict(gridcolor="rgba(255,255,255,.04)",color="#475569"))
        st.plotly_chart(fig_lc, use_container_width=True, config={"displayModeBar":False})

    # Full event table for this user
    st.markdown('<div class="chart-title" style="margin-top:16px">📋 All Events</div>', unsafe_allow_html=True)
    ev_cols = [c for c in ["timestamp","db_name","action","object_name","rows_affected","source_ip","status","risk_score","risk_level"] if c in udf.columns]
    display_udf = mask_display_df(udf[ev_cols].sort_values("risk_score",ascending=False), role=user_role)
    st.dataframe(display_udf.style.map(_score_color, subset=["risk_score"] if "risk_score" in ev_cols else []),
                 use_container_width=True, hide_index=True)

    # Open case from here
    st.divider()
    st.markdown('<div class="chart-title">📁 Open Investigation Case</div>', unsafe_allow_html=True)
    with st.form("open_case_form"):
        c_title = st.text_input("Case Title", value=f"Investigate {selected} — suspicious activity")
        c_desc  = st.text_area("Description", height=80,
                               value=f"User {selected} has max risk score {prof.get('max_score',0)} and {prof.get('total_violations',0)} violations.")
        c_sev   = st.selectbox("Severity", ["critical","high","medium","low"],
                               index=0 if prof.get("max_score",0)>=80 else 1)
        c_ass   = st.text_input("Assign to", value=getattr(user,"username","analyst") if user else "analyst")
        if st.form_submit_button("📁 Create Case", type="primary"):
            case = create_case(c_title, c_desc, c_sev, c_ass, related_user=selected)
            st.success(f"✅ Case {case['id']} created — go to Case Management page.")


# ══════════════════════════════════════════════════════════════════════════
# PAGE 6 — CASE MANAGEMENT
# ══════════════════════════════════════════════════════════════════════════
def show_cases():
    _hero("📁 Case Management",
          "Security investigation workflow · OPEN → INVESTIGATING → PENDING_REVIEW → RESOLVED",
          "hero-cases")

    cs = case_summary()
    c1,c2,c3,c4 = st.columns(4)
    with c1: _kpi(cs["total"],"Total Cases","total","📁")
    with c2: _kpi(cs["open"],"Open / Active","crit" if cs["open"] else "low","🔍",pulse=bool(cs["open"]))
    with c3: _kpi(cs["review"],"Pending Review","high","⏳")
    with c4: _kpi(cs["closed"],"Resolved/Closed","low","✅")

    st.markdown('<div style="height:12px"></div>', unsafe_allow_html=True)
    tab_list, tab_new, tab_detail = st.tabs(["📋 All Cases","➕ New Case","🔍 Case Detail"])

    with tab_list:
        status_f = st.selectbox("Filter by status", ["All","OPEN","INVESTIGATING","PENDING_REVIEW","RESOLVED","CLOSED"])
        cases    = get_all_cases(None if status_f=="All" else status_f)
        if not cases:
            st.markdown('<div class="alert-card alert-info">No cases found.</div>', unsafe_allow_html=True)
        for c in cases:
            sev = c.get("severity","medium")
            bc  = {"critical":"#ef4444","high":"#f97316","medium":"#fbbf24","low":"#4ade80"}.get(sev,"#60a5fa")
            st_map = {"OPEN":"🔴","INVESTIGATING":"🟠","PENDING_REVIEW":"🟡","RESOLVED":"🟢","CLOSED":"⚫"}
            st.markdown(f"""<div class="case-card" style="border-left:3px solid {bc}">
                <div style="display:flex;justify-content:space-between;align-items:flex-start">
                    <div>
                        <div style="font-weight:600;color:#f0f6ff;font-size:14px">{st_map.get(c['status'],'•')} [{c['id']}] {c['title']}</div>
                        <div style="color:#94a3b8;font-size:12px;margin-top:3px">{c['description'][:120]}{'...' if len(c.get('description',''))>120 else ''}</div>
                    </div>
                    <span class="badge badge-{sev}">{sev}</span>
                </div>
                <div style="display:flex;gap:16px;margin-top:8px;font-size:11px;color:#475569">
                    <span>👤 {c.get('related_user') or '—'}</span>
                    <span>📌 {c.get('assignee','?')}</span>
                    <span>📅 {c.get('created_at','')[:10]}</span>
                    <span>🔄 {c.get('updated_at','')[:10]}</span>
                    <span>📝 {len(c.get('notes',[]))} notes</span>
                </div>
            </div>""", unsafe_allow_html=True)

    with tab_new:
        with st.form("new_case_form"):
            n_title  = st.text_input("Title *")
            n_desc   = st.text_area("Description", height=80)
            n_sev    = st.selectbox("Severity", ["critical","high","medium","low"])
            n_assign = st.text_input("Assign to", value=getattr(user,"username","analyst") if user else "analyst")
            n_user   = st.text_input("Related User (optional)")
            if st.form_submit_button("➕ Create Case", type="primary"):
                if not n_title:
                    st.error("Title is required.")
                else:
                    c_new = create_case(n_title, n_desc, n_sev, n_assign, related_user=n_user)
                    st.success(f"✅ Case {c_new['id']} created.")

    with tab_detail:
        all_ids = [c["id"] for c in get_all_cases()]
        if not all_ids:
            st.markdown('<div class="alert-card alert-info">No cases yet.</div>', unsafe_allow_html=True)
            return
        sel_id = st.selectbox("Select Case", all_ids)
        c = get_case(sel_id)
        if not c:
            st.error("Case not found.")
            return

        sev = c.get("severity","medium")
        bc  = {"critical":"#ef4444","high":"#f97316","medium":"#fbbf24","low":"#4ade80"}.get(sev,"#60a5fa")
        st.markdown(f"""<div class="case-card" style="border-left:3px solid {bc};margin-bottom:16px">
            <div style="font-family:'Space Grotesk',sans-serif;font-size:18px;font-weight:700;color:#f0f6ff">[{c['id']}] {c['title']}</div>
            <div style="color:#94a3b8;font-size:13px;margin-top:4px">{c.get('description','')}</div>
        </div>""", unsafe_allow_html=True)

        dc1,dc2 = st.columns(2)
        with dc1:
            new_status = st.selectbox("Update Status", ["OPEN","INVESTIGATING","PENDING_REVIEW","RESOLVED","CLOSED"],
                                      index=["OPEN","INVESTIGATING","PENDING_REVIEW","RESOLVED","CLOSED"].index(c.get("status","OPEN")))
            if st.button("💾 Save Status"):
                update_status(sel_id, new_status)
                st.success("Status updated.")
                st.rerun()
        with dc2:
            if st.button("🗑️ Delete Case", type="secondary"):
                delete_case(sel_id)
                st.success("Case deleted.")
                st.rerun()

        st.markdown('<div class="chart-title" style="margin-top:16px">📝 Notes</div>', unsafe_allow_html=True)
        for n in c.get("notes",[]):
            st.markdown(f'<div class="alert-card alert-info" style="padding:10px 14px;margin-bottom:6px"><div style="font-weight:600;font-size:12px">{n["author"]} — {n["timestamp"][:16]}</div><div style="font-size:13px;margin-top:3px">{n["note"]}</div></div>', unsafe_allow_html=True)

        with st.form("add_note_form"):
            note_text   = st.text_area("Add Note", height=60)
            note_author = st.text_input("Author", value=getattr(user,"username","analyst") if user else "analyst")
            if st.form_submit_button("➕ Add Note"):
                if note_text:
                    add_note(sel_id, note_author, note_text)
                    st.success("Note added.")
                    st.rerun()


# ══════════════════════════════════════════════════════════════════════════
# PAGE 7 — CUSTOM RULES
# ══════════════════════════════════════════════════════════════════════════
def show_custom_rules():
    _hero("⚙️ Custom Risk Rules",
          "Define your own scoring rules — no code changes required. Rules are merged with the 12 built-in rules at scoring time.",
          "hero-rules")

    tab_rules, tab_add = st.tabs(["📋 Active Rules","➕ Add Rule"])

    with tab_rules:
        rules = get_rules()
        if not rules:
            st.markdown('<div class="alert-card alert-info"><span>ℹ️</span><div>No custom rules defined yet. Use the <strong>Add Rule</strong> tab to create one.</div></div>', unsafe_allow_html=True)
        else:
            st.markdown(f'<div class="alert-card alert-info" style="margin-bottom:12px"><span>ℹ️</span><span><strong>{len(rules)} custom rule(s)</strong> are active and applied at scoring time</span></div>', unsafe_allow_html=True)
            for r in rules:
                enabled = r.get("enabled", True)
                bc  = "#4ade80" if enabled else "#475569"
                pts = r["points"]
                pts_col = "#ef4444" if pts>=40 else "#f97316" if pts>=20 else "#fbbf24"
                st.markdown(f"""<div class="case-card" style="border-left:3px solid {bc}">
                    <div style="display:flex;justify-content:space-between;align-items:flex-start">
                        <div>
                            <div style="font-weight:600;color:#f0f6ff;font-size:14px">[{r['rule_id']}] {r['label']}</div>
                            <div style="color:#94a3b8;font-size:12px;margin-top:3px">
                                When <strong style="color:#60a5fa">{r['field']}</strong>
                                <strong style="color:#a78bfa">{r['op']}</strong>
                                "<strong style="color:#fbbf24">{r['value']}</strong>"
                                → <strong style="color:{pts_col}">+{pts} pts</strong>
                            </div>
                        </div>
                        <div style="display:flex;gap:8px;align-items:center">
                            {'<span style="color:#4ade80;font-size:12px">● ENABLED</span>' if enabled else '<span style="color:#475569;font-size:12px">○ DISABLED</span>'}
                        </div>
                    </div>
                    <div style="font-size:11px;color:#475569;margin-top:6px">Created by {r.get('author','?')} on {r.get('created_at','')[:10]}</div>
                </div>""", unsafe_allow_html=True)
                rc1, rc2, rc3 = st.columns([1,1,4])
                with rc1:
                    if st.button("Enable" if not enabled else "Disable", key=f"tog_{r['rule_id']}"):
                        toggle_rule(r['rule_id'], not enabled)
                        st.rerun()
                with rc2:
                    if st.button("🗑️ Delete", key=f"del_{r['rule_id']}"):
                        delete_rule(r['rule_id'])
                        st.rerun()

    with tab_add:
        st.markdown('<div class="alert-card alert-info" style="margin-bottom:16px"><span>ℹ️</span><div>Rules are evaluated at next <strong>Load & Analyse</strong>. Available operators: <strong>equals, contains, starts_with, not_contains, gt, lt, regex</strong>.</div></div>', unsafe_allow_html=True)

        with st.form("add_rule_form"):
            r_id    = st.text_input("Rule ID *", placeholder="CUSTOM-001")
            r_label = st.text_input("Label *", placeholder="Flag after-hours access to PAYROLL")
            c1,c2,c3 = st.columns(3)
            with c1: r_field = st.selectbox("Field", list(FIELD_OPTIONS))
            with c2: r_op    = st.selectbox("Operator", list(CONDITION_OPS))
            with c3: r_val   = st.text_input("Value", placeholder="PAYROLL")
            r_pts   = st.number_input("Points", min_value=1, max_value=100, value=20, step=5)
            r_auth  = st.text_input("Author", value=getattr(user,"username","admin") if user else "admin")

            st.markdown(f'<div style="background:rgba(59,130,246,.08);border:1px solid rgba(59,130,246,.2);border-radius:8px;padding:12px;margin-top:8px;font-size:13px;color:#93c5fd">Preview: When <strong>{r_field}</strong> <strong>{r_op}</strong> "<strong>{r_val or "?"}</strong>" → +{r_pts} pts</div>', unsafe_allow_html=True)

            if st.form_submit_button("➕ Save Rule", type="primary"):
                if not r_id or not r_label or not r_val:
                    st.error("Rule ID, Label, and Value are required.")
                else:
                    new_r = add_rule(r_id, r_label, r_field, r_op, r_val, r_pts, author=r_auth)
                    st.success(f"✅ Rule {new_r['rule_id']} saved. Reload data to apply.")

        # Built-in rules reference
        with st.expander("📖 Built-in Rules Reference (read-only)"):
            builtin = [
                ("RULE-001","after-hours access","timestamp (hour)","<6 or ≥20",30),
                ("RULE-002","critical mass SELECT","rows_affected","≥ 50000",50),
                ("RULE-003","large mass SELECT","rows_affected","10000–49999",25),
                ("RULE-004","sensitive table access","object_name","in sensitive list",20),
                ("RULE-005","privileged operation","action","DROP/GRANT/etc",25),
                ("RULE-006","privilege escalation","sql_text","GRANT DBA/ADMIN",40),
                ("RULE-007","failed access","status","FAILED",15),
                ("RULE-008","unknown user","username","UNKNOWN",50),
                ("RULE-009","audit trail tampering","object_name","AUDIT_*",45),
                ("RULE-010","suspicious object","object_name/sql","BACKDOOR/ROOTKIT",45),
                ("RULE-011","external IP","source_ip","non-RFC-1918",40),
                ("RULE-012","data export","action","EXPORT",30),
            ]
            bdf = pd.DataFrame(builtin, columns=["Rule","Description","Field","Condition","Points"])
            st.dataframe(bdf, use_container_width=True, hide_index=True)


# ══════════════════════════════════════════════════════════════════════════
# PAGE 8 — INGESTION & ADMIN
# ══════════════════════════════════════════════════════════════════════════
def show_admin():
    _hero("🔧 Ingestion & Administration",
          "Bulk ingestion · Alert routing · System health · Kafka consumer",
          "hero-admin")

    kc1,kc2,kc3,kc4 = st.columns(4)
    with kc1: _kpi(len(st.session_state.scored_events) or "—","Events Loaded","total","🗃️")
    with kc2: _kpi("✅" if st.session_state.vector_loaded else "❌","Vector Index","low" if st.session_state.vector_loaded else "crit","🔍")
    with kc3: _kpi("✅" if is_llm_available() else "❌","LLM Status","low" if is_llm_available() else "crit","🤖")
    with kc4: _kpi(st.session_state.last_ingest,"Last Ingest","total","⏱️")

    st.markdown('<div style="height:12px"></div>', unsafe_allow_html=True)

    tab1, tab2, tab3, tab4 = st.tabs(["📥 Bulk Ingestion","🌊 Kafka Consumer","🔔 Alert Routing","❤️ System Health"])

    with tab1:
        st.code("""# Single large file
python scripts/bulk_ingest.py --file /data/guardium_jan2026.csv

# Directory (all CSVs)
python scripts/bulk_ingest.py --dir /data/guardium/exports/

# With alerts + vector indexing
python scripts/bulk_ingest.py --file export.csv --alerts --vector

# Dry run
python scripts/bulk_ingest.py --file export.csv --dry-run

# Hourly crontab
0 * * * * python /opt/guardium-copilot/scripts/bulk_ingest.py \\
    --dir /data/guardium/incoming/ --alerts --move-processed""", language="bash")

    with tab2:
        st.markdown('<div class="alert-card alert-info" style="margin-bottom:12px"><span>ℹ️</span><div>The Kafka consumer subscribes to a topic, processes events in micro-batches of 50, scores them through the full pipeline, and writes to PostgreSQL + ChromaDB + alerting in real time.</div></div>', unsafe_allow_html=True)
        st.code("""# Start the consumer (requires confluent-kafka)
python scripts/kafka_consumer.py \\
    --topic guardium-events \\
    --bootstrap-servers kafka.internal:9092 \\
    --group-id guardium-copilot \\
    --batch-size 50

# Skip vector indexing (faster — index in a nightly batch instead)
python scripts/kafka_consumer.py --topic guardium-events --no-vector

# Dry run (parse + score only, no writes)
python scripts/kafka_consumer.py --topic guardium-events --dry-run""", language="bash")
        st.markdown('<div class="chart-title" style="margin-top:16px">Guardium S-TAP → Kafka configuration</div>', unsafe_allow_html=True)
        st.code("""# guardium_stap.conf — enable Kafka output
stap.kafka.enabled=true
stap.kafka.bootstrap.servers=kafka.internal:9092
stap.kafka.topic=guardium-events
stap.kafka.key.serializer=StringSerializer
stap.kafka.value.serializer=JsonSerializer""", language="ini")

    with tab2:
        pass  # already handled above

    with tab3:
        st.code("""SMTP_HOST=smtp.office365.com
SMTP_USER=guardium-alerts@metlife.com
ALERT_EMAIL_TO=soc@metlife.com,ciso@metlife.com

SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
PAGERDUTY_SERVICE_KEY=your_key
TEAMS_WEBHOOK_URL=https://metlife.webhook.office.com/...

ALERT_MIN_SCORE=60   # score threshold to fire""", language="bash")

        routing = pd.DataFrame({
            "Severity":  ["🔴 Critical (≥80)","🟠 High (60–79)","🟡 Medium (40–59)","🟢 Low (<40)"],
            "PagerDuty": ["✅","❌","❌","❌"],
            "Email":     ["✅","✅","❌","❌"],
            "Slack":     ["✅","✅","✅","❌"],
            "Teams":     ["✅","✅","❌","❌"],
            "DB Log":    ["✅","✅","✅","✅"],
        })
        st.dataframe(routing, use_container_width=True, hide_index=True)

    with tab4:
        for name, ok, detail in [
            ("Events in Memory",  bool(st.session_state.scored_events), f"{len(st.session_state.scored_events)} events"),
            ("Vector Index",      st.session_state.vector_loaded, "ChromaDB ready" if st.session_state.vector_loaded else "Not indexed"),
            ("LLM Provider",      is_llm_available(), provider_label()),
            ("Risk Profiles",     bool(st.session_state.risk_profiles), f"{len(st.session_state.risk_profiles)} user profiles"),
            ("Case Management",   True, f"{case_summary()['total']} total cases"),
            ("Custom Rules",      True, f"{len(get_rules())} active rules"),
        ]:
            dot = "status-green" if ok else "status-red"
            st.markdown(f'<div style="display:flex;align-items:center;gap:12px;padding:12px;background:var(--bg-card,#0d1929);border:1px solid rgba(255,255,255,.08);border-radius:8px;margin-bottom:8px"><span class="status-dot {dot}"></span><div><div style="color:#f0f6ff;font-weight:500;font-size:13.5px">{name}</div><div style="color:#475569;font-size:12px">{detail}</div></div></div>', unsafe_allow_html=True)

        st.markdown('<div class="chart-title" style="margin-top:16px">FastAPI REST API</div>', unsafe_allow_html=True)
        st.code("""uvicorn src.api:app --host 0.0.0.0 --port 8000 --workers 4
# Docs: http://localhost:8000/api/docs
curl -H "X-API-Key: $KEY" http://localhost:8000/api/v1/events/risk-summary""", language="bash")


# ══════════════════════════════════════════════════════════════════════════
# ROUTER
# ══════════════════════════════════════════════════════════════════════════
if   page == "📊 Dashboard":            show_dashboard()
elif page == "🤖 AI Copilot Chat":      show_ai_chat()
elif page == "📋 Compliance Reports":   show_compliance()
elif page == "🔬 UBA / Anomaly":        show_uba()
elif page == "👤 User Investigation":   show_investigate()
elif page == "📁 Case Management":      show_cases()
elif page == "⚙️ Custom Rules":         show_custom_rules()
elif page == "🔧 Ingestion & Admin":    show_admin()
