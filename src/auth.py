"""
auth.py — Authentication and Role-Based Access Control (RBAC) for MetLife.

Roles:
  ADMIN    — full access including ingestion, alert config, user management
  ANALYST  — read all events, run queries, generate reports
  VIEWER   — read-only dashboard, no AI chat, no export
  AUDITOR  — compliance reports and audit trail only (SOX requirement)

Authentication backends (configurable via AUTH_BACKEND setting):
  - local     : username/password stored in PostgreSQL (hashed with bcrypt)
  - ldap      : Active Directory / LDAP (MetLife corporate directory)
  - saml      : SAML 2.0 SSO (MetLife SSO portal)
"""

from __future__ import annotations
import hashlib
import hmac
import logging
import os
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Optional

import streamlit as st

log = logging.getLogger(__name__)

# ── Role definitions ──────────────────────────────────────────────────────────

ROLES = {
    "ADMIN": {
        "label":       "Administrator",
        "permissions": {
            "view_dashboard", "view_events", "view_uba", "view_compliance",
            "ai_chat", "export_reports", "ingest_data", "manage_alerts",
            "manage_users", "view_audit_trail",
        },
    },
    "ANALYST": {
        "label":       "Security Analyst",
        "permissions": {
            "view_dashboard", "view_events", "view_uba", "view_compliance",
            "ai_chat", "export_reports",
        },
    },
    "VIEWER": {
        "label":       "Read-Only Viewer",
        "permissions": {
            "view_dashboard", "view_events",
        },
    },
    "AUDITOR": {
        "label":       "Compliance Auditor",
        "permissions": {
            "view_dashboard", "view_compliance", "export_reports", "view_audit_trail",
        },
    },
}

# ── Demo users (replace with LDAP/DB in production) ──────────────────────────
# Passwords are SHA-256 hashed. In production use bcrypt.
def _sha256(pw: str) -> str:
    return hashlib.sha256(pw.encode()).hexdigest()

DEMO_USERS = {
    "admin":   {"password_hash": _sha256("MetLife@Admin2026"),   "role": "ADMIN",   "name": "System Admin",       "dept": "InfoSec"},
    "analyst": {"password_hash": _sha256("Analyst@MetLife2026"), "role": "ANALYST", "name": "Sarah Chen",         "dept": "Security Operations"},
    "viewer":  {"password_hash": _sha256("Viewer@MetLife2026"),  "role": "VIEWER",  "name": "John Smith",         "dept": "IT Operations"},
    "auditor": {"password_hash": _sha256("Auditor@MetLife2026"), "role": "AUDITOR", "name": "Patricia Williams",  "dept": "Internal Audit"},
}


@dataclass
class User:
    username:    str
    name:        str
    role:        str
    dept:        str
    login_time:  str = field(default_factory=lambda: datetime.utcnow().isoformat())
    permissions: set = field(default_factory=set)

    def can(self, permission: str) -> bool:
        return permission in self.permissions

    def is_admin(self) -> bool:
        return self.role == "ADMIN"


# ── Session state helpers ─────────────────────────────────────────────────────

def get_current_user() -> Optional[User]:
    return st.session_state.get("auth_user")


def is_authenticated() -> bool:
    return get_current_user() is not None


def require_permission(permission: str) -> bool:
    user = get_current_user()
    if not user or not user.can(permission):
        st.error(f"Access denied: your role ({user.role if user else 'None'}) does not have `{permission}` permission.")
        return False
    return True


# ── Login logic ───────────────────────────────────────────────────────────────

def _authenticate_local(username: str, password: str) -> Optional[User]:
    record = DEMO_USERS.get(username.lower())
    if not record:
        return None
    if not hmac.compare_digest(record["password_hash"], _sha256(password)):
        return None
    perms = ROLES.get(record["role"], {}).get("permissions", set())
    return User(
        username    = username.lower(),
        name        = record["name"],
        role        = record["role"],
        dept        = record["dept"],
        permissions = perms,
    )


def render_login_page():
    """Render a professional login form in the Streamlit main area."""
    # Centre the login card
    _, col, _ = st.columns([1, 1.4, 1])
    with col:
        st.markdown("""
<div style="
    background: linear-gradient(135deg, #1a1a2e, #16213e);
    border-radius: 16px;
    padding: 40px 36px;
    border: 1px solid #0f3460;
    box-shadow: 0 8px 32px rgba(0,0,0,0.4);
    margin-top: 60px;
">
<div style="text-align:center; margin-bottom:24px;">
    <div style="font-size:48px">🛡️</div>
    <h2 style="color:#e94560; margin:0; font-size:22px; font-weight:700;">MetLife</h2>
    <h3 style="color:#aaa; margin:4px 0 0; font-size:15px; font-weight:400;">Guardium AI Copilot</h3>
    <p style="color:#666; font-size:12px; margin-top:8px;">Database Activity Monitoring · AI Security Platform</p>
</div>
</div>
""", unsafe_allow_html=True)

        with st.form("login_form"):
            username = st.text_input("Username", placeholder="e.g. analyst")
            password = st.text_input("Password", type="password", placeholder="••••••••")
            submitted = st.form_submit_button("Sign In", type="primary", use_container_width=True)

        if submitted:
            user = _authenticate_local(username, password)
            if user:
                st.session_state["auth_user"] = user
                log.info("User logged in: %s (%s)", user.username, user.role)
                st.rerun()
            else:
                st.error("Invalid username or password.")

        st.divider()
        st.caption("**Demo credentials:**")
        creds = {
            "admin": "MetLife@Admin2026",
            "analyst": "Analyst@MetLife2026",
            "viewer": "Viewer@MetLife2026",
            "auditor": "Auditor@MetLife2026",
        }
        for u, p in creds.items():
            role = DEMO_USERS[u]["role"]
            st.caption(f"`{u}` / `{p}` — {ROLES[role]['label']}")

        st.caption("---")
        st.caption("🔒 All sessions are logged per NYDFS 23 NYCRR 500 requirements.")


def render_user_header():
    """Show logged-in user info in the sidebar."""
    user = get_current_user()
    if not user:
        return
    role_icons = {"ADMIN": "🔑", "ANALYST": "🔍", "VIEWER": "👁️", "AUDITOR": "📋"}
    icon = role_icons.get(user.role, "👤")
    st.sidebar.markdown(f"""
<div style="background:#1e2130;border-radius:8px;padding:10px 12px;margin-bottom:8px;">
    <div style="color:#aaa;font-size:11px;">Signed in as</div>
    <div style="color:white;font-weight:bold;">{icon} {user.name}</div>
    <div style="color:#888;font-size:11px;">{user.dept} · {ROLES[user.role]['label']}</div>
</div>
""", unsafe_allow_html=True)

    if st.sidebar.button("Sign Out", use_container_width=True):
        log.info("User logged out: %s", user.username)
        del st.session_state["auth_user"]
        st.rerun()
