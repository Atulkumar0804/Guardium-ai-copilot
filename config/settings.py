"""
Central configuration — reads from environment variables (or .env via python-dotenv).
All runtime code imports from here; never hard-code secrets in source files.
"""

import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

# ── PostgreSQL ─────────────────────────────────────────────────────────────
DB_HOST     = os.getenv("DB_HOST", "localhost")
DB_PORT     = int(os.getenv("DB_PORT", "5432"))
DB_NAME     = os.getenv("DB_NAME", "guardium_copilot")
DB_USER     = os.getenv("DB_USER", "guardium")
DB_PASSWORD = os.getenv("DB_PASSWORD", "guardium_pass")
DATABASE_URL = (
    f"postgresql://{DB_USER}:{DB_PASSWORD}@{DB_HOST}:{DB_PORT}/{DB_NAME}"
)

# ── ChromaDB ───────────────────────────────────────────────────────────────
CHROMA_PERSIST_DIR = os.getenv("CHROMA_PERSIST_DIR", str(BASE_DIR / "chroma_db"))
CHROMA_COLLECTION  = os.getenv("CHROMA_COLLECTION", "guardium_events")
EMBEDDING_MODEL    = os.getenv("EMBEDDING_MODEL", "all-MiniLM-L6-v2")

# ── LLM ───────────────────────────────────────────────────────────────────
# Options: ollama | openai | azure | groq | mock
LLM_PROVIDER   = os.getenv("LLM_PROVIDER", "mock")
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
OLLAMA_MODEL    = os.getenv("OLLAMA_MODEL", "llama3")
OPENAI_API_KEY  = os.getenv("OPENAI_API_KEY", "")
OPENAI_MODEL    = os.getenv("OPENAI_MODEL", "gpt-4o")
AZURE_OPENAI_ENDPOINT = os.getenv("AZURE_OPENAI_ENDPOINT", "")
AZURE_OPENAI_KEY      = os.getenv("AZURE_OPENAI_KEY", "")
AZURE_DEPLOYMENT_NAME = os.getenv("AZURE_DEPLOYMENT_NAME", "gpt-4o")
GROQ_API_KEY   = os.getenv("GROQ_API_KEY", "")
GROQ_MODEL     = os.getenv("GROQ_MODEL", "llama3-8b-8192")
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "")
ANTHROPIC_MODEL   = os.getenv("ANTHROPIC_MODEL", "claude-haiku-4-5-20251001")

# ── Risk Engine ────────────────────────────────────────────────────────────
RISK_THRESHOLDS = {
    "critical": 80,
    "high":     60,
    "medium":   40,
    "low":       0,
}
SENSITIVE_TABLES = {
    "SALARY", "SSN_DATA", "CREDIT_CARD", "EMPLOYEE",
    "PAYROLL", "ACCOUNT", "AUDIT_LOG", "AUDIT_TRAIL",
    "PASSWORD", "SECRET", "CREDENTIAL",
}
PRIVILEGED_ACTIONS = {"GRANT", "REVOKE", "DROP", "TRUNCATE", "ALTER", "CREATE", "EXPORT"}
AFTER_HOURS_START = 20   # 8 PM
AFTER_HOURS_END   = 6    # 6 AM
MASS_SELECT_ROWS  = 10_000
CRITICAL_SELECT_ROWS = 50_000

# ── Anomaly Detection ──────────────────────────────────────────────────────
ANOMALY_CONTAMINATION = float(os.getenv("ANOMALY_CONTAMINATION", "0.05"))
BASELINE_DAYS         = int(os.getenv("BASELINE_DAYS", "30"))

# ── Data Paths ─────────────────────────────────────────────────────────────
SAMPLE_LOGS_DIR = BASE_DIR / "data" / "sample_logs"
SCHEMA_FILE     = BASE_DIR / "data" / "schema.sql"

# ── Streamlit ──────────────────────────────────────────────────────────────
STREAMLIT_PORT = int(os.getenv("STREAMLIT_PORT", "8501"))
APP_TITLE      = "MetLife Guardium AI Copilot"
APP_ICON       = "🛡️"
COMPANY_NAME   = os.getenv("COMPANY_NAME", "MetLife")

# ── Authentication ─────────────────────────────────────────────────────────
AUTH_BACKEND   = os.getenv("AUTH_BACKEND", "local")    # local | ldap | saml
AUTH_ENABLED   = os.getenv("AUTH_ENABLED", "true").lower() == "true"
SESSION_TIMEOUT_MIN = int(os.getenv("SESSION_TIMEOUT_MIN", "480"))   # 8 hours

# LDAP / Active Directory (MetLife corporate)
LDAP_HOST      = os.getenv("LDAP_HOST", "")
LDAP_PORT      = int(os.getenv("LDAP_PORT", "389"))
LDAP_BASE_DN   = os.getenv("LDAP_BASE_DN", "DC=metlife,DC=com")
LDAP_BIND_DN   = os.getenv("LDAP_BIND_DN", "")
LDAP_BIND_PASS = os.getenv("LDAP_BIND_PASS", "")

# ── Alerting ───────────────────────────────────────────────────────────────
ALERT_MIN_SCORE    = int(os.getenv("ALERT_MIN_SCORE", "60"))
SMTP_HOST          = os.getenv("SMTP_HOST", "")
SMTP_PORT          = int(os.getenv("SMTP_PORT", "587"))
SMTP_USER          = os.getenv("SMTP_USER", "")
SMTP_PASSWORD      = os.getenv("SMTP_PASSWORD", "")
SMTP_FROM          = os.getenv("SMTP_FROM", "guardium-alerts@metlife.com")
ALERT_EMAIL_TO     = os.getenv("ALERT_EMAIL_TO", "")          # comma-separated
SLACK_WEBHOOK_URL  = os.getenv("SLACK_WEBHOOK_URL", "")
PAGERDUTY_API_KEY  = os.getenv("PAGERDUTY_API_KEY", "")
PAGERDUTY_SERVICE_KEY = os.getenv("PAGERDUTY_SERVICE_KEY", "")
TEAMS_WEBHOOK_URL  = os.getenv("TEAMS_WEBHOOK_URL", "")

# ── REST API ───────────────────────────────────────────────────────────────
API_KEY            = os.getenv("API_KEY", "")              # set to require key
API_PORT           = int(os.getenv("API_PORT", "8000"))
API_WORKERS        = int(os.getenv("API_WORKERS", "4"))

# ── Redis (caching) ────────────────────────────────────────────────────────
REDIS_URL          = os.getenv("REDIS_URL", "redis://localhost:6379/0")
CACHE_TTL_SECONDS  = int(os.getenv("CACHE_TTL_SECONDS", "300"))   # 5 minutes

# ── Ingestion pipeline ─────────────────────────────────────────────────────
INGEST_CHUNK_SIZE  = int(os.getenv("INGEST_CHUNK_SIZE", "5000"))
INGEST_WATCH_DIR   = os.getenv("INGEST_WATCH_DIR", "")            # hot-folder path
INGEST_SCHEDULE    = os.getenv("INGEST_SCHEDULE", "0 * * * *")    # hourly cron
