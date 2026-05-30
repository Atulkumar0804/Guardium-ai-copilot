-- Guardium AI Copilot - PostgreSQL Schema

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Core events table
CREATE TABLE IF NOT EXISTS guardium_events (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    timestamp       TIMESTAMPTZ NOT NULL,
    username        VARCHAR(100) NOT NULL,
    db_name         VARCHAR(100),
    db_type         VARCHAR(50),
    action          VARCHAR(50) NOT NULL,
    object_name     VARCHAR(200),
    object_type     VARCHAR(50),
    rows_affected   BIGINT DEFAULT 0,
    source_ip       INET,
    os_user         VARCHAR(100),
    app_name        VARCHAR(100),
    status          VARCHAR(20),
    session_id      VARCHAR(50),
    sql_text        TEXT,
    risk_score      SMALLINT DEFAULT 0,
    risk_level      VARCHAR(20) DEFAULT 'low',
    event_type      VARCHAR(50),
    ingested_at     TIMESTAMPTZ DEFAULT NOW()
);

-- User behavior baseline
CREATE TABLE IF NOT EXISTS user_baselines (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    username        VARCHAR(100) NOT NULL,
    avg_daily_rows  FLOAT,
    avg_query_count FLOAT,
    normal_hours    VARCHAR(20),
    usual_databases TEXT[],
    usual_ips       TEXT[],
    computed_at     TIMESTAMPTZ DEFAULT NOW(),
    UNIQUE(username)
);

-- Violations table
CREATE TABLE IF NOT EXISTS violations (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    event_id        UUID REFERENCES guardium_events(id),
    violation_code  VARCHAR(50),
    violation_desc  TEXT,
    severity        VARCHAR(20),
    policy_name     VARCHAR(100),
    created_at      TIMESTAMPTZ DEFAULT NOW()
);

-- Anomaly detections
CREATE TABLE IF NOT EXISTS anomalies (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    event_id        UUID REFERENCES guardium_events(id),
    username        VARCHAR(100),
    anomaly_score   FLOAT,
    anomaly_type    VARCHAR(100),
    details         JSONB,
    detected_at     TIMESTAMPTZ DEFAULT NOW()
);

-- Compliance report cache
CREATE TABLE IF NOT EXISTS compliance_reports (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    report_type     VARCHAR(50),
    period_start    DATE,
    period_end      DATE,
    content         TEXT,
    generated_at    TIMESTAMPTZ DEFAULT NOW()
);

-- Indexes
CREATE INDEX IF NOT EXISTS idx_events_timestamp  ON guardium_events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_username   ON guardium_events(username);
CREATE INDEX IF NOT EXISTS idx_events_risk_score ON guardium_events(risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_events_db_name    ON guardium_events(db_name);
CREATE INDEX IF NOT EXISTS idx_violations_sev    ON violations(severity);
CREATE INDEX IF NOT EXISTS idx_anomalies_user    ON anomalies(username);
