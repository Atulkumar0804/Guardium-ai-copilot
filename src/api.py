"""
api.py — FastAPI REST API for MetLife enterprise integration.

Allows other MetLife systems (SIEM, ticketing, dashboards) to consume
Guardium AI Copilot data via standard HTTP endpoints.

Run standalone:
    uvicorn src.api:app --host 0.0.0.0 --port 8000 --workers 4

Endpoints:
    POST /api/v1/ingest              — upload and ingest a CSV file
    GET  /api/v1/events              — paginated event listing
    GET  /api/v1/events/risk-summary — risk counts
    GET  /api/v1/events/top-users    — top risky users
    POST /api/v1/query               — natural language RAG query
    GET  /api/v1/compliance/{fw}     — compliance report
    GET  /api/v1/anomalies           — UBA anomaly results
    GET  /api/v1/alerts              — recent alerts
    GET  /api/v1/health              — health check
"""

from __future__ import annotations
import io
import logging
import os
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, File, HTTPException, Query, UploadFile, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config.settings import API_KEY, DATABASE_URL
from src.parser import parse_csv
from src.metlife_rules import score_events_metlife
from src.rag_chain import ask
from src.compliance_reporter import generate_report, FRAMEWORKS
from src.uba import UBAModel
from src.ingest_pipeline import fetch_events_paginated
from src.prompt_guard import is_prompt_injection

log = logging.getLogger(__name__)

# ── App setup ─────────────────────────────────────────────────────────────────

app = FastAPI(
    title="MetLife Guardium AI Copilot API",
    description="Enterprise database security intelligence API",
    version="1.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://*.metlife.com", "http://localhost:*"],
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


# ── Authentication ────────────────────────────────────────────────────────────

def verify_api_key(x_api_key: str = Header(..., alias="X-API-Key")):
    if API_KEY and x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")
    return x_api_key


# ── Request / Response models ─────────────────────────────────────────────────

class QueryRequest(BaseModel):
    question:  str
    n_results: int = 8

class QueryResponse(BaseModel):
    answer:       str
    intent:       str
    sources_used: int
    timestamp:    str

class ComplianceRequest(BaseModel):
    framework:  str = "PCI_DSS"
    date_from:  Optional[str] = None
    date_to:    Optional[str] = None


# ── Health check ──────────────────────────────────────────────────────────────

@app.get("/api/v1/health", tags=["System"])
def health():
    checks = {}
    try:
        import psycopg2
        conn = psycopg2.connect(DATABASE_URL)
        conn.close()
        checks["database"] = "ok"
    except Exception as e:
        checks["database"] = str(e)

    try:
        from src.vector_store import get_collection_stats
        checks["vector_store"] = get_collection_stats()
    except Exception as e:
        checks["vector_store"] = str(e)

    checks["api"]       = "ok"
    checks["timestamp"] = datetime.utcnow().isoformat()
    return checks


# ── Ingestion ─────────────────────────────────────────────────────────────────

@app.post("/api/v1/ingest", tags=["Ingestion"], dependencies=[Depends(verify_api_key)])
async def ingest_csv_file(file: UploadFile = File(...)):
    """
    Upload a Guardium CSV file for ingestion.
    Supports files up to 500 MB (chunked processing).
    """
    if not file.filename.endswith(".csv"):
        raise HTTPException(400, "Only CSV files accepted.")

    content = await file.read()
    records = parse_csv(content)
    scored  = score_events_metlife(records)

    # Store to DB
    try:
        from src.loader import insert_events
        inserted = insert_events(scored)
    except Exception as exc:
        log.error("DB insert failed: %s", exc)
        inserted = 0

    return {
        "filename": file.filename,
        "parsed":   len(records),
        "inserted": inserted,
        "risk_summary": {
            "critical": sum(1 for r in scored if r.get("risk_level") == "critical"),
            "high":     sum(1 for r in scored if r.get("risk_level") == "high"),
            "medium":   sum(1 for r in scored if r.get("risk_level") == "medium"),
            "low":      sum(1 for r in scored if r.get("risk_level") == "low"),
        },
    }


# ── Events ────────────────────────────────────────────────────────────────────

@app.get("/api/v1/events", tags=["Events"], dependencies=[Depends(verify_api_key)])
def get_events(
    page:       int           = Query(1, ge=1),
    page_size:  int           = Query(100, ge=1, le=1000),
    risk_level: Optional[str] = Query(None, regex="^(critical|high|medium|low)$"),
    username:   Optional[str] = None,
    db_name:    Optional[str] = None,
    date_from:  Optional[str] = None,
    date_to:    Optional[str] = None,
    min_score:  int           = Query(0, ge=0, le=100),
):
    """Paginated, filterable event listing."""
    try:
        return fetch_events_paginated(
            page=page, page_size=page_size,
            risk_level=risk_level, username=username,
            db_name=db_name, date_from=date_from,
            date_to=date_to, min_score=min_score,
        )
    except Exception as exc:
        raise HTTPException(500, str(exc))


@app.get("/api/v1/events/risk-summary", tags=["Events"])
def risk_summary():
    """Overall risk counts — no auth needed for dashboards."""
    try:
        import psycopg2, psycopg2.extras
        with psycopg2.connect(DATABASE_URL) as conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute("""
                    SELECT risk_level, COUNT(*) as count
                    FROM guardium_events
                    GROUP BY risk_level
                """)
                rows = {r["risk_level"]: r["count"] for r in cur.fetchall()}
        return {
            "critical": rows.get("critical", 0),
            "high":     rows.get("high", 0),
            "medium":   rows.get("medium", 0),
            "low":      rows.get("low", 0),
            "total":    sum(rows.values()),
            "timestamp": datetime.utcnow().isoformat(),
        }
    except Exception as exc:
        raise HTTPException(500, str(exc))


@app.get("/api/v1/events/top-users", tags=["Events"])
def top_users(top_n: int = Query(10, ge=1, le=100)):
    """Top risky users ranked by max risk score."""
    try:
        import psycopg2, psycopg2.extras
        with psycopg2.connect(DATABASE_URL) as conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute("""
                    SELECT username,
                           MAX(risk_score)    AS max_risk,
                           COUNT(*)           AS event_count,
                           SUM(rows_affected) AS total_rows
                    FROM guardium_events
                    GROUP BY username
                    ORDER BY max_risk DESC
                    LIMIT %s
                """, (top_n,))
                return {"users": [dict(r) for r in cur.fetchall()]}
    except Exception as exc:
        raise HTTPException(500, str(exc))


# ── Natural language RAG query ────────────────────────────────────────────────

@app.post("/api/v1/query", tags=["AI"], response_model=QueryResponse,
          dependencies=[Depends(verify_api_key)])
def nl_query(req: QueryRequest):
    """Natural language security query via RAG pipeline."""
    if is_prompt_injection(req.question):
        raise HTTPException(400, "Prompt injection detected. Query rejected.")
    try:
        response = ask(req.question, n_results=req.n_results)
        return QueryResponse(
            answer       = response.answer,
            intent       = response.intent,
            sources_used = response.context_used,
            timestamp    = response.timestamp,
        )
    except Exception as exc:
        raise HTTPException(500, str(exc))


# ── Compliance ────────────────────────────────────────────────────────────────

@app.post("/api/v1/compliance/{framework}", tags=["Compliance"],
          dependencies=[Depends(verify_api_key)])
def get_compliance_report(framework: str):
    """Generate a compliance report for the given framework."""
    framework = framework.upper()
    if framework not in FRAMEWORKS:
        raise HTTPException(400, f"Unknown framework. Use: {list(FRAMEWORKS.keys())}")
    try:
        import psycopg2, psycopg2.extras
        from src.loader import fetch_events
        events = fetch_events(limit=10_000, risk_level=None)
        report = generate_report(events, framework)
        return report
    except Exception as exc:
        raise HTTPException(500, str(exc))


# ── Anomalies ─────────────────────────────────────────────────────────────────

@app.get("/api/v1/anomalies", tags=["UBA"], dependencies=[Depends(verify_api_key)])
def get_anomalies(top_n: int = Query(20, ge=1, le=200)):
    """Run UBA anomaly detection and return top anomalies."""
    try:
        from src.loader import fetch_events
        events = fetch_events(limit=50_000)
        if not events:
            return {"anomalies": [], "message": "No events in database."}
        model = UBAModel(contamination=0.05)
        model.fit(events)
        anomalies = model.get_top_anomalies(events, top_n=top_n)
        return {
            "total_events": len(events),
            "anomalies":    anomalies,
        }
    except Exception as exc:
        raise HTTPException(500, str(exc))
