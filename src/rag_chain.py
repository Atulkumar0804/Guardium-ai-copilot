"""
rag_chain.py — Retrieval-Augmented Generation pipeline.

Flow:
  User question
      ↓
  Vector similarity search (ChromaDB)
      ↓
  Top-K relevant event documents
      ↓
  Prompt construction with context
      ↓
  LLM (Llama3 / GPT-4o / Azure)
      ↓
  Structured answer
"""

from __future__ import annotations
import logging
from dataclasses import dataclass, field
from datetime import datetime

from src.vector_store import similarity_search
from src.llm_client import query_llm
from src.pii_detector import mask_pii
from src.prompt_guard import is_prompt_injection

log = logging.getLogger(__name__)

# ── Intent routing keywords ────────────────────────────────────────────────
# Each entry is (keyword_substring, intent).  First match wins.
INTENT_MAP = {
    # Risky users
    "top risky users":          "top_risky_users",
    "risky users":              "top_risky_users",
    "high risk users":          "top_risky_users",
    "who is risky":             "top_risky_users",
    # Violations
    "critical violations":      "critical_violations",
    "violations last week":     "critical_violations",
    "show violations":          "critical_violations",
    "list violations":          "critical_violations",
    "all violations":           "critical_violations",
    # Access audit
    "who accessed":             "user_access",
    "accessed salary":          "user_access",
    "accessed credit":          "user_access",
    "access the":               "user_access",
    "accessed the":             "user_access",
    # Compliance
    "pci dss":                  "compliance_pci",
    "pci report":               "compliance_pci",
    "payment card":             "compliance_pci",
    "sox report":               "compliance_sox",
    "sox compliance":           "compliance_sox",
    "sarbanes":                 "compliance_sox",
    " sox ":                    "compliance_sox",
    "gdpr report":              "compliance_gdpr",
    "gdpr compliance":          "compliance_gdpr",
    "hipaa report":             "compliance_hipaa",
    "hipaa compliance":         "compliance_hipaa",
    # Explain
    "explain violation":        "explain_violation",
    "explain the violation":    "explain_violation",
    "explain event":            "explain_violation",
    "what is violation":        "explain_violation",
    "what happened":            "explain_violation",
    "explain the":              "explain_violation",
    # After-hours
    "after hours":              "after_hours",
    "after-hours":              "after_hours",
    "outside business hours":   "after_hours",
    "outside approved hours":   "after_hours",
    # Anomaly
    "anomalous":                "anomaly_report",
    "anomaly":                  "anomaly_report",
    "unusual activity":         "anomaly_report",
    "unusual access":           "anomaly_report",
    "detect unusual":           "anomaly_report",
    "detect anomal":            "anomaly_report",
    # Export / DLP
    "data export":              "data_export",
    "export events":            "data_export",
    "export operation":         "data_export",
    # Privilege
    "privilege escalation":     "privilege_escalation",
    "grant dba":                "privilege_escalation",
    "grant admin":              "privilege_escalation",
}


@dataclass
class RAGResponse:
    answer: str
    sources: list[dict] = field(default_factory=list)
    intent:  str        = "general"
    context_used: int   = 0
    timestamp: str      = field(default_factory=lambda: datetime.utcnow().isoformat())


def _detect_intent(question: str) -> str:
    q_lower = question.lower()
    for keyword, intent in INTENT_MAP.items():
        if keyword in q_lower:
            return intent
    return "general"


def _build_context(docs: list[dict]) -> str:
    if not docs:
        return "No relevant events found in the audit log database."
    lines = []
    for i, doc in enumerate(docs, 1):
        meta = doc.get("metadata", {})
        relevance = 1 - doc.get("distance", 1)
        lines.append(
            f"[Event {i}] (relevance={relevance:.2%})\n"
            f"{doc['document']}\n"
            f"Risk: {meta.get('risk_level','?').upper()} | Score: {meta.get('risk_score','?')}"
        )
    return "\n\n".join(lines)


def _build_prompt(question: str, intent: str) -> str:
    """Augment the raw question with intent-specific instructions."""
    base = question

    instructions = {
        "top_risky_users":
            "List the top risky users found in the context, ordered by risk score. "
            "Include their highest risk action and risk level.",
        "critical_violations":
            "Summarise all critical and high severity violations. "
            "Group by user and include timestamps.",
        "user_access":
            "List every user who accessed the mentioned table/database. "
            "Include source IP, timestamp, rows affected, and status.",
        "compliance_pci":
            "Generate a PCI DSS compliance summary with sections: "
            "Executive Summary, Violations, Affected Cardholder Data, Recommendations.",
        "compliance_sox":
            "Generate a SOX compliance report covering financial data access violations, "
            "segregation of duties issues, and audit trail integrity.",
        "compliance_gdpr":
            "Generate a GDPR compliance report covering PII access, data export events, "
            "and consent/purpose limitation violations.",
        "compliance_hipaa":
            "Generate a HIPAA compliance report covering PHI access, "
            "after-hours access to patient data, and failed authorisation attempts.",
        "explain_violation":
            "Explain the selected violation in plain English: what happened, why it is a risk, "
            "and what remediation steps should be taken.",
        "after_hours":
            "List all after-hours database access events. "
            "Include user, time, database, action, and risk assessment.",
        "anomaly_report":
            "Identify and explain any anomalous or unusual patterns in the provided events.",
        "data_export":
            "Identify all data export events. Include user, volume, destination, and DLP assessment.",
        "privilege_escalation":
            "List all privilege escalation events (GRANT DBA, GRANT ADMIN, etc.). "
            "Include who granted, to whom, and the risk impact.",
    }

    suffix = instructions.get(intent, "")
    if suffix:
        return f"{base}\n\nAdditional instructions: {suffix}"
    return base


# ── Public API ─────────────────────────────────────────────────────────────

def ask(question: str, n_results: int = 8, filter_meta: dict | None = None) -> RAGResponse:
    """
    Main RAG entrypoint. Given a natural language security question,
    retrieve relevant audit events and return an LLM-generated answer.
    """
    # 1. Prompt injection guard
    if is_prompt_injection(question):
        return RAGResponse(
            answer="[SECURITY] Prompt injection attempt detected. Query rejected.",
            intent="blocked",
        )

    # 2. Detect intent for better prompt construction
    intent = _detect_intent(question)
    log.info("RAG query intent=%s", intent)

    # 3. Vector similarity search
    docs = similarity_search(question, n_results=n_results, where=filter_meta)

    # 4. Build context from retrieved docs
    context = _build_context(docs)

    # 5. PII masking before sending to LLM
    context_masked = mask_pii(context)

    # 6. Build intent-enriched prompt
    enriched_prompt = _build_prompt(question, intent)

    # 7. Query LLM — pass intent so smart mock routes to the right formatter
    answer = query_llm(enriched_prompt, context_masked, intent=intent)

    return RAGResponse(
        answer=answer,
        sources=docs,
        intent=intent,
        context_used=len(docs),
    )


def ask_batch(questions: list[str]) -> list[RAGResponse]:
    """Run multiple questions sequentially and return all responses."""
    return [ask(q) for q in questions]
