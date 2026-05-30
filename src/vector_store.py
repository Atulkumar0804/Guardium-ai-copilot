"""
vector_store.py — ChromaDB wrapper for storing and retrieving
Guardium event embeddings used by the RAG pipeline.
"""

from __future__ import annotations
import logging
import uuid
from typing import Any

import chromadb
from chromadb.config import Settings
from sentence_transformers import SentenceTransformer

from config.settings import CHROMA_PERSIST_DIR, CHROMA_COLLECTION, EMBEDDING_MODEL
from src.parser import build_event_text

log = logging.getLogger(__name__)

# ── Singleton embedding model (load once) ─────────────────────────────────
_embed_model: SentenceTransformer | None = None


def _get_embed_model() -> SentenceTransformer:
    global _embed_model
    if _embed_model is None:
        log.info("Loading embedding model: %s", EMBEDDING_MODEL)
        _embed_model = SentenceTransformer(EMBEDDING_MODEL)
    return _embed_model


# ── ChromaDB client ────────────────────────────────────────────────────────
_chroma_client: chromadb.PersistentClient | None = None


def _get_client() -> chromadb.PersistentClient:
    global _chroma_client
    if _chroma_client is None:
        _chroma_client = chromadb.PersistentClient(
            path=CHROMA_PERSIST_DIR,
            settings=Settings(anonymized_telemetry=False),
        )
    return _chroma_client


def get_collection() -> chromadb.Collection:
    client = _get_client()
    return client.get_or_create_collection(
        name=CHROMA_COLLECTION,
        metadata={"hnsw:space": "cosine"},
    )


# ── Embed & store ──────────────────────────────────────────────────────────

def embed_and_store(records: list[dict], batch_size: int = 100) -> int:
    """
    Convert parsed event records into text, embed them with SentenceTransformer,
    and upsert into ChromaDB. Returns number of documents stored.
    """
    collection = get_collection()
    model      = _get_embed_model()
    total_stored = 0

    for i in range(0, len(records), batch_size):
        batch = records[i : i + batch_size]

        documents: list[str]        = []
        embeddings: list[list[float]] = []
        metadatas: list[dict]       = []
        ids: list[str]              = []

        for rec in batch:
            text = build_event_text(rec)
            emb  = model.encode(text).tolist()

            # Always use a fresh UUID — session_ids are often reused across events
            doc_id = str(uuid.uuid4())
            # Metadata must be flat scalar values for ChromaDB
            meta = {
                "username":     str(rec.get("username") or ""),
                "db_name":      str(rec.get("db_name") or ""),
                "action":       str(rec.get("action") or ""),
                "object_name":  str(rec.get("object_name") or ""),
                "risk_score":   int(rec.get("risk_score", 0)),
                "risk_level":   str(rec.get("risk_level", "low")),
                "status":       str(rec.get("status") or ""),
                "event_type":   str(rec.get("event_type") or ""),
                "rows_affected":int(rec.get("rows_affected", 0)),
                "timestamp":    str(rec.get("timestamp") or ""),
            }

            documents.append(text)
            embeddings.append(emb)
            metadatas.append(meta)
            ids.append(doc_id)

        collection.upsert(
            documents=documents,
            embeddings=embeddings,
            metadatas=metadatas,
            ids=ids,
        )
        total_stored += len(batch)
        log.info("Stored %d embeddings in ChromaDB (%d total).", len(batch), total_stored)

    return total_stored


# ── Query ──────────────────────────────────────────────────────────────────

def similarity_search(
    query: str,
    n_results: int = 5,
    where: dict | None = None,
) -> list[dict]:
    """
    Find the most relevant Guardium event documents for a natural language query.

    Returns a list of dicts with keys: document, metadata, distance.
    """
    model      = _get_embed_model()
    collection = get_collection()

    query_emb = model.encode(query).tolist()
    kwargs: dict[str, Any] = {
        "query_embeddings": [query_emb],
        "n_results":        n_results,
        "include":          ["documents", "metadatas", "distances"],
    }
    if where:
        kwargs["where"] = where

    results = collection.query(**kwargs)

    output: list[dict] = []
    docs      = results.get("documents", [[]])[0]
    metas     = results.get("metadatas", [[]])[0]
    distances = results.get("distances", [[]])[0]

    for doc, meta, dist in zip(docs, metas, distances):
        output.append({
            "document": doc,
            "metadata": meta,
            "distance": round(float(dist), 4),
        })

    return output


def get_collection_stats() -> dict:
    """Return basic stats about the ChromaDB collection."""
    collection = get_collection()
    count = collection.count()
    return {
        "collection": CHROMA_COLLECTION,
        "total_documents": count,
        "persist_dir": CHROMA_PERSIST_DIR,
    }


def delete_collection() -> None:
    """Drop and recreate the collection (used in tests)."""
    client = _get_client()
    try:
        client.delete_collection(CHROMA_COLLECTION)
    except Exception:
        pass
