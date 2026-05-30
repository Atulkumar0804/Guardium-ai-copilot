"""
cache.py — Redis caching layer for MetLife production.

Caches expensive operations:
  - Risk summaries (recomputed from millions of rows)
  - Compliance report generation
  - Top-user queries
  - LLM responses for identical questions
  - Vector similarity search results

Cache strategy:
  - Key format:  metlife:<scope>:<hash_of_params>
  - TTL default: 300 seconds (5 min) — configurable per operation type
  - Fallback:    if Redis is unavailable, run without cache (no crash)
"""

from __future__ import annotations
import hashlib
import json
import logging
import pickle
from functools import wraps
from typing import Any, Callable

from config.settings import REDIS_URL, CACHE_TTL_SECONDS

log = logging.getLogger(__name__)

# ── Redis client (singleton, lazy-initialised) ─────────────────────────────

_redis_client = None


def _get_redis():
    global _redis_client
    if _redis_client is not None:
        return _redis_client
    try:
        import redis
        _redis_client = redis.from_url(REDIS_URL, decode_responses=False, socket_timeout=2)
        _redis_client.ping()
        log.info("Redis connected: %s", REDIS_URL)
    except Exception as exc:
        log.warning("Redis unavailable — running without cache: %s", exc)
        _redis_client = None
    return _redis_client


def is_available() -> bool:
    try:
        r = _get_redis()
        return r is not None and r.ping()
    except Exception:
        return False


# ── Key builder ────────────────────────────────────────────────────────────

def _make_key(scope: str, *args, **kwargs) -> str:
    raw = json.dumps({"a": args, "k": kwargs}, sort_keys=True, default=str)
    digest = hashlib.md5(raw.encode()).hexdigest()[:12]
    return f"metlife:{scope}:{digest}"


# ── Core get/set/delete ────────────────────────────────────────────────────

def cache_get(key: str) -> Any | None:
    r = _get_redis()
    if not r:
        return None
    try:
        val = r.get(key)
        if val is None:
            return None
        return pickle.loads(val)
    except Exception as exc:
        log.debug("Cache get error: %s", exc)
        return None


def cache_set(key: str, value: Any, ttl: int = CACHE_TTL_SECONDS) -> bool:
    r = _get_redis()
    if not r:
        return False
    try:
        r.setex(key, ttl, pickle.dumps(value))
        return True
    except Exception as exc:
        log.debug("Cache set error: %s", exc)
        return False


def cache_delete(key: str) -> None:
    r = _get_redis()
    if r:
        try:
            r.delete(key)
        except Exception:
            pass


def cache_clear_scope(scope: str) -> int:
    """Delete all keys matching metlife:<scope>:*"""
    r = _get_redis()
    if not r:
        return 0
    try:
        keys = list(r.scan_iter(f"metlife:{scope}:*"))
        if keys:
            r.delete(*keys)
        return len(keys)
    except Exception as exc:
        log.debug("Cache clear error: %s", exc)
        return 0


# ── Decorator ──────────────────────────────────────────────────────────────

def cached(scope: str, ttl: int = CACHE_TTL_SECONDS):
    """
    Decorator — cache the return value of a function in Redis.

    Usage:
        @cached("risk_summary", ttl=300)
        def get_risk_summary(events): ...
    """
    def decorator(fn: Callable) -> Callable:
        @wraps(fn)
        def wrapper(*args, **kwargs):
            key = _make_key(scope, *args, **kwargs)
            hit = cache_get(key)
            if hit is not None:
                log.debug("Cache HIT: %s", key)
                return hit
            result = fn(*args, **kwargs)
            cache_set(key, result, ttl)
            log.debug("Cache SET: %s (ttl=%ds)", key, ttl)
            return result
        return wrapper
    return decorator


# ── Pre-wired cached versions of expensive operations ─────────────────────

def cached_risk_summary(scored_events: list[dict]) -> dict:
    """Cache risk summary for up to 5 minutes."""
    key = _make_key("risk_summary", len(scored_events),
                    sum(e.get("risk_score", 0) for e in scored_events[:50]))
    hit = cache_get(key)
    if hit:
        return hit
    from src.risk_engine import get_risk_summary
    result = get_risk_summary(scored_events)
    cache_set(key, result, ttl=300)
    return result


def cached_top_users(scored_events: list[dict], top_n: int = 10) -> list[dict]:
    """Cache top-users computation for 5 minutes."""
    key = _make_key("top_users", top_n, len(scored_events))
    hit = cache_get(key)
    if hit:
        return hit
    from collections import defaultdict
    users: dict[str, dict] = {}
    for e in scored_events:
        u = e.get("username", "")
        s = e.get("risk_score", 0)
        if u not in users or s > users[u]["max_risk"]:
            users[u] = {
                "username":   u,
                "max_risk":   s,
                "risk_level": e.get("risk_level", "low"),
                "top_action": e.get("action", ""),
                "top_object": e.get("object_name", ""),
                "event_count": 0,
            }
        users[u]["event_count"] = users[u].get("event_count", 0) + 1
    result = sorted(users.values(), key=lambda x: -x["max_risk"])[:top_n]
    cache_set(key, result, ttl=300)
    return result


def cached_llm_response(prompt: str, context_hash: str, intent: str) -> str | None:
    """Return a cached LLM response for an identical (prompt, context, intent) triple."""
    key = _make_key("llm", prompt[:120], context_hash, intent)
    return cache_get(key)


def store_llm_response(prompt: str, context_hash: str, intent: str,
                       response: str, ttl: int = 600) -> None:
    """Store an LLM response for 10 minutes (longer TTL — LLM calls are expensive)."""
    key = _make_key("llm", prompt[:120], context_hash, intent)
    cache_set(key, response, ttl=ttl)


def cached_compliance_report(framework: str, event_count: int) -> dict | None:
    """Cache compliance reports for 15 minutes."""
    key = _make_key("compliance", framework, event_count)
    return cache_get(key)


def store_compliance_report(framework: str, event_count: int, report: dict) -> None:
    key = _make_key("compliance", framework, event_count)
    cache_set(key, report, ttl=900)


# ── Stats ──────────────────────────────────────────────────────────────────

def cache_stats() -> dict:
    r = _get_redis()
    if not r:
        return {"status": "unavailable", "url": REDIS_URL}
    try:
        info = r.info("memory")
        keys = r.dbsize()
        return {
            "status":     "ok",
            "url":        REDIS_URL,
            "total_keys": keys,
            "used_memory": info.get("used_memory_human", "?"),
            "max_memory":  info.get("maxmemory_human", "unlimited"),
        }
    except Exception as exc:
        return {"status": "error", "error": str(exc)}
