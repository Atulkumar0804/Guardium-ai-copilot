# -*- coding: utf-8 -*-
"""
Real-time Guardium event consumer from Apache Kafka.

Reads JSON messages from a Kafka topic, scores each event through the
full pipeline (parse -> score -> alert -> vector index), and writes
results to PostgreSQL in real time.

Usage:
    python scripts/kafka_consumer.py \
        --topic guardium-events \
        --bootstrap-servers kafka:9092 \
        --group-id guardium-copilot \
        --batch-size 50

Guardium S-TAP should be configured to stream to the same topic.
Message format expected: one JSON object per message, matching the
canonical Guardium column schema (see src/parser.py).

Dependencies:  confluent-kafka (pip install confluent-kafka)
"""

from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

log = logging.getLogger("kafka_consumer")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)

_RUNNING = True


def _handle_sigterm(signum, frame):
    global _RUNNING
    log.info("Shutdown signal received — draining final batch …")
    _RUNNING = False


signal.signal(signal.SIGTERM, _handle_sigterm)
signal.signal(signal.SIGINT,  _handle_sigterm)


# ── Message normalisation ──────────────────────────────────────────────────

def _normalise_message(raw: dict) -> dict:
    """
    Map common Kafka message schemas onto the canonical 14-column schema.
    Extend this function to handle your Guardium S-TAP payload format.
    """
    mapping = {
        "user":          "username",
        "user_name":     "username",
        "database":      "db_name",
        "operation":     "action",
        "table_name":    "object_name",
        "row_count":     "rows_affected",
        "client_ip":     "source_ip",
        "application":   "app_name",
        "result":        "status",
        "query":         "sql_text",
    }
    normalised = {}
    for k, v in raw.items():
        canonical = mapping.get(k.lower(), k.lower())
        normalised[canonical] = v
    return normalised


# ── Core processing loop ──────────────────────────────────────────────────

def run_consumer(
    topic:             str,
    bootstrap_servers: str,
    group_id:          str,
    batch_size:        int  = 50,
    flush_interval_s:  int  = 10,
    enable_vector:     bool = True,
    enable_alerts:     bool = True,
    dry_run:           bool = False,
) -> None:
    """
    Main consumer loop. Processes messages in micro-batches for efficiency.
    """
    try:
        from confluent_kafka import Consumer, KafkaException, KafkaError
    except ImportError:
        log.error("confluent-kafka not installed. Run: pip install confluent-kafka")
        sys.exit(1)

    from src.parser import _clean_rows
    from src.metlife_rules import score_events_metlife
    import pandas as pd

    consumer = Consumer({
        "bootstrap.servers": bootstrap_servers,
        "group.id":          group_id,
        "auto.offset.reset": "latest",
        "enable.auto.commit": True,
        "auto.commit.interval.ms": 5000,
    })
    consumer.subscribe([topic])
    log.info("Subscribed to topic '%s' on %s (group=%s)", topic, bootstrap_servers, group_id)

    # Lazy imports to avoid startup cost
    _loader     = None
    _vec_store  = None
    _alerting   = None

    if not dry_run:
        from src.loader import batch_insert_events
        _loader = batch_insert_events
        if enable_vector:
            from src.vector_store import embed_and_store
            _vec_store = embed_and_store
        if enable_alerts:
            from src.alerting import fire_alerts
            _alerting = fire_alerts

    buffer:     list[dict] = []
    last_flush: float      = time.monotonic()
    total_processed        = 0
    total_critical         = 0

    while _RUNNING:
        msg = consumer.poll(timeout=1.0)

        if msg is None:
            # No message — check if we should flush the buffer on time
            pass
        elif msg.error():
            if msg.error().code() == KafkaError._PARTITION_EOF:
                continue
            log.error("Kafka error: %s", msg.error())
        else:
            try:
                raw   = json.loads(msg.value().decode("utf-8"))
                norm  = _normalise_message(raw)
                buffer.append(norm)
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                log.warning("Skipping malformed message: %s", exc)

        # Flush when batch is full or flush interval elapsed
        elapsed = time.monotonic() - last_flush
        if buffer and (len(buffer) >= batch_size or elapsed >= flush_interval_s):
            _flush_batch(buffer, _loader, _vec_store, _alerting, dry_run)
            total_processed += len(buffer)
            total_critical  += sum(
                1 for e in buffer
                if e.get("risk_level") == "critical"
            )
            log.info(
                "Flushed %d events (total=%d, critical=%d)",
                len(buffer), total_processed, total_critical,
            )
            buffer.clear()
            last_flush = time.monotonic()

    # Drain remaining buffer on shutdown
    if buffer:
        _flush_batch(buffer, _loader, _vec_store, _alerting, dry_run)
        log.info("Drained final %d events on shutdown.", len(buffer))

    consumer.close()
    log.info("Consumer closed. Total processed: %d", total_processed)


def _flush_batch(
    raw_events: list[dict],
    loader,
    vec_store,
    alerting,
    dry_run: bool,
) -> None:
    """Score a batch and push to DB / vector store / alerting."""
    from src.parser import _clean_rows, _normalise_columns
    import pandas as pd

    try:
        df      = pd.DataFrame(raw_events).fillna("")
        df      = _normalise_columns(df)
        records = _clean_rows(df)
        scored  = score_events_metlife(records)

        if dry_run:
            for e in scored:
                log.debug("[DRY-RUN] %s risk_score=%s", e.get("username"), e.get("risk_score"))
            return

        if loader:
            loader(scored)
        if vec_store:
            vec_store(scored)
        if alerting:
            alerting(scored)

    except Exception as exc:
        log.exception("Error flushing batch of %d events: %s", len(raw_events), exc)


# ── Entry point ───────────────────────────────────────────────────────────

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Guardium AI Copilot — Kafka Consumer")
    parser.add_argument("--topic",             default="guardium-events")
    parser.add_argument("--bootstrap-servers", default="localhost:9092")
    parser.add_argument("--group-id",          default="guardium-copilot")
    parser.add_argument("--batch-size",        type=int, default=50)
    parser.add_argument("--flush-interval",    type=int, default=10,
                        help="Seconds between forced flushes")
    parser.add_argument("--no-vector",         action="store_true",
                        help="Skip vector indexing (faster, less RAM)")
    parser.add_argument("--no-alerts",         action="store_true",
                        help="Suppress alerting (email/Slack/PD)")
    parser.add_argument("--dry-run",           action="store_true",
                        help="Parse and score only — no DB writes")
    args = parser.parse_args()

    run_consumer(
        topic             = args.topic,
        bootstrap_servers = args.bootstrap_servers,
        group_id          = args.group_id,
        batch_size        = args.batch_size,
        flush_interval_s  = args.flush_interval,
        enable_vector     = not args.no_vector,
        enable_alerts     = not args.no_alerts,
        dry_run           = args.dry_run,
    )
