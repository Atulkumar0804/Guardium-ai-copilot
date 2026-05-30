#!/usr/bin/env python
"""
bulk_ingest.py — CLI for production bulk ingestion of Guardium logs.

Usage:
    python scripts/bulk_ingest.py --file /data/guardium_jan.csv
    python scripts/bulk_ingest.py --dir  /data/guardium/exports/
    python scripts/bulk_ingest.py --file export.csv --alerts --vector --dry-run
"""

import argparse
import logging
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s — %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("bulk_ingest")


def _progress(stats):
    pct = (stats.processed / max(stats.total_rows, 1)) * 100
    bar = "█" * int(pct / 5) + "░" * (20 - int(pct / 5))
    print(
        f"\r  [{bar}] {pct:5.1f}%  "
        f"{stats.inserted:,} inserted  {stats.duplicates:,} dups  "
        f"{stats.rate:,.0f} rows/s  ETA {stats.eta_seconds:.0f}s   ",
        end="", flush=True,
    )


def main():
    p = argparse.ArgumentParser(description="MetLife Guardium bulk ingestion")
    grp = p.add_mutually_exclusive_group(required=True)
    grp.add_argument("--file",    help="Path to a single Guardium CSV file")
    grp.add_argument("--dir",     help="Directory containing multiple CSV files")
    p.add_argument("--pattern",   default="*.csv", help="Glob pattern for --dir mode (default: *.csv)")
    p.add_argument("--alerts",    action="store_true", help="Fire real-time alerts for critical events")
    p.add_argument("--vector",    action="store_true", help="Also index into ChromaDB for RAG")
    p.add_argument("--dry-run",   action="store_true", help="Parse and score only — no DB writes")
    p.add_argument("--chunk",     type=int, default=5000, help="Rows per processing chunk (default: 5000)")
    args = p.parse_args()

    print("=" * 60)
    print("  MetLife Guardium AI Copilot — Bulk Ingestion")
    print("=" * 60)

    if args.dry_run:
        print("  *** DRY RUN — no database writes ***")
        from src.parser import parse_csv
        from src.metlife_rules import score_events_metlife
        from src.risk_engine import get_risk_summary

        path = Path(args.file)
        print(f"\nParsing: {path}")
        records = parse_csv(str(path))
        print(f"Parsed {len(records):,} records. Scoring...")
        scored  = score_events_metlife(records)
        summary = get_risk_summary(scored)
        print(f"\nRisk Summary:")
        print(f"  Critical : {summary['critical']}")
        print(f"  High     : {summary['high']}")
        print(f"  Medium   : {summary['medium']}")
        print(f"  Low      : {summary['low']}")
        print(f"  Violations: {summary['total_violations']}")
        return

    from src.ingest_pipeline import ingest_file_production, ingest_directory_production

    t0 = time.time()

    if args.file:
        path = Path(args.file)
        if not path.exists():
            print(f"ERROR: File not found: {path}")
            sys.exit(1)
        print(f"\nIngesting: {path}")
        stats = ingest_file_production(
            path,
            enable_alerts=args.alerts,
            enable_vector=args.vector,
            progress_callback=_progress,
        )
        print()  # newline after progress bar
        results = [stats]
    else:
        directory = Path(args.dir)
        if not directory.is_dir():
            print(f"ERROR: Directory not found: {directory}")
            sys.exit(1)
        print(f"\nIngesting directory: {directory} (pattern={args.pattern})")
        results = ingest_directory_production(
            directory,
            pattern=args.pattern,
            enable_alerts=args.alerts,
            progress_callback=_progress,
        )
        print()

    # Summary
    print("\n" + "=" * 60)
    print("  INGESTION SUMMARY")
    print("=" * 60)
    totals = {"parsed":0,"inserted":0,"duplicates":0,"errors":0,"alerts":0}
    for s in results:
        sm = s.summary()
        totals["parsed"]     += sm.get("total_rows",0)
        totals["inserted"]   += sm.get("inserted",0)
        totals["duplicates"] += sm.get("duplicates",0)
        totals["errors"]     += sm.get("errors",0)
        totals["alerts"]     += sm.get("alerts_fired",0)
        if len(results) > 1:
            print(f"  {sm['file'][:50]}: {sm['inserted']:,} inserted")

    elapsed = time.time() - t0
    print(f"\n  Files processed : {len(results)}")
    print(f"  Total parsed    : {totals['parsed']:,}")
    print(f"  Inserted        : {totals['inserted']:,}")
    print(f"  Duplicates      : {totals['duplicates']:,}")
    print(f"  Errors          : {totals['errors']:,}")
    print(f"  Alerts fired    : {totals['alerts']:,}")
    print(f"  Total time      : {elapsed:.1f}s")
    print(f"  Throughput      : {totals['parsed']/max(elapsed,1):,.0f} rows/sec")
    print()


if __name__ == "__main__":
    main()
