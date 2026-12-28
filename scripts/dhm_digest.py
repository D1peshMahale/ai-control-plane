"""
CLI for generating and sending 7-day DHM Intelligence Slack digests (v0.7.0).

Ideal for Render Cron Jobs, GitHub Actions, or self-hosted cron:
    python scripts/dhm_digest.py --workspace default --days 7 --dry-run
    python scripts/dhm_digest.py --all-workspaces --days 7
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.digest import send_weekly_digest
from app.history import get_event_store


def main() -> None:
    parser = argparse.ArgumentParser(description="DHM Intelligence Weekly Slack Digest CLI")
    parser.add_argument("--workspace", default="default", help="Workspace ID to summarize")
    parser.add_argument("--all-workspaces", action="store_true", help="Send digests for all active workspaces")
    parser.add_argument("--days", type=int, default=7, help="Lookback window in days (default: 7)")
    parser.add_argument("--dry-run", action="store_true", help="Print digest without posting to Slack")
    parser.add_argument("--prune-days", type=int, default=0, help="Optional retention cleanup (delete events older than N days)")
    args = parser.parse_args()

    store = get_event_store()
    if args.prune_days and args.prune_days >= 7:
        deleted = store.prune_old_events(retention_days=args.prune_days)
        print(f"Pruned {deleted} events older than {args.prune_days} days.", file=sys.stderr)

    workspaces = store.list_workspaces(days=args.days) if args.all_workspaces else [args.workspace]
    if not workspaces:
        print(json.dumps({"status": "no_active_workspaces", "days": args.days}, indent=2))
        return

    results = [
        send_weekly_digest(ws, days=args.days, dry_run=args.dry_run, store=store)
        for ws in workspaces
    ]
    print(json.dumps(results if len(results) > 1 else results[0], indent=2))


if __name__ == "__main__":
    main()
