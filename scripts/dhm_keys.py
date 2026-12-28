"""
CLI for managing DHM Intelligence persistent API keys (v0.7.0).

Usage:
    python scripts/dhm_keys.py create --workspace prod --customer cust_acme --daily-budget 25
    python scripts/dhm_keys.py list --workspace prod
    python scripts/dhm_keys.py rotate <key_id> --grace-minutes 15
    python scripts/dhm_keys.py revoke <key_id>
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.keys import get_key_store


def main() -> None:
    parser = argparse.ArgumentParser(description="DHM Intelligence API Key Management CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_create = sub.add_parser("create", help="Create a new hashed API key (prints plaintext once)")
    p_create.add_argument("--workspace", required=True)
    p_create.add_argument("--customer", required=True)
    p_create.add_argument("--agent", default="")
    p_create.add_argument("--name", default="")
    p_create.add_argument("--daily-budget", type=float, default=None)
    p_create.add_argument("--monthly-budget", type=float, default=None)
    p_create.add_argument("--agent-daily-budget", type=float, default=None)
    p_create.add_argument("--expires-in-days", type=int, default=None)

    p_list = sub.add_parser("list", help="List API key metadata (never shows plaintext or hashes)")
    p_list.add_argument("--workspace", default=None)
    p_list.add_argument("--customer", default=None)
    p_list.add_argument("--status", default=None)

    p_rotate = sub.add_parser("rotate", help="Rotate an existing API key with optional grace period")
    p_rotate.add_argument("key_id")
    p_rotate.add_argument("--grace-minutes", type=int, default=0)

    p_revoke = sub.add_parser("revoke", help="Revoke an API key immediately")
    p_revoke.add_argument("key_id")

    args = parser.parse_args()
    store = get_key_store()

    if args.cmd == "create":
        res = store.create_key(
            workspace_id=args.workspace,
            customer_id=args.customer,
            agent_id=args.agent,
            name=args.name,
            daily_budget_usd=args.daily_budget,
            monthly_budget_usd=args.monthly_budget,
            agent_daily_budget_usd=args.agent_daily_budget,
            expires_in_days=args.expires_in_days,
            actor="cli:admin",
        )
        print(json.dumps(res, indent=2))
    elif args.cmd == "list":
        res = store.list_keys(workspace_id=args.workspace, customer_id=args.customer, status=args.status)
        print(json.dumps({"count": len(res), "keys": res}, indent=2))
    elif args.cmd == "rotate":
        res = store.rotate_key(args.key_id, grace_minutes=args.grace_minutes, actor="cli:admin")
        if not res:
            print(f"Key not found: {args.key_id}", file=sys.stderr)
            sys.exit(1)
        print(json.dumps(res, indent=2))
    elif args.cmd == "revoke":
        res = store.revoke_key(args.key_id, actor="cli:admin")
        if not res:
            print(f"Key not found: {args.key_id}", file=sys.stderr)
            sys.exit(1)
        print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
