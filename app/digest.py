"""
Weekly Slack Digest Generator for DHM Intelligence (v0.7.0).

Reads 7-day persisted spend, waste-prevented, top-agent, and incident totals
from app.history.EventStore and posts a metadata-only summary to Slack
(via the SSRF-guarded webhook sender in app.alerts).
"""

from __future__ import annotations

from typing import Any

from app.alerts import _post_json
from app.config import get_settings
from app.history import EventStore, get_event_store


def format_weekly_slack_digest(summary: dict[str, Any]) -> str:
    """Render a compact, metadata-only Slack digest message (never includes prompt text)."""
    ws = summary.get("workspace_id", "default")
    days = int(summary.get("window_days", 7))
    p_start = summary.get("period_start", "")
    p_end = summary.get("period_end", "")
    spend = float(summary.get("total_spend_usd", 0.0))
    saved = float(summary.get("waste_prevented_usd", 0.0))
    reqs = int(summary.get("total_requests", 0))
    hits = int(summary.get("cache_hits", 0))
    inc = summary.get("incidents") or {}

    lines = [
        f"*[DHM Intelligence] {days}-Day AI Control Plane Digest* — `{ws}` ({p_start} to {p_end})",
        f"• *Spend:* `${spend:.4f}` across `{reqs}` requests (`{hits}` cache hits)",
        f"• *Waste Prevented:* `${saved:.4f}` (cache hits + blocked runaway loops)",
        (
            f"• *Incidents:* `{inc.get('loops_blocked', 0)}` loops blocked · "
            f"`{inc.get('loops_alerted', 0)}` loop alerts · "
            f"`{inc.get('budget_blocks', 0)}` budget caps · "
            f"`{inc.get('pii_scrubbed', 0)}` secrets/PII scrubbed"
        ),
    ]

    top_agents = summary.get("top_agents") or []
    if top_agents:
        agent_bits = [
            f"`{a['agent_id']}` (${a['spend_usd']:.4f}, {a['requests']} req)"
            for a in top_agents[:5]
        ]
        lines.append(f"• *Top Agents:* {' · '.join(agent_bits)}")

    top_customers = summary.get("top_customers") or []
    if top_customers:
        cust_bits = [
            f"`{c['customer_id']}` (${c['spend_usd']:.4f})"
            for c in top_customers[:5]
        ]
        lines.append(f"• *Top Customers:* {' · '.join(cust_bits)}")

    return "\n".join(lines)


def send_weekly_digest(
    workspace_id: str,
    *,
    days: int = 7,
    dry_run: bool = False,
    store: EventStore | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Build a 7-day digest for `workspace_id` and optionally post it to Slack."""
    ev_store = store or get_event_store()
    summary = ev_store.get_window_summary(workspace_id, days=days, now=now)
    message = format_weekly_slack_digest(summary)

    if dry_run:
        return {
            "status": "dry_run",
            "delivered": False,
            "workspace_id": workspace_id,
            "summary": summary,
            "slack_text": message,
        }

    settings = get_settings()
    slack_url = settings.slack_webhook_url.strip()
    generic_url = settings.alert_webhook_url.strip()

    delivered = False
    channel = "none"
    if slack_url:
        try:
            delivered = _post_json(slack_url, {"text": message})
            channel = "slack"
        except Exception:
            delivered = False
            channel = "slack"
    elif generic_url:
        try:
            delivered = _post_json(
                generic_url,
                {
                    "service": "dhm-intelligence",
                    "event_type": "weekly_digest",
                    "workspace_id": workspace_id,
                    "summary": summary,
                    "text": message,
                },
            )
            channel = "webhook"
        except Exception:
            delivered = False
            channel = "webhook"

    return {
        "status": "sent" if delivered else ("not_configured" if channel == "none" else "failed"),
        "delivered": delivered,
        "channel": channel,
        "workspace_id": workspace_id,
        "summary": summary,
        "slack_text": message,
    }
