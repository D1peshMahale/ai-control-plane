"""
Non-blocking webhook alerts for DHM Intelligence AI Control Plane (v0.6.0).

Supports Slack, Discord, and generic JSON webhooks using Python's stdlib only
(zero extra dependencies, runs in a background daemon thread so LLM latency is untouched).
"""

from __future__ import annotations

import json
import threading
import time
import urllib.request
from typing import Any

from app.config import get_settings

# Simple in-process cooldown so a burst of failures does not flood Slack/Discord
_LAST_SENT: dict[str, float] = {}
_LOCK = threading.Lock()


def _post_json(url: str, payload: dict[str, Any], timeout: int = 5) -> bool:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "User-Agent": "DHM-ControlPlane/0.6.0"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return 200 <= resp.status < 300


def _dispatch(event_type: str, title: str, detail: str, workspace_id: str, severity: str) -> None:
    settings = get_settings()
    emoji = {"critical": "🚨", "warning": "⚠️", "info": "ℹ️"}.get(severity, "🔔")
    text = f"{emoji} *[DHM Control Plane]* {title}\n• Workspace: `{workspace_id}`\n• Event: `{event_type}`\n• Detail: {detail}"

    if settings.slack_webhook_url.strip():
        try:
            _post_json(settings.slack_webhook_url.strip(), {"text": text})
        except Exception:
            pass

    if settings.discord_webhook_url.strip():
        try:
            _post_json(settings.discord_webhook_url.strip(), {"content": text})
        except Exception:
            pass

    if settings.alert_webhook_url.strip():
        try:
            _post_json(
                settings.alert_webhook_url.strip(),
                {
                    "service": "dhm-intelligence",
                    "event_type": event_type,
                    "severity": severity,
                    "workspace_id": workspace_id,
                    "title": title,
                    "detail": detail,
                },
            )
        except Exception:
            pass


def alerts_configured() -> dict[str, bool]:
    settings = get_settings()
    return {
        "slack": bool(settings.slack_webhook_url.strip()),
        "discord": bool(settings.discord_webhook_url.strip()),
        "webhook": bool(settings.alert_webhook_url.strip()),
    }


def send_alert(
    event_type: str,
    title: str,
    detail: str,
    workspace_id: str = "default",
    severity: str = "warning",
    cooldown_seconds: int = 60,
    async_send: bool = True,
) -> bool:
    """
    Send a rate-limited alert to configured Slack/Discord/generic webhooks.
    Returns True if dispatched, False if no webhooks are configured or skipped by cooldown.
    """
    configured = alerts_configured()
    if not any(configured.values()):
        return False

    key = f"{workspace_id}:{event_type}"
    now = time.time()
    if cooldown_seconds > 0:
        with _LOCK:
            last = _LAST_SENT.get(key, 0.0)
            if now - last < cooldown_seconds:
                return False
            _LAST_SENT[key] = now

    if async_send:
        threading.Thread(
            target=_dispatch,
            args=(event_type, title, detail, workspace_id, severity),
            daemon=True,
        ).start()
    else:
        _dispatch(event_type, title, detail, workspace_id, severity)
    return True
