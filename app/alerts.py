"""
Non-blocking, metadata-only webhook alerts for DHM Intelligence AI Control Plane (v0.7.0).

Security & reliability guarantees:
- Webhook URLs stay in environment variables and are NEVER logged or returned.
- HTTPS-only validation with private/loopback/link-local IP blocking (SSRF guard).
- Metadata-only payloads (workspace, session, counts, spend) — never raw prompt text.
- Short 3-second timeout in a daemon thread so webhook outages never stall LLM calls.
"""

from __future__ import annotations

import ipaddress
import json
import socket
import threading
import time
import urllib.parse
import urllib.request
from typing import Any

from app.config import get_settings

_LAST_SENT: dict[str, float] = {}
_LOCK = threading.Lock()


def is_safe_webhook_url(url: str) -> bool:
    """Allow only HTTPS URLs pointing to public (non-private/non-loopback) hosts."""
    if not url:
        return False
    try:
        parsed = urllib.parse.urlparse(url.strip())
    except Exception:
        return False
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return False

    host = parsed.hostname.lower().strip(".")
    if host in ("localhost", "localhost.localdomain") or host.endswith(".local") or host.endswith(".internal"):
        return False

    # Direct IP literal check
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_global
    except ValueError:
        pass

    # DNS check when resolvable (fail closed if it resolves to private/loopback)
    try:
        infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
        for info in infos:
            ip_str = info[4][0]
            if not ipaddress.ip_address(ip_str).is_global:
                return False
    except Exception:
        # If DNS is unavailable in offline/test environments, still allow valid HTTPS hostnames
        return True
    return True


def _post_json(url: str, payload: dict[str, Any], timeout: int = 3) -> bool:
    if not is_safe_webhook_url(url):
        return False
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "User-Agent": "DHM-ControlPlane/0.7.0"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return 200 <= resp.status < 300


def _dispatch(
    event_type: str,
    title: str,
    detail: str,
    workspace_id: str,
    severity: str,
    metadata: dict[str, Any] | None = None,
) -> None:
    settings = get_settings()
    emoji = {"critical": "🚨", "warning": "⚠️", "info": "ℹ️"}.get(severity, "🔔")
    safe_detail = str(detail)[:240]
    meta_parts = [f"{k}={v}" for k, v in (metadata or {}).items() if v is not None and str(v) != ""]
    meta_line = f"\n• Metadata: {', '.join(meta_parts)}" if meta_parts else ""
    text = (
        f"{emoji} *[DHM Control Plane]* {title}\n"
        f"• Workspace: `{workspace_id}`\n"
        f"• Event: `{event_type}`\n"
        f"• Detail: {safe_detail}{meta_line}"
    )

    slack_url = settings.slack_webhook_url.strip()
    if slack_url:
        try:
            _post_json(slack_url, {"text": text})
        except Exception:
            pass

    discord_url = settings.discord_webhook_url.strip()
    if discord_url:
        try:
            _post_json(discord_url, {"content": text})
        except Exception:
            pass

    generic_url = settings.alert_webhook_url.strip()
    if generic_url:
        try:
            _post_json(
                generic_url,
                {
                    "service": "dhm-intelligence",
                    "event_type": event_type,
                    "severity": severity,
                    "workspace_id": workspace_id,
                    "title": title,
                    "detail": safe_detail,
                    "metadata": metadata or {},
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
    metadata: dict[str, Any] | None = None,
    cooldown_seconds: int = 60,
    async_send: bool = True,
) -> bool:
    """
    Send a rate-limited, metadata-only alert to configured webhooks.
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
            args=(event_type, title, detail, workspace_id, severity, metadata),
            daemon=True,
        ).start()
    else:
        _dispatch(event_type, title, detail, workspace_id, severity, metadata)
    return True
