"""
Drop-in LiteLLM CustomLogger Guardrail Plugin for DHM Intelligence (v0.6.0).

Lets teams already using LiteLLM add DHM's local secret/Indian-PII redaction and
runaway agent velocity guard in 5 minutes — without replacing their existing gateway.

Usage:
    import litellm
    from plugins.litellm_guardrail import DHMGuardrail

    litellm.callbacks = [DHMGuardrail(max_calls_per_minute=30, action="mask")]
"""

from __future__ import annotations

import hashlib
import time
from collections import defaultdict, deque
from typing import Any

from app.secrets import scrub_payload


class DHMGuardrail:
    """Lightweight pre-call guardrail compatible with LiteLLM callbacks."""

    def __init__(
        self,
        max_calls_per_minute: int = 30,
        loop_repeat_limit: int = 4,
        action: str = "mask",
        custom_keywords: list[str] | None = None,
    ) -> None:
        if action not in ("mask", "block", "monitor"):
            raise ValueError("action must be 'mask', 'block', or 'monitor'")
        self.max_calls_per_minute = max_calls_per_minute
        self.loop_repeat_limit = loop_repeat_limit
        self.action = action
        self.custom_keywords = custom_keywords or []
        self._call_times: dict[str, deque[float]] = defaultdict(deque)
        self._recent_hashes: dict[str, deque[str]] = defaultdict(lambda: deque(maxlen=20))

    def _check_velocity_and_loop(self, scope: str, messages: Any) -> None:
        now = time.time()
        window = self._call_times[scope]
        while window and now - window[0] > 60.0:
            window.popleft()
        if len(window) >= self.max_calls_per_minute:
            raise RuntimeError(
                f"DHM Circuit Breaker: rate exceeded ({self.max_calls_per_minute}/min) for '{scope}'"
            )
        window.append(now)

        sig = hashlib.sha256(str(messages).encode("utf-8", errors="replace")).hexdigest()[:16]
        history = self._recent_hashes[scope]
        if history.count(sig) >= self.loop_repeat_limit:
            raise RuntimeError(
                f"DHM Circuit Breaker: repeated identical prompt loop detected for '{scope}'"
            )
        history.append(sig)

    def inspect(self, data: dict[str, Any], scope: str = "default") -> tuple[dict[str, Any], list[str]]:
        """Inspect and optionally redact a chat-completion request dict."""
        messages = data.get("messages", [])
        self._check_velocity_and_loop(scope, messages)

        scrubbed, findings = scrub_payload(messages, self.custom_keywords)
        if findings and self.action == "block":
            raise ValueError(f"DHM Privacy Shield blocked sensitive data: {', '.join(sorted(set(findings)))}")
        if findings and self.action == "mask":
            updated = dict(data)
            updated["messages"] = scrubbed
            return updated, findings
        return data, findings

    # LiteLLM async pre-call hook signature
    async def async_pre_call_hook(
        self,
        user_api_key_dict: Any,
        cache: Any,
        data: dict[str, Any],
        call_type: str,
    ) -> dict[str, Any]:
        scope = getattr(user_api_key_dict, "team_id", None) or getattr(user_api_key_dict, "user_id", None) or "default"
        updated, _findings = self.inspect(data, scope=str(scope))
        return updated
