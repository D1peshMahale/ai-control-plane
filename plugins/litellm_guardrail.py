"""
Drop-in LiteLLM Guardrail Plugin for DHM Intelligence (v0.7.0).

Small, readable, zero-extra-dependency add-on that brings DHM's 3-layer Agent
Circuit Breaker (similarity + no-progress, tool-call loops, 10m spend velocity)
and local secret/DPDP PII shield to teams already running LiteLLM.

Tested LiteLLM compatibility range: litellm>=1.40.0,<2.0.0

Usage:
    import litellm
    from plugins.litellm_guardrail import DHMGuardrail

    litellm.callbacks = [
        DHMGuardrail(
            breaker_mode="alert_only",  # switch to "block" after verifying baseline
            max_session_spend_10m_usd=2.0,
            pii_action="mask",
        )
    ]
"""

from __future__ import annotations

from typing import Any

from app.alerts import send_alert
from app.breaker import AgentCircuitBreaker, BreakerDecision
from app.secrets import inspect_and_scrub_messages

SUPPORTED_LITELLM_RANGE = "litellm>=1.40.0,<2.0.0"


class DHMGuardrail:
    """Lightweight pre/post-call guardrail compatible with LiteLLM callbacks."""

    def __init__(
        self,
        *,
        breaker_mode: str = "alert_only",
        max_calls_per_minute: int = 30,
        repeat_limit: int = 3,
        max_session_spend_10m_usd: float = 2.0,
        pii_action: str = "mask",
    ) -> None:
        if pii_action not in ("mask", "block", "monitor"):
            raise ValueError("pii_action must be 'mask', 'block', or 'monitor'")
        if breaker_mode not in ("alert_only", "block"):
            raise ValueError("breaker_mode must be 'alert_only' or 'block'")
        self.pii_action = pii_action
        self.breaker = AgentCircuitBreaker(
            mode=breaker_mode,
            max_calls_per_minute=max_calls_per_minute,
            repeat_limit=repeat_limit,
            max_session_spend_10m_usd=max_session_spend_10m_usd,
        )

    def inspect(
        self,
        data: dict[str, Any],
        *,
        workspace_id: str = "default",
        session_id: str = "default",
        est_cost_usd: float = 0.0,
    ) -> tuple[dict[str, Any], list[str], BreakerDecision]:
        """Run 3-layer circuit breaker + local secret/PII shield on a request payload."""
        messages = data.get("messages", [])
        decision = self.breaker.evaluate(
            workspace_id,
            session_id,
            messages,
            est_cost_usd=est_cost_usd,
        )
        if decision.tripped:
            send_alert(
                event_type=f"breaker_{decision.trigger}",
                title=f"Agent circuit breaker triggered ({decision.trigger})",
                detail=decision.reason,
                workspace_id=workspace_id,
                severity=decision.severity,
                metadata={
                    "session": session_id,
                    "blocked": decision.should_block,
                    "repetitions": decision.repetitions,
                    "rolling_spend_usd": decision.rolling_spend_usd,
                },
            )
            if decision.should_block:
                raise RuntimeError(f"DHM Circuit Breaker: {decision.reason}")

        scrub_mode = "monitor" if self.pii_action == "monitor" else "redact"
        scrubbed, findings, _ = inspect_and_scrub_messages(messages, mode=scrub_mode)
        if findings and self.pii_action == "block":
            raise ValueError(
                f"DHM Privacy Shield blocked sensitive data: {', '.join(sorted(set(findings)))}"
            )
        if findings and self.pii_action == "mask":
            updated = dict(data)
            updated["messages"] = scrubbed
            return updated, findings, decision
        return data, findings, decision

    def record_response(
        self,
        *,
        workspace_id: str = "default",
        session_id: str = "default",
        actual_cost_usd: float = 0.0,
        response_text: str = "",
        tool_error: bool = False,
    ) -> None:
        """Feed post-call spend and output back into the breaker for velocity & stagnation checks."""
        self.breaker.record_outcome(
            workspace_id,
            session_id,
            actual_cost_usd=actual_cost_usd,
            response_text=response_text,
            tool_error=tool_error,
        )

    # LiteLLM async pre-call hook signature
    async def async_pre_call_hook(
        self,
        user_api_key_dict: Any,
        cache: Any,
        data: dict[str, Any],
        call_type: str,
    ) -> dict[str, Any]:
        ws = getattr(user_api_key_dict, "team_id", None) or "default"
        sess = getattr(user_api_key_dict, "user_id", None) or str(ws)
        updated, _findings, _decision = self.inspect(
            data,
            workspace_id=str(ws),
            session_id=str(sess),
        )
        return updated
