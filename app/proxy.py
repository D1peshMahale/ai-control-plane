import hashlib
import json
from dataclasses import dataclass
from typing import AsyncIterator
import httpx
from fastapi import HTTPException
from fastapi.responses import StreamingResponse

from app.alerts import send_alert
from app.breaker import get_breaker
from app.history import get_event_store
from app.budget import count_tokens, estimate_cost, evaluate_budget, is_known_model
from app.cache import (
    add_spend,
    add_tokens,
    check_fail_mode_backend,
    check_runaway_loop,
    get_active_override,
    get_cached,
    get_enforcement_mode,
    get_spend,
    get_tokens,
    is_provider_open,
    is_workspace_paused,
    record_audit_event,
    record_compliance_event,
    record_provider_failure,
    record_provider_success,
    reserve_budget,
    reserve_hierarchical_budget,
    set_cached,
    settle_budget_reservation,
    settle_hierarchical_budget,
)
from app.config import get_settings
from app.database import get_workspace, log_request
from app.secrets import inspect_and_scrub_messages, sanitize_error_message


@dataclass
class ProviderTarget:
    provider: str
    upstream_model: str
    base_url: str
    api_key: str
    requested_model: str


def _infer_provider(model: str) -> tuple[str, str]:
    if "/" in model:
        prefix, rest = model.split("/", 1)
        p = prefix.lower().strip()
        if p in ("groq", "gemini", "openrouter", "openai", "ollama"):
            return p, rest.strip()

    lower = model.lower()
    if lower.startswith("gemini"):
        return "gemini", model
    if lower.startswith(("gpt-", "o1", "o3", "o4")):
        return "openai", model
    if lower.startswith("ollama:"):
        return "ollama", model.split(":", 1)[1]
    return "groq", model


def resolve_provider(model: str) -> ProviderTarget:
    settings = get_settings()
    provider, upstream_model = _infer_provider(model)

    if provider == "gemini":
        return ProviderTarget(
            provider="gemini",
            upstream_model=upstream_model,
            base_url=settings.gemini_base_url,
            api_key=settings.gemini_api_key,
            requested_model=model,
        )
    if provider == "openrouter":
        return ProviderTarget(
            provider="openrouter",
            upstream_model=upstream_model,
            base_url=settings.openrouter_base_url,
            api_key=settings.openrouter_api_key,
            requested_model=model,
        )
    if provider == "openai":
        return ProviderTarget(
            provider="openai",
            upstream_model=upstream_model,
            base_url=settings.openai_base_url,
            api_key=settings.openai_api_key,
            requested_model=model,
        )
    if provider == "ollama":
        return ProviderTarget(
            provider="ollama",
            upstream_model=upstream_model,
            base_url=settings.ollama_base_url,
            api_key="ollama",
            requested_model=model,
        )

    return ProviderTarget(
        provider="groq",
        upstream_model=upstream_model,
        base_url=settings.groq_base_url or settings.upstream_base_url,
        api_key=settings.groq_api_key or settings.upstream_api_key,
        requested_model=model,
    )


def list_configured_providers() -> list[dict]:
    settings = get_settings()
    return [
        {
            "provider": "groq",
            "configured": bool(settings.groq_api_key or settings.upstream_api_key),
            "breaker_open": is_provider_open("groq"),
            "base_url": settings.groq_base_url,
        },
        {
            "provider": "gemini",
            "configured": bool(settings.gemini_api_key),
            "breaker_open": is_provider_open("gemini"),
            "base_url": settings.gemini_base_url,
        },
        {
            "provider": "openrouter",
            "configured": bool(settings.openrouter_api_key),
            "breaker_open": is_provider_open("openrouter"),
            "base_url": settings.openrouter_base_url,
        },
        {
            "provider": "openai",
            "configured": bool(settings.openai_api_key),
            "breaker_open": is_provider_open("openai"),
            "base_url": settings.openai_base_url,
        },
        {
            "provider": "ollama",
            "configured": bool(settings.ollama_enabled),
            "breaker_open": is_provider_open("ollama"),
            "base_url": settings.ollama_base_url,
        },
    ]


def _build_candidate_targets(primary_model: str) -> list[ProviderTarget]:
    """Build ordered primary + fallback list, placing healthy providers ahead of open breakers."""
    settings = get_settings()
    seen: set[tuple[str, str]] = set()
    healthy: list[ProviderTarget] = []
    degraded: list[ProviderTarget] = []

    def _add(target: ProviderTarget) -> None:
        key = (target.provider, target.upstream_model)
        if key in seen:
            return
        seen.add(key)
        if is_provider_open(target.provider):
            degraded.append(target)
        else:
            healthy.append(target)

    _add(resolve_provider(primary_model))
    for fb_model in settings.get_fallback_chain():
        target = resolve_provider(fb_model)
        if target.provider == "ollama" and not settings.ollama_enabled:
            continue
        if target.provider != "ollama" and not target.api_key:
            continue
        _add(target)

    return healthy + degraded


def _extract_prompt_text(messages: list[dict]) -> str:
    parts: list[str] = []
    for m in messages:
        c = m.get("content")
        if isinstance(c, str):
            parts.append(c)
        elif isinstance(c, list):
            for p in c:
                if isinstance(p, dict) and isinstance(p.get("text"), str):
                    parts.append(p["text"])
                elif isinstance(p, str):
                    parts.append(p)
        if isinstance(m.get("tool_calls"), list):
            for tc in m["tool_calls"]:
                fn = tc.get("function") if isinstance(tc, dict) else None
                if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                    parts.append(fn["arguments"])
    return " ".join(parts)


async def _send_slack_alert(message: str) -> None:
    settings = get_settings()
    if not settings.slack_webhook_url:
        return
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            await client.post(settings.slack_webhook_url, json={"text": sanitize_error_message(message)})
    except Exception:
        pass


def _build_headers(api_key: str) -> dict[str, str]:
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    return headers


async def _stream_with_fallback(
    candidates: list[ProviderTarget],
    payload: dict,
    messages: list[dict],
    workspace_id: str,
    est_prompt_tokens: int,
    pii_count: int,
    auto_downgraded: bool,
    reserved_usd: float,
    unknown_model: bool,
    trace_id: str | None = None,
) -> StreamingResponse:
    settings = get_settings()
    last_error_status = 502
    attempt_errors: list[str] = []

    for idx, target in enumerate(candidates):
        fallback_used = idx > 0
        request_body = dict(payload)
        request_body["model"] = target.upstream_model
        request_body["messages"] = messages
        url = f"{target.base_url.rstrip('/')}/chat/completions"
        headers = _build_headers(target.api_key)

        client = httpx.AsyncClient(timeout=settings.upstream_timeout)
        try:
            stream_ctx = client.stream("POST", url, headers=headers, json=request_body)
            resp = await stream_ctx.__aenter__()
        except httpx.HTTPError as exc:
            await client.aclose()
            record_provider_failure(target.provider)
            last_error_status = 502
            attempt_errors.append(
                f"{target.provider}/{target.upstream_model}: network error ({sanitize_error_message(str(exc))})"
            )
            continue

        if resp.status_code in (404, 429) or resp.status_code >= 500:
            err_body = await resp.aread()
            await stream_ctx.__aexit__(None, None, None)
            await client.aclose()
            record_provider_failure(target.provider)
            last_error_status = resp.status_code
            attempt_errors.append(
                f"{target.provider}/{target.upstream_model} ({resp.status_code}): "
                f"{sanitize_error_message(err_body.decode(errors='ignore'))}"
            )
            continue

        if resp.status_code >= 400:
            err_body = await resp.aread()
            await stream_ctx.__aexit__(None, None, None)
            await client.aclose()
            if reserved_usd > 0:
                settle_budget_reservation(workspace_id, reserved_usd, 0.0)
            raise HTTPException(
                status_code=resp.status_code,
                detail=sanitize_error_message(err_body.decode(errors="ignore")),
            )

        record_provider_success(target.provider)

        async def event_generator() -> AsyncIterator[bytes]:
            collected_text_parts: list[str] = []
            usage_in = est_prompt_tokens
            usage_out = 0
            cached_tok = 0
            try:
                async for line in resp.aiter_lines():
                    if not line:
                        continue
                    yield (line + "\n\n").encode("utf-8")
                    if line.startswith("data: "):
                        chunk_str = line[6:].strip()
                        if chunk_str == "[DONE]":
                            continue
                        try:
                            chunk = json.loads(chunk_str)
                            if "usage" in chunk and chunk["usage"]:
                                usage_in = chunk["usage"].get("prompt_tokens", usage_in)
                                usage_out = chunk["usage"].get("completion_tokens", usage_out)
                                details = chunk["usage"].get("prompt_tokens_details") or {}
                                cached_tok = details.get("cached_tokens", 0)
                            for choice in chunk.get("choices", []):
                                delta = choice.get("delta") or {}
                                if isinstance(delta.get("content"), str):
                                    collected_text_parts.append(delta["content"])
                        except json.JSONDecodeError:
                            pass
            finally:
                await stream_ctx.__aexit__(None, None, None)
                await client.aclose()
                if usage_out == 0 and collected_text_parts:
                    usage_out = count_tokens("".join(collected_text_parts), target.requested_model)
                actual_cost = estimate_cost(target.requested_model, usage_in, usage_out, cached_tok)
                fast_cost = estimate_cost(settings.downgrade_model, usage_in, usage_out, cached_tok)
                avoidable_extra = round(max(0.0, actual_cost - fast_cost), 8) if usage_in <= 600 else 0.0
                if reserved_usd > 0:
                    settle_budget_reservation(workspace_id, reserved_usd, actual_cost)
                else:
                    add_spend(workspace_id, actual_cost)
                add_tokens(workspace_id, usage_in + usage_out)
                record_audit_event(
                    workspace_id,
                    avoidable_extra_spend_usd=avoidable_extra,
                    pii_count=pii_count,
                    auto_downgraded=auto_downgraded,
                    fallback_used=fallback_used,
                    spend_usd=actual_cost,
                    provider=target.provider,
                    model=target.requested_model,
                )
                log_request(
                    {
                        "trace_id": trace_id or "",
                        "workspace_id": workspace_id,
                        "model": target.requested_model,
                        "cached": False,
                        "prompt_tokens": usage_in,
                        "completion_tokens": usage_out,
                        "cost_usd": actual_cost,
                    }
                )

        return StreamingResponse(
            event_generator(),
            media_type="text/event-stream",
            headers={
                "X-Control-Plane-Trace-Id": trace_id or "",
                "X-Control-Plane-Provider": target.provider,
                "X-Control-Plane-Model": target.requested_model,
                "X-Control-Plane-Downgraded": str(auto_downgraded).lower(),
                "X-Control-Plane-Fallback": str(fallback_used).lower(),
                "X-Control-Plane-Unknown-Model": str(unknown_model).lower(),
            },
        )

    if reserved_usd > 0:
        settle_budget_reservation(workspace_id, reserved_usd, 0.0)
    raise HTTPException(
        status_code=last_error_status,
        detail=" | ".join(attempt_errors) if attempt_errors else "All configured AI providers failed",
    )


async def forward_chat_completion(
    payload: dict,
    workspace_id: str = "default",
    session_id: str | None = None,
    actor: str = "anonymous",
    daily_spend: float | None = None,
    monthly_spend: float | None = None,
    trace_id: str | None = None,
    customer_id: str | None = None,
    agent_id: str | None = None,
    customer_daily_budget_usd: float | None = None,
    customer_monthly_budget_usd: float | None = None,
    agent_daily_budget_usd: float | None = None,
):
    settings = get_settings()

    backend_ok, backend_reason = check_fail_mode_backend()
    if not backend_ok:
        raise HTTPException(status_code=503, detail=backend_reason)

    if is_workspace_paused(workspace_id):
        raise HTTPException(
            status_code=423,
            detail=f"Workspace '{workspace_id}' is paused by emergency kill switch",
        )

    mode = get_enforcement_mode()
    requested_model = payload.get("model") or settings.default_model
    unknown_model = not is_known_model(requested_model)
    raw_messages = payload.get("messages", [])
    is_streaming = bool(payload.get("stream", False))

    messages, pii_findings, uninspectable = inspect_and_scrub_messages(raw_messages, mode=mode)
    pii_count = len(pii_findings)

    if uninspectable and settings.block_uninspectable_content and mode == "enforce":
        record_compliance_event(
            workspace_id,
            actor=actor,
            data_types=uninspectable,
            action="blocked_uninspectable",
            model=requested_model,
            unknown_model=unknown_model,
            detail="Uninspectable media/file payload blocked",
            trace_id=trace_id,
        )
        raise HTTPException(
            status_code=400,
            detail=f"Blocked uninspectable content types: {', '.join(sorted(set(uninspectable)))}",
        )

    if pii_count > 0:
        if settings.pii_action.lower() == "block" and mode == "enforce":
            record_audit_event(workspace_id, pii_count=pii_count, model=requested_model)
            record_compliance_event(
                workspace_id,
                actor=actor,
                data_types=pii_findings,
                action="blocked_sensitive_data",
                model=requested_model,
                unknown_model=unknown_model,
                detail="Request blocked due to sensitive data policy",
                trace_id=trace_id,
            )
            raise HTTPException(
                status_code=400,
                detail=f"Request blocked: sensitive data detected ({', '.join(sorted(set(pii_findings)))})",
            )
        record_compliance_event(
            workspace_id,
            actor=actor,
            data_types=pii_findings,
            action="detected_only" if mode == "monitor" else "masked",
            model=requested_model,
            unknown_model=unknown_model,
            detail="Sensitive data processed",
            trace_id=trace_id,
        )

    # Always log unknown models even when PII findings are also present
    if unknown_model:
        record_compliance_event(
            workspace_id,
            actor=actor,
            data_types=[],
            action="unknown_model_flagged",
            model=requested_model,
            unknown_model=True,
            detail="Model not found in pricing config; fallback rates applied",
            trace_id=trace_id,
        )

    prompt_text = _extract_prompt_text(messages)
    est_prompt_tokens = count_tokens(prompt_text, requested_model)
    est_completion_tokens = payload.get("max_tokens") or 256
    est_total_tokens = est_prompt_tokens + est_completion_tokens
    est_cost = estimate_cost(requested_model, est_prompt_tokens, est_completion_tokens)

    # 3-layer Agent Circuit Breaker (session-scoped similarity+no-progress, tool loops, 10m spend velocity)
    breaker = get_breaker()
    breaker.mode = settings.breaker_mode
    breaker.window_seconds = settings.breaker_window_seconds
    breaker.similarity_threshold = settings.breaker_similarity_threshold
    breaker.repeat_limit = settings.breaker_repeat_limit
    breaker.max_calls_per_minute = settings.max_calls_per_minute
    breaker.spend_velocity_window_seconds = settings.breaker_spend_velocity_window_seconds
    breaker.max_session_spend_10m_usd = settings.breaker_max_session_spend_10m_usd

    breaker_decision = (
        breaker.evaluate(workspace_id, session_id, messages, est_cost_usd=est_cost)
        if settings.enable_loop_detection
        else None
    )
    if breaker_decision and breaker_decision.tripped:
        will_block = breaker_decision.should_block and mode == "enforce"
        record_audit_event(
            workspace_id,
            loop_blocked=will_block,
            loop_savings_usd=est_cost if will_block else 0.0,
            pii_count=pii_count,
        )
        get_event_store().record_event(
            workspace_id,
            event_type="loop_blocked" if will_block else "loop_alert",
            customer_id=customer_id or "",
            agent_id=agent_id or (session_id or ""),
            model=requested_model,
            trigger_code=breaker_decision.trigger,
            saved_usd=est_cost if will_block else 0.0,
            pii_count=pii_count,
        )
        record_compliance_event(
            workspace_id,
            actor=actor,
            data_types=[],
            action=f"breaker_{breaker_decision.trigger}_blocked" if will_block else f"breaker_{breaker_decision.trigger}_alert",
            model=requested_model,
            unknown_model=unknown_model,
            detail=breaker_decision.reason,
            trace_id=trace_id,
        )
        send_alert(
            event_type=f"breaker_{breaker_decision.trigger}",
            title=f"Agent circuit breaker {'blocked' if will_block else 'alert'} ({breaker_decision.trigger})",
            detail=breaker_decision.reason,
            workspace_id=workspace_id,
            severity=breaker_decision.severity,
            metadata={
                "trace_id": trace_id or "n/a",
                "session": session_id or "none",
                "blocked": will_block,
                "repetitions": breaker_decision.repetitions,
                "rolling_spend_usd": breaker_decision.rolling_spend_usd,
            },
        )
        if will_block:
            raise HTTPException(status_code=429, detail=breaker_decision.reason)

    # Legacy workspace-level hash fallback when no session_id is supplied
    if not session_id:
        msg_hash = hashlib.sha256(
            json.dumps(messages, sort_keys=True).encode()
        ).hexdigest()
        loop_detected, loop_reason = check_runaway_loop(
            workspace_id, msg_hash, session_id=None
        )
        if loop_detected:
            record_audit_event(
                workspace_id,
                loop_blocked=True,
                loop_savings_usd=est_cost,
                pii_count=pii_count,
            )
            record_compliance_event(
                workspace_id,
                actor=actor,
                data_types=[],
                action="loop_blocked" if mode == "enforce" else "loop_detected",
                model=requested_model,
                unknown_model=unknown_model,
                detail=loop_reason,
                trace_id=trace_id,
            )
            send_alert(
                event_type="loop_detected",
                title="Runaway agent loop detected",
                detail=loop_reason,
                workspace_id=workspace_id,
                severity="critical",
                metadata={"trace_id": trace_id or "n/a", "session": "none"},
            )
            if mode == "enforce":
                raise HTTPException(status_code=429, detail=loop_reason)

    # Cache check (keyed by requested model; only exact/non-degraded responses are stored under it)
    if not is_streaming:
        cached = get_cached(workspace_id, requested_model, messages)
        if cached is not None:
            record_audit_event(
                workspace_id,
                cached=True,
                cache_savings_usd=est_cost,
                pii_count=pii_count,
                model=requested_model,
            )
            log_request(
                {
                    "trace_id": trace_id or "",
                    "workspace_id": workspace_id,
                    "model": requested_model,
                    "cached": True,
                    "cost_usd": 0.0,
                }
            )
            return cached

    live_daily, live_monthly = get_spend(workspace_id)
    eff_daily = live_daily if daily_spend is None else daily_spend
    eff_monthly = live_monthly if monthly_spend is None else monthly_spend
    daily_tok, monthly_tok = get_tokens(workspace_id)

    workspace = get_workspace(workspace_id)
    budget_decision = evaluate_budget(
        eff_daily,
        eff_monthly,
        est_cost,
        workspace,
        daily_tokens=daily_tok,
        monthly_tokens=monthly_tok,
        estimated_tokens=est_total_tokens,
    )
    active_override = get_active_override(workspace_id)

    if not budget_decision["allowed"] and mode == "enforce":
        if active_override:
            record_compliance_event(
                workspace_id,
                actor=actor,
                data_types=[],
                action="override_used",
                model=requested_model,
                unknown_model=unknown_model,
                detail=f"Manager override by {active_override.get('manager_id')} bypassed budget block",
                trace_id=trace_id,
            )
        else:
            record_compliance_event(
                workspace_id,
                actor=actor,
                data_types=[],
                action="budget_blocked",
                model=requested_model,
                unknown_model=unknown_model,
                detail=budget_decision["reason"],
                trace_id=trace_id,
            )
            get_event_store().record_event(
                workspace_id,
                event_type="budget_blocked",
                customer_id=customer_id or "",
                agent_id=agent_id or (session_id or ""),
                model=requested_model,
                trigger_code="budget_cap",
            )
            send_alert(
                event_type="budget_blocked",
                title="Workspace budget cap reached",
                detail=budget_decision["reason"],
                workspace_id=workspace_id,
                severity="critical",
                metadata={"trace_id": trace_id or "n/a", "model": requested_model},
            )
            raise HTTPException(status_code=402, detail=budget_decision["reason"])

    active_model = requested_model
    auto_downgraded = False
    if budget_decision["should_downgrade"] and settings.downgrade_model:
        if mode == "enforce" and requested_model != settings.downgrade_model:
            active_model = settings.downgrade_model
            auto_downgraded = True
            est_cost = estimate_cost(active_model, est_prompt_tokens, est_completion_tokens)
            send_alert(
                event_type="budget_auto_downgrade",
                title="Budget threshold reached — model auto-downgraded",
                detail=f"Auto-downgraded from {requested_model} to {active_model} at {int(settings.auto_downgrade_threshold * 100)}% budget",
                workspace_id=workspace_id,
                severity="warning",
                metadata={"trace_id": trace_id or "n/a", "from_model": requested_model, "to_model": active_model},
            )

    budget_scopes: list[tuple[str, str, float, float]] = [
        (
            workspace_id,
            f"Workspace '{workspace_id}'",
            budget_decision["daily_limit"],
            budget_decision["monthly_limit"],
        )
    ]
    if customer_id:
        budget_scopes.append(
            (
                f"{workspace_id}::cust::{customer_id}",
                f"Customer '{customer_id}'",
                float(customer_daily_budget_usd or 0.0),
                float(customer_monthly_budget_usd or 0.0),
            )
        )
    if agent_id and agent_daily_budget_usd:
        budget_scopes.append(
            (
                f"{workspace_id}::cust::{customer_id or 'default'}::agent::{agent_id}",
                f"Agent '{agent_id}'",
                float(agent_daily_budget_usd),
                0.0,
            )
        )
    scope_ids = [s[0] for s in budget_scopes]

    reserved_usd = 0.0
    if mode == "enforce" and not active_override and daily_spend is None and monthly_spend is None:
        reserved_ok, reserve_reason = reserve_hierarchical_budget(budget_scopes, est_cost)
        if not reserved_ok:
            raise HTTPException(status_code=402, detail=reserve_reason)
        reserved_usd = est_cost

    candidates = _build_candidate_targets(active_model)

    if is_streaming:
        return await _stream_with_fallback(
            candidates=candidates,
            payload=payload,
            messages=messages,
            workspace_id=workspace_id,
            est_prompt_tokens=est_prompt_tokens,
            pii_count=pii_count,
            auto_downgraded=auto_downgraded,
            reserved_usd=reserved_usd,
            unknown_model=unknown_model,
            trace_id=trace_id,
        )

    last_error_status = 502
    attempt_errors: list[str] = []

    for idx, target in enumerate(candidates):
        fallback_used = idx > 0
        request_body = dict(payload)
        request_body["model"] = target.upstream_model
        request_body["messages"] = messages

        url = f"{target.base_url.rstrip('/')}/chat/completions"
        headers = _build_headers(target.api_key)
        try:
            async with httpx.AsyncClient(timeout=settings.upstream_timeout) as client:
                resp = await client.post(url, headers=headers, json=request_body)
        except httpx.HTTPError as exc:
            record_provider_failure(target.provider)
            last_error_status = 502
            attempt_errors.append(
                f"{target.provider}/{target.upstream_model}: network error ({sanitize_error_message(str(exc))})"
            )
            continue

        if resp.status_code in (404, 429) or resp.status_code >= 500:
            record_provider_failure(target.provider)
            last_error_status = resp.status_code
            attempt_errors.append(
                f"{target.provider}/{target.upstream_model} ({resp.status_code}): "
                f"{sanitize_error_message(resp.text[:200])}"
            )
            continue

        if resp.status_code >= 400:
            if reserved_usd > 0:
                settle_hierarchical_budget(scope_ids, reserved_usd, 0.0)
            raise HTTPException(
                status_code=resp.status_code,
                detail=sanitize_error_message(resp.text),
            )

        record_provider_success(target.provider)
        data = resp.json()
        usage = data.get("usage") or {}
        in_tok = usage.get("prompt_tokens", est_prompt_tokens)
        out_tok = usage.get("completion_tokens", est_completion_tokens)
        prompt_details = usage.get("prompt_tokens_details") or {}
        cached_tok = prompt_details.get("cached_tokens", 0)
        actual_cost = estimate_cost(target.requested_model, in_tok, out_tok, cached_tok)
        fast_cost = estimate_cost(settings.downgrade_model, in_tok, out_tok, cached_tok)
        avoidable_extra = round(max(0.0, actual_cost - fast_cost), 8) if in_tok <= 600 else 0.0

        if reserved_usd > 0:
            settle_hierarchical_budget(scope_ids, reserved_usd, actual_cost)
        else:
            for sid in scope_ids:
                add_spend(sid, actual_cost)
        add_tokens(workspace_id, in_tok + out_tok)

        # Feed actual spend + assistant output back into 3-layer breaker for velocity & stagnation checks
        if session_id:
            first_choice = (data.get("choices") or [{}])[0]
            resp_msg = first_choice.get("message") or {}
            resp_text = resp_msg.get("content") if isinstance(resp_msg.get("content"), str) else ""
            breaker.record_outcome(
                workspace_id,
                session_id,
                actual_cost_usd=actual_cost,
                response_text=resp_text,
            )

        # Avoid poisoning higher-tier cache keys when downgraded or served via fallback
        if not auto_downgraded:
            set_cached(workspace_id, target.requested_model, messages, data)

        record_audit_event(
            workspace_id,
            avoidable_extra_spend_usd=avoidable_extra,
            pii_count=pii_count,
            auto_downgraded=auto_downgraded,
            fallback_used=fallback_used,
            spend_usd=actual_cost,
            provider=target.provider,
            model=target.requested_model,
        )
        get_event_store().record_event(
            workspace_id,
            event_type="request",
            customer_id=customer_id or "",
            agent_id=agent_id or (session_id or ""),
            model=target.requested_model,
            cost_usd=actual_cost,
            pii_count=pii_count,
        )
        log_request(
            {
                "trace_id": trace_id or "",
                "workspace_id": workspace_id,
                "model": target.requested_model,
                "cached": False,
                "prompt_tokens": in_tok,
                "completion_tokens": out_tok,
                "cost_usd": actual_cost,
            }
        )

        data.setdefault("control_plane", {})
        data["control_plane"].update(
            {
                "trace_id": trace_id or "",
                "provider": target.provider,
                "model_used": target.requested_model,
                "unknown_model": unknown_model,
                "auto_downgraded": auto_downgraded,
                "fallback_used": fallback_used,
                "override_used": bool(active_override),
                "pii_findings": pii_findings,
                "cost_usd": actual_cost,
                "customer_id": customer_id or "",
                "agent_id": agent_id or "",
            }
        )
        return data

    if reserved_usd > 0:
        settle_budget_reservation(workspace_id, reserved_usd, 0.0)
    raise HTTPException(
        status_code=last_error_status,
        detail=" | ".join(attempt_errors) if attempt_errors else "All configured AI providers failed",
    )
