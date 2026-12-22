import hashlib
import json
from dataclasses import dataclass
from typing import AsyncIterator
import httpx
from fastapi import HTTPException
from fastapi.responses import StreamingResponse

from app.budget import count_tokens, estimate_cost, evaluate_budget
from app.cache import (
    add_spend,
    check_runaway_loop,
    get_cached,
    get_enforcement_mode,
    get_spend,
    is_workspace_paused,
    record_audit_event,
    set_cached,
)
from app.config import get_settings
from app.database import get_workspace, log_request
from app.secrets import inspect_and_scrub


@dataclass
class ProviderTarget:
    provider: str
    base_url: str
    api_key: str
    upstream_model: str
    requested_model: str


def _infer_provider(model: str) -> tuple[str, str]:
    """Return (provider_name, bare_model_name)."""
    if "/" in model:
        prefix, bare = model.split("/", 1)
        return prefix.lower(), bare
    lower = model.lower()
    if lower.startswith("gemini"):
        return "gemini", model
    if lower.startswith("gpt-") or lower.startswith("o1") or lower.startswith("o3"):
        return "openai", model
    if lower.startswith("llama") or lower.startswith("mixtral") or lower.startswith("gemma"):
        return "groq", model
    return "legacy", model


def resolve_provider(model: str) -> ProviderTarget:
    """Resolve a requested model into its OpenAI-compatible provider endpoint and API key."""
    settings = get_settings()
    provider, bare_model = _infer_provider(model)

    if provider == "groq":
        return ProviderTarget(
            provider="groq",
            base_url=settings.groq_base_url,
            api_key=settings.groq_api_key or settings.upstream_api_key,
            upstream_model=bare_model,
            requested_model=model,
        )
    if provider == "gemini":
        return ProviderTarget(
            provider="gemini",
            base_url=settings.gemini_base_url,
            api_key=settings.gemini_api_key,
            upstream_model=bare_model,
            requested_model=model,
        )
    if provider == "openrouter":
        return ProviderTarget(
            provider="openrouter",
            base_url=settings.openrouter_base_url,
            api_key=settings.openrouter_api_key,
            upstream_model=bare_model,
            requested_model=model,
        )
    if provider == "openai":
        return ProviderTarget(
            provider="openai",
            base_url=settings.openai_base_url,
            api_key=settings.openai_api_key,
            upstream_model=bare_model,
            requested_model=model,
        )
    if provider == "ollama":
        return ProviderTarget(
            provider="ollama",
            base_url=settings.ollama_base_url,
            api_key="ollama",
            upstream_model=bare_model,
            requested_model=model,
        )

    return ProviderTarget(
        provider="legacy",
        base_url=settings.upstream_base_url,
        api_key=settings.upstream_api_key or settings.groq_api_key,
        upstream_model=bare_model,
        requested_model=model,
    )


def list_configured_providers() -> list[dict]:
    settings = get_settings()
    return [
        {
            "provider": "groq",
            "configured": bool(settings.groq_api_key or settings.upstream_api_key),
            "base_url": settings.groq_base_url,
            "tier": "Fast & Free Default",
        },
        {
            "provider": "gemini",
            "configured": bool(settings.gemini_api_key),
            "base_url": settings.gemini_base_url,
            "tier": "Multimodal & Fallback",
        },
        {
            "provider": "openrouter",
            "configured": bool(settings.openrouter_api_key),
            "base_url": settings.openrouter_base_url,
            "tier": "Multi-Model Aggregator",
        },
        {
            "provider": "openai",
            "configured": bool(settings.openai_api_key),
            "base_url": settings.openai_base_url,
            "tier": "Frontier BYOK",
        },
        {
            "provider": "ollama",
            "configured": bool(settings.ollama_enabled),
            "base_url": settings.ollama_base_url,
            "tier": "Local Offline (₹0)",
        },
    ]


def _build_candidate_targets(primary_model: str) -> list[ProviderTarget]:
    """Build ordered list of primary + fallback provider targets without duplicates."""
    settings = get_settings()
    seen: set[tuple[str, str]] = set()
    targets: list[ProviderTarget] = []

    primary = resolve_provider(primary_model)
    targets.append(primary)
    seen.add((primary.provider, primary.upstream_model))

    for fb_model in settings.get_fallback_chain():
        target = resolve_provider(fb_model)
        key = (target.provider, target.upstream_model)
        if key in seen:
            continue
        # Only include fallback providers that actually have credentials (or ollama enabled)
        if target.provider == "ollama" and not settings.ollama_enabled:
            continue
        if target.provider != "ollama" and not target.api_key:
            continue
        targets.append(target)
        seen.add(key)

    return targets


def _scrub_messages(messages: list[dict], mode: str) -> tuple[list[dict], list[str]]:
    cleaned: list[dict] = []
    all_findings: list[str] = []
    for msg in messages:
        item = dict(msg)
        if isinstance(item.get("content"), str):
            scrubbed, findings = inspect_and_scrub(item["content"], mode=mode)
            item["content"] = scrubbed
            all_findings.extend(findings)
        cleaned.append(item)
    return cleaned, all_findings


async def _send_slack_alert(message: str) -> None:
    settings = get_settings()
    if not settings.slack_webhook_url:
        return
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            await client.post(settings.slack_webhook_url, json={"text": message})
    except Exception:
        pass


def _build_headers(api_key: str) -> dict[str, str]:
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    return headers


async def _stream_completion(
    target: ProviderTarget,
    request_body: dict,
    workspace_id: str,
    est_prompt_tokens: int,
    pii_count: int,
    auto_downgraded: bool,
    fallback_used: bool,
) -> StreamingResponse:
    settings = get_settings()
    url = f"{target.base_url.rstrip('/')}/chat/completions"
    headers = _build_headers(target.api_key)

    async def event_generator() -> AsyncIterator[bytes]:
        collected_text_parts: list[str] = []
        usage_in = est_prompt_tokens
        usage_out = 0
        cached_tok = 0

        async with httpx.AsyncClient(timeout=settings.upstream_timeout) as client:
            async with client.stream("POST", url, headers=headers, json=request_body) as resp:
                if resp.status_code >= 400:
                    err_body = await resp.aread()
                    raise HTTPException(
                        status_code=resp.status_code,
                        detail=err_body.decode(errors="ignore"),
                    )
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

        if usage_out == 0 and collected_text_parts:
            usage_out = count_tokens("".join(collected_text_parts), target.requested_model)

        actual_cost = estimate_cost(target.requested_model, usage_in, usage_out, cached_tok)
        fast_cost = estimate_cost(settings.downgrade_model, usage_in, usage_out, cached_tok)
        avoidable_extra = round(max(0.0, actual_cost - fast_cost), 8) if usage_in <= 600 else 0.0
        add_spend(workspace_id, actual_cost)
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
            "X-Control-Plane-Provider": target.provider,
            "X-Control-Plane-Model": target.requested_model,
            "X-Control-Plane-Downgraded": str(auto_downgraded).lower(),
        },
    )


async def forward_chat_completion(
    payload: dict,
    workspace_id: str = "default",
    session_id: str | None = None,
    daily_spend: float | None = None,
    monthly_spend: float | None = None,
):
    settings = get_settings()
    if is_workspace_paused(workspace_id):
        raise HTTPException(
            status_code=423,
            detail=f"Workspace '{workspace_id}' is paused by emergency kill switch",
        )
    mode = get_enforcement_mode()
    requested_model = payload.get("model") or settings.default_model
    raw_messages = payload.get("messages", [])
    is_streaming = bool(payload.get("stream", False))

    # 1. Secret & PII inspection / redaction
    messages, pii_findings = _scrub_messages(raw_messages, mode=mode)
    pii_count = len(pii_findings)

    # Pre-calculate estimated call cost for loop savings & budget checks
    prompt_text = " ".join(
        m.get("content", "") for m in messages if isinstance(m.get("content"), str)
    )
    est_prompt_tokens = count_tokens(prompt_text, requested_model)
    est_completion_tokens = payload.get("max_tokens") or 256
    est_cost = estimate_cost(requested_model, est_prompt_tokens, est_completion_tokens)

    # 2. Agent runaway loop circuit breaker (velocity + repeated pattern)
    msg_hash = hashlib.sha256(
        json.dumps(messages, sort_keys=True).encode()
    ).hexdigest()
    loop_detected, loop_reason = check_runaway_loop(
        workspace_id, msg_hash, session_id=session_id
    )
    if loop_detected:
        record_audit_event(
            workspace_id,
            loop_blocked=True,
            loop_savings_usd=est_cost,
            pii_count=pii_count,
        )
        await _send_slack_alert(
            f"[DHM Intelligence] Loop detected in workspace `{workspace_id}` (session: `{session_id or 'none'}`): {loop_reason}"
        )
        if mode == "enforce":
            raise HTTPException(status_code=429, detail=loop_reason)

    # 3. Cache check (non-streaming)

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
                    "workspace_id": workspace_id,
                    "model": requested_model,
                    "cached": True,
                    "cost_usd": 0.0,
                }
            )
            return cached

    # 4. Live budget check + 80% Graceful Auto-Downgrade
    live_daily, live_monthly = get_spend(workspace_id)
    eff_daily = live_daily if daily_spend is None else daily_spend
    eff_monthly = live_monthly if monthly_spend is None else monthly_spend

    workspace = get_workspace(workspace_id)
    budget_decision = evaluate_budget(eff_daily, eff_monthly, est_cost, workspace)
    if not budget_decision["allowed"] and mode == "enforce":
        await _send_slack_alert(
            f"[DHM Intelligence] Budget blocked workspace `{workspace_id}`: {budget_decision['reason']}"
        )
        raise HTTPException(status_code=402, detail=budget_decision["reason"])

    active_model = requested_model
    auto_downgraded = False
    if budget_decision["should_downgrade"] and settings.downgrade_model:
        if mode == "enforce" and requested_model != settings.downgrade_model:
            active_model = settings.downgrade_model
            auto_downgraded = True
            await _send_slack_alert(
                f"[DHM Intelligence] Workspace `{workspace_id}` hit {int(settings.auto_downgrade_threshold * 100)}% budget — auto-downgraded `{requested_model}` -> `{active_model}`."
            )

    # 5. Multi-provider execution with automatic fallback on 429 / 5xx / network errors
    candidates = _build_candidate_targets(active_model)
    last_error_status = 502
    attempt_errors: list[str] = []

    for idx, target in enumerate(candidates):
        fallback_used = idx > 0
        request_body = dict(payload)
        request_body["model"] = target.upstream_model
        request_body["messages"] = messages

        if is_streaming:
            return await _stream_completion(
                target=target,
                request_body=request_body,
                workspace_id=workspace_id,
                est_prompt_tokens=est_prompt_tokens,
                pii_count=pii_count,
                auto_downgraded=auto_downgraded,
                fallback_used=fallback_used,
            )

        url = f"{target.base_url.rstrip('/')}/chat/completions"
        headers = _build_headers(target.api_key)
        try:
            async with httpx.AsyncClient(timeout=settings.upstream_timeout) as client:
                resp = await client.post(url, headers=headers, json=request_body)
        except httpx.HTTPError as exc:
            last_error_status = 502
            attempt_errors.append(f"{target.provider}/{target.upstream_model}: network error ({exc})")
            continue

        # Retry next provider in fallback chain on model_not_found (404), rate-limit (429), or server errors (5xx)
        if resp.status_code in (404, 429) or resp.status_code >= 500:
            last_error_status = resp.status_code
            attempt_errors.append(f"{target.provider}/{target.upstream_model} ({resp.status_code}): {resp.text[:200]}")
            continue

        if resp.status_code >= 400:
            raise HTTPException(status_code=resp.status_code, detail=resp.text)

        data = resp.json()
        usage = data.get("usage") or {}
        in_tok = usage.get("prompt_tokens", est_prompt_tokens)
        out_tok = usage.get("completion_tokens", est_completion_tokens)
        prompt_details = usage.get("prompt_tokens_details") or {}
        cached_tok = prompt_details.get("cached_tokens", 0)
        actual_cost = estimate_cost(target.requested_model, in_tok, out_tok, cached_tok)
        fast_cost = estimate_cost(settings.downgrade_model, in_tok, out_tok, cached_tok)
        avoidable_extra = round(max(0.0, actual_cost - fast_cost), 8) if in_tok <= 600 else 0.0

        add_spend(workspace_id, actual_cost)
        set_cached(workspace_id, requested_model, messages, data)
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
                "workspace_id": workspace_id,
                "model": target.requested_model,
                "cached": False,
                "prompt_tokens": in_tok,
                "completion_tokens": out_tok,
                "cost_usd": actual_cost,
            }
        )

        # Attach non-breaking control-plane metadata for debugging/observability
        data.setdefault("control_plane", {})
        data["control_plane"].update(
            {
                "provider": target.provider,
                "model_used": target.requested_model,
                "auto_downgraded": auto_downgraded,
                "fallback_used": fallback_used,
                "pii_findings": pii_findings,
                "cost_usd": actual_cost,
            }
        )
        return data

    raise HTTPException(
        status_code=last_error_status,
        detail=" | ".join(attempt_errors) if attempt_errors else "All configured AI providers failed",
    )
