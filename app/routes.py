import csv
import hmac
import io
from typing import Any
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field

from app.agent import run_finops_audit_agent
from app.cache import (
    VALID_ENFORCEMENT_MODES,
    check_rate_limit,
    get_active_override,
    get_compliance_events,
    get_enforcement_mode,
    get_waste_audit_summary,
    set_enforcement_mode,
    set_manager_override,
    set_workspace_paused,
)
from app.config import get_settings
from app.database import get_workspace, upsert_workspace
from app.keys import (
    AuthContext,
    KeyStoreUnavailableError,
    UNIFORM_AUTH_ERROR,
    check_failed_auth_rate_limit,
    get_key_store,
    record_failed_auth_attempt,
)
from app.proxy import forward_chat_completion, list_configured_providers


def require_admin(
    x_admin_token: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
) -> None:
    """
    Protect all /admin/* routes when ADMIN_TOKEN is configured.
    FAIL-CLOSED in production: rejects all /admin/* calls if ADMIN_TOKEN is unset.
    """
    settings = get_settings()
    expected = settings.admin_token.strip()
    if not expected:
        if settings.is_production():
            raise HTTPException(
                status_code=503,
                detail="ADMIN_TOKEN must be configured when APP_ENV=production",
            )
        return

    provided = x_admin_token
    if not provided and authorization and authorization.lower().startswith("bearer "):
        provided = authorization[7:].strip()

    if not provided or not hmac.compare_digest(provided, expected):
        raise HTTPException(status_code=401, detail="Admin authentication required")


def resolve_auth_context(
    authorization: str | None,
    x_api_key: str | None,
    x_workspace_id: str | None,
    x_agent_id: str | None = None,
    client_ip: str = "unknown",
) -> AuthContext:
    """
    Resolve caller identity from dynamic persistent keys (preferred) or legacy WORKSPACE_API_KEYS.
    - Enforces sliding-window failed-attempt limits per IP and per key prefix.
    - Returns the exact same 401 message whether a key is missing, unknown, expired, or revoked.
    - Fails closed (503) if the key DB is unreachable (unless KEY_STORE_FAIL_MODE=open).
    """
    settings = get_settings()
    provided_key = x_api_key
    if not provided_key and authorization and authorization.lower().startswith("bearer "):
        provided_key = authorization[7:].strip()

    ok_fail_limit, fail_reason = check_failed_auth_rate_limit(client_ip, provided_key)
    if not ok_fail_limit:
        raise HTTPException(status_code=429, detail=fail_reason)

    key_map = settings.get_workspace_key_map()
    store = get_key_store()
    has_dynamic_keys = False
    try:
        if provided_key:
            rec = store.verify_key(provided_key)
            if rec is not None:
                bound_agent = (rec.get("agent_id") or "").strip()
                effective_agent = bound_agent or (x_agent_id or "").strip()
                return AuthContext(
                    workspace_id=rec["workspace_id"],
                    customer_id=rec["customer_id"],
                    agent_id=effective_agent,
                    actor=f"key:{rec['key_prefix']}...",
                    key_id=rec["key_id"],
                    key_prefix=rec["key_prefix"],
                    customer_daily_budget_usd=rec.get("daily_budget_usd"),
                    customer_monthly_budget_usd=rec.get("monthly_budget_usd"),
                    agent_daily_budget_usd=rec.get("agent_daily_budget_usd"),
                    is_legacy_key=False,
                )
        has_dynamic_keys = store.has_any_keys()
    except KeyStoreUnavailableError as exc:
        if settings.key_store_fail_mode.strip().lower() != "open":
            raise HTTPException(status_code=503, detail=f"Key store unavailable (fail-closed): {exc}")

    # Legacy WORKSPACE_API_KEYS fallback (constant-time compare)
    if provided_key and key_map:
        for env_key, ws in key_map.items():
            if hmac.compare_digest(provided_key, env_key):
                actor_tag = f"key:...{provided_key[-4:]}" if len(provided_key) >= 4 else "key"
                return AuthContext(
                    workspace_id=ws,
                    customer_id=f"legacy:{ws}",
                    agent_id=(x_agent_id or "").strip(),
                    actor=actor_tag,
                    is_legacy_key=True,
                )

    if not key_map and not has_dynamic_keys:
        if settings.is_production():
            raise HTTPException(
                status_code=503,
                detail="Configure dynamic API keys or WORKSPACE_API_KEYS when APP_ENV=production",
            )
        ws = x_workspace_id or "default"
        return AuthContext(
            workspace_id=ws,
            customer_id=f"dev:{ws}",
            agent_id=(x_agent_id or "").strip(),
            actor=f"ws:{ws}",
            is_legacy_key=True,
        )

    record_failed_auth_attempt(client_ip, provided_key)
    raise HTTPException(status_code=401, detail=UNIFORM_AUTH_ERROR)


def resolve_team_workspace(
    authorization: str | None,
    x_api_key: str | None,
    x_workspace_id: str | None,
) -> tuple[str, str]:
    ctx = resolve_auth_context(authorization, x_api_key, x_workspace_id)
    return ctx.workspace_id, ctx.actor


router = APIRouter()
admin_router = APIRouter(
    prefix="/admin",
    tags=["admin"],
    dependencies=[Depends(require_admin)],
)


class ChatMessage(BaseModel):
    model_config = ConfigDict(extra="allow")
    role: str
    content: Any = None


class ChatCompletionRequest(BaseModel):
    model_config = ConfigDict(extra="allow")
    model: str = "gemini/gemini-3.5-flash-lite"
    messages: list[ChatMessage] = Field(default_factory=list)
    max_tokens: int | None = None
    temperature: float | None = None
    stream: bool | None = False


class WorkspaceConfig(BaseModel):
    id: str
    name: str
    daily_budget: float = 10.0
    monthly_budget: float = 100.0
    daily_token_limit: int = 0
    monthly_token_limit: int = 0
    active: bool = True


class ModeConfig(BaseModel):
    mode: str


class OverrideRequest(BaseModel):
    manager_id: str
    reason: str
    ttl_minutes: int = 30


class CreateKeyRequest(BaseModel):
    workspace_id: str
    customer_id: str
    agent_id: str = ""
    name: str = ""
    daily_budget_usd: float | None = None
    monthly_budget_usd: float | None = None
    agent_daily_budget_usd: float | None = None
    expires_in_days: int | None = None


class RotateKeyRequest(BaseModel):
    grace_minutes: int = 0


@router.get("/health")
async def health_check():
    return {
        "status": "ok",
        "service": "DHM Intelligence",
        "version": "0.7.0",
        "enforcement_mode": get_enforcement_mode(),
    }


@router.post("/v1/chat/completions")
async def chat_completions(
    request: Request,
    req: ChatCompletionRequest,
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
    x_workspace_id: str | None = Header(default="default"),
    x_agent_id: str | None = Header(default=None),
    x_agent_session_id: str | None = Header(default=None),
):
    client_ip = request.client.host if request.client else "unknown"
    ctx = resolve_auth_context(authorization, x_api_key, x_workspace_id, x_agent_id, client_ip=client_ip)
    allowed, rate_reason = check_rate_limit(ctx.actor)
    if not allowed:
        raise HTTPException(status_code=429, detail=rate_reason)

    payload = req.model_dump(exclude_none=True)
    payload["messages"] = [m.model_dump(exclude_none=True) for m in req.messages]
    trace_id = getattr(request.state, "trace_id", None)
    return await forward_chat_completion(
        payload=payload,
        workspace_id=ctx.workspace_id,
        session_id=x_agent_session_id,
        actor=ctx.actor,
        trace_id=trace_id,
        customer_id=ctx.customer_id,
        agent_id=ctx.agent_id or None,
        customer_daily_budget_usd=ctx.customer_daily_budget_usd,
        customer_monthly_budget_usd=ctx.customer_monthly_budget_usd,
        agent_daily_budget_usd=ctx.agent_daily_budget_usd,
    )


@admin_router.get("/audit/{workspace_id}")
async def waste_audit(workspace_id: str):
    """Live Waste Audit & Control Plane telemetry for a workspace."""
    return get_waste_audit_summary(workspace_id)


@admin_router.post("/agent/audit/{workspace_id}")
async def run_agent_audit(workspace_id: str):
    """Trigger the built-in tool-calling FinOps & Incident Analyst AI Agent."""
    return await run_finops_audit_agent(workspace_id)


@admin_router.post("/workspaces/{workspace_id}/pause")
async def pause_workspace(workspace_id: str):
    """Emergency Kill Switch: immediately block all LLM calls for this workspace."""
    from app.alerts import send_alert

    allowed, rate_reason = check_rate_limit(f"admin:pause:{workspace_id}")
    if not allowed:
        raise HTTPException(status_code=429, detail=rate_reason)
    set_workspace_paused(workspace_id, True)
    send_alert(
        event_type="kill_switch_triggered",
        title="Emergency Kill Switch Activated",
        detail="All LLM calls for this workspace are paused (HTTP 423).",
        workspace_id=workspace_id,
        severity="critical",
        cooldown_seconds=10,
    )
    return {"workspace_id": workspace_id, "paused": True, "status": "killed"}


@admin_router.post("/workspaces/{workspace_id}/resume")
async def resume_workspace(workspace_id: str):
    """Resume a paused workspace."""
    set_workspace_paused(workspace_id, False)
    return {"workspace_id": workspace_id, "paused": False, "status": "active"}


@admin_router.post("/workspaces/{workspace_id}/override")
async def grant_override(workspace_id: str, body: OverrideRequest):
    """Grant a temporary, logged manager budget override that expires automatically."""
    rec = set_manager_override(
        workspace_id=workspace_id,
        manager_id=body.manager_id,
        reason=body.reason,
        ttl_minutes=body.ttl_minutes,
    )
    return {"status": "override_active", "override": rec}


@admin_router.get("/workspaces/{workspace_id}/override")
async def fetch_override(workspace_id: str):
    """Inspect whether a workspace currently has an active manager override."""
    return {"workspace_id": workspace_id, "override": get_active_override(workspace_id)}


@admin_router.get("/logs")
async def fetch_compliance_logs(
    workspace_id: str | None = Query(default=None),
    action: str | None = Query(default=None),
    data_type: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
    format: str = Query(default="json"),
):
    """Filter and export metadata-only compliance logs (JSON or CSV; never stores raw PII)."""
    events = get_compliance_events(
        workspace_id=workspace_id,
        action=action,
        data_type=data_type,
        limit=limit,
    )
    if format.lower() == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            ["timestamp", "trace_id", "workspace_id", "actor", "data_types", "action", "model", "unknown_model", "detail", "record_hash", "prev_hash"]
        )
        for ev in events:
            writer.writerow(
                [
                    ev.get("timestamp", ""),
                    ev.get("trace_id", ""),
                    ev.get("workspace_id", ""),
                    ev.get("actor", ""),
                    "|".join(ev.get("data_types") or []),
                    ev.get("action", ""),
                    ev.get("model", ""),
                    ev.get("unknown_model", False),
                    ev.get("detail", ""),
                    ev.get("record_hash", ""),
                    ev.get("prev_hash", ""),
                ]
            )
        return PlainTextResponse(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=dhm_compliance_logs.csv"},
        )
    return {"count": len(events), "events": events}


@admin_router.get("/mode")
async def fetch_mode():
    """Get the live enforcement mode (monitor, redact, enforce)."""
    return {"mode": get_enforcement_mode(), "valid_modes": list(VALID_ENFORCEMENT_MODES)}


@admin_router.post("/mode")
async def update_mode(config: ModeConfig):
    """Switch the live enforcement mode without restarting the server."""
    allowed, rate_reason = check_rate_limit("admin:mode")
    if not allowed:
        raise HTTPException(status_code=429, detail=rate_reason)
    desired = config.mode.strip().lower()
    if desired not in VALID_ENFORCEMENT_MODES:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid mode '{config.mode}'. Choose one of: {', '.join(VALID_ENFORCEMENT_MODES)}",
        )
    active = set_enforcement_mode(desired)
    return {"mode": active, "status": "updated"}


@admin_router.get("/providers")
async def providers_status():
    """List supported AI providers and whether credentials are configured."""
    return {"providers": list_configured_providers()}


@admin_router.post("/alerts/test")
async def test_webhook_alert():
    """Send a test notification to configured Slack, Discord, or generic webhook URLs."""
    from app.alerts import alerts_configured, send_alert

    cfg = alerts_configured()
    if not any(cfg.values()):
        raise HTTPException(
            status_code=400,
            detail="Set SLACK_WEBHOOK_URL, DISCORD_WEBHOOK_URL, or ALERT_WEBHOOK_URL in .env",
        )
    send_alert(
        event_type="test_alert",
        title="Test Alert — Notifications Active",
        detail="Kill-switch, budget, and circuit-breaker alerts are configured properly.",
        workspace_id="default",
        severity="info",
        cooldown_seconds=0,
        async_send=False,
    )
    return {"status": "sent", "channels": cfg}


@admin_router.get("/audit/{workspace_id}/report")
async def waste_audit_report(workspace_id: str):
    """Printable HTML/PDF-ready 7-Day AI Waste Audit Report for customer demos and sales."""
    import datetime as dt
    import html as _html
    from fastapi.responses import HTMLResponse

    summary = get_waste_audit_summary(workspace_id)
    settings = get_settings()
    rate = settings.usd_to_inr_rate
    providers = list_configured_providers()
    logs = get_compliance_events(workspace_id=workspace_id, limit=50)

    total_spend_usd = float(summary.get("daily_spend_usd") or summary.get("total_spend_usd") or 0.0)
    saved_usd = float(summary.get("cache_savings_usd") or 0.0)
    monthly_proj_usd = total_spend_usd * 30
    total_spend_inr = total_spend_usd * rate
    saved_inr = saved_usd * rate
    monthly_proj_inr = monthly_proj_usd * rate
    reqs = int(summary.get("total_requests") or 0)
    hits = int(summary.get("cache_hits") or 0)
    blocked = int(summary.get("blocked_requests") or 0)
    scrubbed = sum(1 for ev in logs if ev.get("data_types"))
    mode = _html.escape(str(get_enforcement_mode()).upper())
    ws_esc = _html.escape(workspace_id)
    generated = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    prov_rows = "".join(
        f"<tr><td>{_html.escape(str(p.get('provider','')))}</td>"
        f"<td>{'Breaker Open' if p.get('breaker_open') else ('Healthy' if p.get('configured') else 'Not Configured')}</td>"
        f"<td>{_html.escape(str(p.get('base_url','')))}</td></tr>"
        for p in providers
    )
    model_counts = summary.get("model_counts") or {}
    model_rows = "".join(
        f"<tr><td>{_html.escape(str(m))}</td><td>{int(c)}</td></tr>"
        for m, c in sorted(model_counts.items(), key=lambda x: x[1], reverse=True)
    ) or "<tr><td colspan='2'>No model calls recorded yet.</td></tr>"

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>DHM Intelligence — AI Waste Audit Report ({ws_esc})</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #111827; max-width: 820px; margin: 32px auto; padding: 0 24px; line-height: 1.5; }}
  .top {{ display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #111827; padding-bottom: 14px; margin-bottom: 24px; }}
  .print-btn {{ background: #111827; color: #fff; border: 0; padding: 9px 16px; border-radius: 6px; cursor: pointer; font-weight: 600; }}
  .grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 24px; }}
  .kpi {{ border: 1px solid #d1d5db; border-radius: 8px; padding: 14px; }}
  .kpi .lbl {{ font-size: 11px; text-transform: uppercase; color: #6b7280; letter-spacing: .04em; }}
  .kpi .val {{ font-size: 20px; font-weight: 700; margin-top: 4px; }}
  h2 {{ font-size: 16px; margin: 24px 0 8px; border-bottom: 1px solid #e5e7eb; padding-bottom: 4px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 8px; border-bottom: 1px solid #e5e7eb; }}
  th {{ color: #4b5563; font-weight: 600; }}
  .note {{ background: #f3f4f6; padding: 12px 14px; border-radius: 8px; font-size: 12px; color: #374151; margin-top: 24px; }}
  @media print {{ .print-btn {{ display: none; }} body {{ margin: 0; }} }}
</style>
</head>
<body>
  <div class="top">
    <div>
      <h1 style="margin:0;font-size:22px;">DHM Intelligence — AI Waste &amp; Risk Audit</h1>
      <div style="font-size:13px;color:#4b5563;margin-top:4px;">Workspace: <strong>{ws_esc}</strong> · Mode: <strong>{mode}</strong> · Generated: {generated}</div>
    </div>
    <button class="print-btn" onclick="window.print()">Print / Save PDF</button>
  </div>

  <div class="grid">
    <div class="kpi"><div class="lbl">Today's Spend</div><div class="val">₹{total_spend_inr:,.0f}</div><div style="font-size:11px;color:#6b7280;">${total_spend_usd:,.4f}</div></div>
    <div class="kpi"><div class="lbl">Projected 30-Day</div><div class="val">₹{monthly_proj_inr:,.0f}</div><div style="font-size:11px;color:#6b7280;">${monthly_proj_usd:,.2f}</div></div>
    <div class="kpi"><div class="lbl">Cache Savings</div><div class="val">₹{saved_inr:,.0f}</div><div style="font-size:11px;color:#6b7280;">{hits} cache hit(s) / {reqs} req</div></div>
    <div class="kpi"><div class="lbl">Risks Caught</div><div class="val">{scrubbed + blocked}</div><div style="font-size:11px;color:#6b7280;">{scrubbed} PII/secret · {blocked} blocked</div></div>
  </div>

  <h2>Model Traffic Breakdown</h2>
  <table><thead><tr><th>Model</th><th>Requests</th></tr></thead><tbody>{model_rows}</tbody></table>

  <h2>Provider Circuit-Breaker Status</h2>
  <table><thead><tr><th>Provider</th><th>Status</th><th>Endpoint</th></tr></thead><tbody>{prov_rows}</tbody></table>

  <h2>Actionable Recommendations</h2>
  <ul>
    <li><strong>Enable Response Caching on repeats:</strong> Identical prompts served from cache cost ₹0 and save tokens immediately.</li>
    <li><strong>Attach Slack/Discord Alerts:</strong> Configure webhook alerts so your team gets pinged within seconds when a provider breaker opens or daily spend hits 80%.</li>
    <li><strong>Review Model Routing:</strong> Shift simple classification, summarization, and extraction calls to lower-cost fallback models before hitting budget limits.</li>
  </ul>

  <div class="note">
    <strong>Data-flow disclosure:</strong> Secrets and Indian PII are redacted locally before scrubbed prompts are forwarded to your configured upstream LLM provider. This report contains metadata totals only — zero raw prompt text or secret values are stored. Automated redaction supports DPDP-aware hygiene and is not legal advice.
  </div>
</body>
</html>"""
    return HTMLResponse(content=page)


@admin_router.get("/workspaces/{workspace_id}")
async def fetch_workspace(workspace_id: str):
    ws = get_workspace(workspace_id)
    if not ws:
        raise HTTPException(status_code=404, detail="Workspace not found")
    return ws


@admin_router.post("/workspaces")
async def save_workspace(config: WorkspaceConfig):
    saved = upsert_workspace(config.model_dump())
    return {"status": "saved", "workspace": saved}


@admin_router.post("/keys")
async def admin_create_key(body: CreateKeyRequest):
    """Create a dynamic API key. Plaintext api_key is returned ONCE over HTTPS and never stored."""
    try:
        created = get_key_store().create_key(
            workspace_id=body.workspace_id,
            customer_id=body.customer_id,
            agent_id=body.agent_id,
            name=body.name,
            daily_budget_usd=body.daily_budget_usd,
            monthly_budget_usd=body.monthly_budget_usd,
            agent_daily_budget_usd=body.agent_daily_budget_usd,
            expires_in_days=body.expires_in_days,
        )
        return {"status": "created", "key": created}
    except KeyStoreUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc))


@admin_router.get("/keys")
async def admin_list_keys(
    workspace_id: str | None = Query(default=None),
    customer_id: str | None = Query(default=None),
    status: str | None = Query(default=None),
):
    """List API key metadata (never returns plaintext keys or hashes)."""
    try:
        items = get_key_store().list_keys(
            workspace_id=workspace_id,
            customer_id=customer_id,
            status=status,
        )
        return {"count": len(items), "keys": items}
    except KeyStoreUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc))


@admin_router.post("/keys/{key_id}/rotate")
async def admin_rotate_key(key_id: str, body: RotateKeyRequest | None = None):
    """Rotate a key with an optional grace period (minutes) for the old key."""
    grace = body.grace_minutes if body else 0
    try:
        res = get_key_store().rotate_key(key_id, grace_minutes=grace)
    except KeyStoreUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    if not res:
        raise HTTPException(status_code=404, detail="API key not found")
    return {"status": "rotated", **res}


@admin_router.post("/keys/{key_id}/revoke")
async def admin_revoke_key(key_id: str):
    """Revoke a key immediately across workers."""
    try:
        revoked = get_key_store().revoke_key(key_id)
    except KeyStoreUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    if not revoked:
        raise HTTPException(status_code=404, detail="API key not found")
    return {"status": "revoked", "key": revoked}


@admin_router.get("/digest/{workspace_id}")
async def admin_preview_digest(
    workspace_id: str,
    days: int = Query(default=7, ge=1, le=90),
):
    """Preview the N-day spend, waste-prevented, top-agent, and incident digest (metadata only)."""
    from app.digest import send_weekly_digest

    return send_weekly_digest(workspace_id, days=days, dry_run=True)


@admin_router.post("/digest/{workspace_id}/send")
async def admin_send_digest(
    workspace_id: str,
    days: int = Query(default=7, ge=1, le=90),
    dry_run: bool = Query(default=False),
):
    """Generate and post the N-day digest to Slack (auth + rate-limited)."""
    from app.digest import send_weekly_digest

    if not dry_run:
        allowed, rate_reason = check_rate_limit(f"admin:digest:{workspace_id}")
        if not allowed:
            raise HTTPException(status_code=429, detail=rate_reason)
    return send_weekly_digest(workspace_id, days=days, dry_run=dry_run)
