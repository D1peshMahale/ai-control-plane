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


def resolve_team_workspace(
    authorization: str | None,
    x_api_key: str | None,
    x_workspace_id: str | None,
) -> tuple[str, str]:
    """
    Derive (workspace_id, actor) server-side from WORKSPACE_API_KEYS when configured.
    FAIL-CLOSED in production: refuses spoofable X-Workspace-Id when WORKSPACE_API_KEYS is unset.
    """
    settings = get_settings()
    key_map = settings.get_workspace_key_map()
    if not key_map:
        if settings.is_production():
            raise HTTPException(
                status_code=503,
                detail="WORKSPACE_API_KEYS must be configured when APP_ENV=production",
            )
        ws = x_workspace_id or "default"
        return ws, f"ws:{ws}"

    provided_key = x_api_key
    if not provided_key and authorization and authorization.lower().startswith("bearer "):
        provided_key = authorization[7:].strip()

    if not provided_key or provided_key not in key_map:
        raise HTTPException(status_code=401, detail="Valid team API key required")

    ws = key_map[provided_key]
    actor_tag = f"key:...{provided_key[-4:]}" if len(provided_key) >= 4 else "key"
    return ws, actor_tag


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


@router.get("/health")
async def health_check():
    return {
        "status": "ok",
        "service": "DHM Intelligence",
        "version": "0.5.0",
        "enforcement_mode": get_enforcement_mode(),
    }


@router.post("/v1/chat/completions")
async def chat_completions(
    request: Request,
    req: ChatCompletionRequest,
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
    x_workspace_id: str | None = Header(default="default"),
    x_agent_session_id: str | None = Header(default=None),
):
    workspace_id, actor = resolve_team_workspace(authorization, x_api_key, x_workspace_id)
    allowed, rate_reason = check_rate_limit(actor)
    if not allowed:
        raise HTTPException(status_code=429, detail=rate_reason)

    payload = req.model_dump(exclude_none=True)
    payload["messages"] = [m.model_dump(exclude_none=True) for m in req.messages]
    trace_id = getattr(request.state, "trace_id", None)
    return await forward_chat_completion(
        payload=payload,
        workspace_id=workspace_id,
        session_id=x_agent_session_id,
        actor=actor,
        trace_id=trace_id,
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
    set_workspace_paused(workspace_id, True)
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
async def test_slack_alert():
    """Send a test notification to the configured SLACK_WEBHOOK_URL."""
    from app.proxy import _send_slack_alert

    settings = get_settings()
    if not settings.slack_webhook_url:
        raise HTTPException(
            status_code=400,
            detail="SLACK_WEBHOOK_URL is not configured in .env",
        )
    await _send_slack_alert("[DHM Intelligence] Test alert: Slack kill-switch & budget notifications are active!")
    return {"status": "sent"}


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
