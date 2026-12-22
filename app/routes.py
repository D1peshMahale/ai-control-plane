from typing import Any
from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from app.agent import run_finops_audit_agent
from app.cache import (
    VALID_ENFORCEMENT_MODES,
    get_enforcement_mode,
    get_waste_audit_summary,
    set_enforcement_mode,
    set_workspace_paused,
)
from app.config import get_settings
from app.database import get_workspace, upsert_workspace
from app.proxy import forward_chat_completion, list_configured_providers

router = APIRouter()
admin_router = APIRouter(prefix="/admin", tags=["admin"])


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
    active: bool = True


class ModeConfig(BaseModel):
    mode: str


@router.get("/health")
async def health_check():
    settings = get_settings()
    return {
        "status": "ok",
        "service": "DHM Intelligence",
        "version": "0.3.0",
        "enforcement_mode": get_enforcement_mode(),
    }


@router.post("/v1/chat/completions")
async def chat_completions(
    req: ChatCompletionRequest,
    x_workspace_id: str | None = Header(default="default"),
    x_agent_session_id: str | None = Header(default=None),
):
    payload = req.model_dump(exclude_none=True)
    payload["messages"] = [m.model_dump(exclude_none=True) for m in req.messages]
    return await forward_chat_completion(
        payload=payload,
        workspace_id=x_workspace_id or "default",
        session_id=x_agent_session_id,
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
