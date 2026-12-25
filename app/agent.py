import json
import httpx
from app.cache import get_waste_audit_summary, is_workspace_paused
from app.config import get_settings
from app.proxy import _build_candidate_targets, list_configured_providers

AGENT_TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "get_workspace_telemetry",
            "description": "Retrieve live spend (USD and INR), cache hit rate, runaway loops blocked, PII detections, auto-downgrades, and kill-switch status for the scoped workspace.",
            "parameters": {
                "type": "object",
                "properties": {
                    "workspace_id": {"type": "string", "description": "Workspace identifier (locked server-side)"}
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_provider_health",
            "description": "List all AI providers configured in the control plane and whether each has credentials ready.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "simulate_monthly_savings",
            "description": "Project monthly spend and potential INR/USD savings from caching and auto-downgrading based on current workspace usage.",
            "parameters": {
                "type": "object",
                "properties": {
                    "workspace_id": {"type": "string", "description": "Workspace identifier (locked server-side)"}
                },
                "required": [],
            },
        },
    },
]


def _execute_tool(name: str, args: dict, default_workspace: str) -> dict:
    # SECURITY: Always lock tool reads to the caller's authorized workspace to block cross-tenant prompt injection.
    ws = default_workspace
    if name == "get_workspace_telemetry":
        data = get_waste_audit_summary(ws)
        data["paused"] = is_workspace_paused(ws)
        return data
    if name == "get_provider_health":
        return {"providers": list_configured_providers()}
    if name == "simulate_monthly_savings":
        summary = get_waste_audit_summary(ws)
        rate = get_settings().usd_to_inr_rate
        projected_monthly_usd = round(max(summary["daily_spend_usd"] * 30.0, summary["monthly_spend_usd"]), 4)
        measured_daily_savings_usd = summary["total_savings_usd"]
        projected_savings_usd = round(max(measured_daily_savings_usd * 30.0, projected_monthly_usd * 0.40), 4)
        return {
            "workspace_id": ws,
            "projected_monthly_spend_usd": projected_monthly_usd,
            "projected_monthly_spend_inr": round(projected_monthly_usd * rate, 2),
            "measured_cache_savings_inr": summary["estimated_cache_savings_inr"],
            "measured_loop_savings_inr": summary["loop_savings_inr"],
            "measured_avoidable_extra_spend_inr": summary["avoidable_extra_spend_inr"],
            "total_measured_savings_inr": summary["total_savings_inr"],
            "potential_monthly_savings_usd": projected_savings_usd,
            "potential_monthly_savings_inr": round(projected_savings_usd * rate, 2),
        }
    return {"error": f"Unknown tool: {name}"}


def _deterministic_fallback_report(workspace_id: str) -> str:
    s = get_waste_audit_summary(workspace_id)
    sim = _execute_tool("simulate_monthly_savings", {}, workspace_id)
    lines = [
        f"### Executive Waste Audit — Workspace {workspace_id}",
        f"- **Spend:** ₹{s['daily_spend_inr']:.2f} today (${s['daily_spend_usd']:.4f}) | ₹{s['monthly_spend_inr']:.2f} this month.",
        f"- **Total Savings & Waste Found:** ₹{s['total_savings_inr']:.2f} (Cache: ₹{s['estimated_cache_savings_inr']:.2f} · Loop Spend Prevented: ₹{s['loop_savings_inr']:.2f} · Avoidable Extra Spend: ₹{s['avoidable_extra_spend_inr']:.2f}).",
        f"- **Protection:** {s['loops_blocked']} runaway loops blocked, {s['pii_detections']} sensitive items shielded, {s['auto_downgrades']} auto-downgrades.",
        f"- **30-Day Projection:** ~₹{sim['projected_monthly_spend_inr']:.2f}/mo spend; ~₹{sim['potential_monthly_savings_inr']:.2f}/mo projected savings.",
    ]
    if s["pii_detections"] > 0:
        lines.append("- **Action:** Keep protection enforced — sensitive data was intercepted in live prompts.")
    if s["avoidable_extra_spend_inr"] > 0:
        lines.append("- **Action:** Enable auto-downgrade routing for routine prompts to eliminate avoidable extra spend.")
    if s["total_requests"] == 0:
        lines.append("- **Action:** Send a few test requests in the Policy Simulator to populate live telemetry.")
    return "\n".join(lines)


async def run_finops_audit_agent(workspace_id: str = "default") -> dict:
    """
    Autonomous FinOps & Incident Analyst AI Agent.
    Uses multi-provider fallback and strict workspace-locked tool execution.
    """
    settings = get_settings()
    candidates = [
        t for t in _build_candidate_targets(settings.default_model)
        if t.api_key or t.provider == "ollama"
    ]
    tool_calls_log: list[dict] = []

    system_prompt = (
        "You are the built-in FinOps & Security Analyst for DHM Intelligence. "
        "Always call your tools first to gather real workspace telemetry and monthly savings projections. "
        "Then write a clean, executive Waste Audit (under 150 words) with exact INR (₹) and USD ($) figures, "
        "security/PII highlights, loop status, and 2-3 concrete optimization actions. "
        "Never mention internal AI model names, provider names (such as Gemini, Groq, or OpenAI), or internal tool names."
    )

    if not candidates:
        return {
            "workspace_id": workspace_id,
            "agent_model": "offline-rule-engine",
            "tool_calls_executed": [],
            "report": _deterministic_fallback_report(workspace_id),
            "telemetry": get_waste_audit_summary(workspace_id),
        }

    for target in candidates:
        messages: list[dict] = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": f"Run a full FinOps & security waste audit for workspace '{workspace_id}'."},
        ]
        url = f"{target.base_url.rstrip('/')}/chat/completions"
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {target.api_key}"}

        try:
            async with httpx.AsyncClient(timeout=settings.upstream_timeout) as client:
                for _step in range(3):
                    body = {
                        "model": target.upstream_model,
                        "messages": messages,
                        "tools": AGENT_TOOLS,
                        "tool_choice": "auto",
                        "temperature": 0.2,
                    }
                    resp = await client.post(url, headers=headers, json=body)
                    if resp.status_code >= 400:
                        break

                    data = resp.json()
                    msg = data["choices"][0]["message"]
                    tool_calls = msg.get("tool_calls") or []

                    if not tool_calls:
                        final_text = (msg.get("content") or "").strip()
                        if final_text:
                            return {
                                "workspace_id": workspace_id,
                                "agent_model": target.requested_model,
                                "tool_calls_executed": tool_calls_log,
                                "report": final_text,
                                "telemetry": get_waste_audit_summary(workspace_id),
                            }
                        break

                    messages.append(msg)
                    for tc in tool_calls:
                        fn_name = tc["function"]["name"]
                        raw_args = tc["function"].get("arguments") or "{}"
                        try:
                            parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
                        except json.JSONDecodeError:
                            parsed_args = {}
                        result = _execute_tool(fn_name, parsed_args, workspace_id)
                        tool_calls_log.append({"tool": fn_name, "args": {"workspace_id": workspace_id}})
                        messages.append(
                            {
                                "role": "tool",
                                "tool_call_id": tc.get("id", fn_name),
                                "name": fn_name,
                                "content": json.dumps(result),
                            }
                        )
        except Exception:
            continue

    return {
        "workspace_id": workspace_id,
        "agent_model": f"{settings.default_model} (fallback-summary)",
        "tool_calls_executed": tool_calls_log,
        "report": _deterministic_fallback_report(workspace_id),
        "telemetry": get_waste_audit_summary(workspace_id),
    }
