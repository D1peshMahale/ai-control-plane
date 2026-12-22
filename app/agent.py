import json
import httpx
from app.cache import get_waste_audit_summary, is_workspace_paused
from app.config import get_settings
from app.proxy import list_configured_providers, resolve_provider

AGENT_TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "get_workspace_telemetry",
            "description": "Retrieve live spend (USD and INR), cache hit rate, runaway loops blocked, PII detections, auto-downgrades, and kill-switch status for a workspace.",
            "parameters": {
                "type": "object",
                "properties": {
                    "workspace_id": {"type": "string", "description": "Workspace identifier"}
                },
                "required": ["workspace_id"],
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
                    "workspace_id": {"type": "string", "description": "Workspace identifier"}
                },
                "required": ["workspace_id"],
            },
        },
    },
]


def _execute_tool(name: str, args: dict, default_workspace: str) -> dict:
    ws = args.get("workspace_id") or default_workspace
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
        est_cache_opt_usd = round(projected_monthly_usd * 0.20, 4)
        est_route_opt_usd = round(projected_monthly_usd * 0.35, 4)
        total_opt_usd = round(est_cache_opt_usd + est_route_opt_usd, 4)
        return {
            "workspace_id": ws,
            "projected_monthly_spend_usd": projected_monthly_usd,
            "projected_monthly_spend_inr": round(projected_monthly_usd * rate, 2),
            "potential_monthly_savings_usd": total_opt_usd,
            "potential_monthly_savings_inr": round(total_opt_usd * rate, 2),
            "assumptions": "20% duplicate prompt caching + 35% smart downgrade routing",
        }
    return {"error": f"Unknown tool: {name}"}


def _deterministic_fallback_report(workspace_id: str) -> str:
    s = get_waste_audit_summary(workspace_id)
    sim = _execute_tool("simulate_monthly_savings", {"workspace_id": workspace_id}, workspace_id)
    lines = [
        f"AI Waste Audit — Workspace `{workspace_id}`",
        f"- Spend: ₹{s['daily_spend_inr']:.2f} today (${s['daily_spend_usd']:.4f}) | ₹{s['monthly_spend_inr']:.2f} this month.",
        f"- Cache efficiency: {s['cache_hit_rate_pct']}% hit rate ({s['cache_hits']} hits, ₹{s['estimated_cache_savings_inr']:.2f} saved).",
        f"- Protection: {s['loops_blocked']} runaway loops blocked, {s['pii_detections']} secrets/PII caught, {s['auto_downgrades']} auto-downgrades, {s['fallbacks_used']} provider fallbacks.",
        f"- 30-Day Projection: ~₹{sim['projected_monthly_spend_inr']:.2f}/mo projected; up to ₹{sim['potential_monthly_savings_inr']:.2f}/mo savable via caching + auto-downgrade.",
    ]
    if s["pii_detections"] > 0:
        lines.append("- Action: Keep ENFORCEMENT_MODE=enforce active — PII/secrets were detected in live prompts.")
    if s["loops_blocked"] > 0:
        lines.append("- Action: Inspect looping agent sessions and lower MAX_CALLS_PER_MINUTE if needed.")
    if s["total_requests"] == 0:
        lines.append("- Action: Send a few test requests in the Playground to populate live telemetry.")
    return "\n".join(lines)


async def run_finops_audit_agent(workspace_id: str = "default") -> dict:
    """
    Autonomous FinOps & Incident Analyst AI Agent.
    Uses tool-calling to inspect workspace telemetry, provider health, and projected savings,
    then synthesizes an actionable executive audit report.
    """
    settings = get_settings()
    target = resolve_provider(settings.default_model)
    tool_calls_log: list[dict] = []

    system_prompt = (
        "You are the built-in FinOps & Security Analyst for AI Control Plane. "
        "Always call your tools first to gather real workspace telemetry and monthly savings projections. "
        "Then write a clean, executive Waste Audit (under 150 words) with exact INR (₹) and USD ($) figures, "
        "security/PII highlights, loop status, and 2-3 concrete optimization actions. "
        "Never mention internal AI model names, provider names (such as Gemini, Groq, or OpenAI), or internal tool names."
    )
    messages: list[dict] = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": f"Run a full FinOps & security waste audit for workspace '{workspace_id}'."},
    ]

    if not target.api_key and target.provider != "ollama":
        return {
            "workspace_id": workspace_id,
            "agent_model": "offline-rule-engine",
            "tool_calls_executed": [],
            "report": _deterministic_fallback_report(workspace_id),
            "telemetry": get_waste_audit_summary(workspace_id),
        }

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
                    tool_calls_log.append({"tool": fn_name, "args": parsed_args})
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc.get("id", fn_name),
                            "name": fn_name,
                            "content": json.dumps(result),
                        }
                    )
    except Exception:
        pass

    return {
        "workspace_id": workspace_id,
        "agent_model": f"{target.requested_model} (fallback-summary)",
        "tool_calls_executed": tool_calls_log,
        "report": _deterministic_fallback_report(workspace_id),
        "telemetry": get_waste_audit_summary(workspace_id),
    }
