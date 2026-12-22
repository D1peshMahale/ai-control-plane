import tiktoken
from app.config import get_settings

# Approximate USD rates per 1,000 tokens (input, output)
MODEL_RATES: dict[str, tuple[float, float]] = {
    # Groq
    "llama-3.3-70b-versatile": (0.00059, 0.00079),
    "llama-3.1-8b-instant": (0.00005, 0.00008),
    # Google Gemini
    "gemini-3.5-flash-lite": (0.00010, 0.00040),
    "gemini-2.5-flash": (0.00015, 0.00060),
    "gemini-3.8-flash": (0.00015, 0.00060),
    "gemini-2.5-pro": (0.00125, 0.01000),
    # DeepSeek
    "deepseek-chat": (0.00028, 0.00042),
    "deepseek-v4": (0.00028, 0.00042),
    # OpenAI
    "gpt-4o-mini": (0.00015, 0.00060),
    "gpt-4o": (0.00250, 0.01000),
    "gpt-5.5": (0.00200, 0.01200),
    # Anthropic Claude
    "claude-sonnet-4-6": (0.00300, 0.01500),
    "claude-opus-5-5": (0.01500, 0.07500),
    # Local Ollama (zero API cost)
    "llama3": (0.0, 0.0),
    "qwen3": (0.0, 0.0),
}
DEFAULT_RATES = (0.00020, 0.00040)


def normalize_model_name(model: str) -> str:
    """Strip provider prefix (e.g. 'groq/llama-3.3-70b-versatile' -> 'llama-3.3-70b-versatile')."""
    if "/" in model:
        return model.split("/", 1)[1]
    return model


def count_tokens(text: str, model: str = "gpt-4o-mini") -> int:
    if not text:
        return 0
    clean_model = normalize_model_name(model)
    try:
        try:
            enc = tiktoken.encoding_for_model(clean_model)
        except KeyError:
            enc = tiktoken.get_encoding("cl100k_base")
        return len(enc.encode(text))
    except Exception:
        # Offline / air-gapped fallback when tiktoken encoding file is not cached locally
        return max(1, (len(text) + 3) // 4)


def estimate_cost(
    model: str,
    prompt_tokens: int,
    completion_tokens: int,
    cached_tokens: int = 0,
) -> float:
    clean_model = normalize_model_name(model)
    in_rate, out_rate = MODEL_RATES.get(clean_model, DEFAULT_RATES)
    billable_in = max(0, prompt_tokens - cached_tokens)
    # Cached input tokens are typically billed at ~25-50% of standard input rate
    cached_in_cost = (cached_tokens / 1000.0) * (in_rate * 0.25)
    cost = (billable_in / 1000.0) * in_rate + cached_in_cost + (completion_tokens / 1000.0) * out_rate
    return round(cost, 8)


def evaluate_budget(
    daily_spend: float,
    monthly_spend: float,
    estimated_call_cost: float,
    workspace: dict | None = None,
) -> dict:
    """Evaluate budget limits and whether graceful model downgrade should trigger."""
    settings = get_settings()
    daily_limit = (
        float(workspace["daily_budget"])
        if workspace and workspace.get("daily_budget") is not None
        else settings.default_daily_budget
    )
    monthly_limit = (
        float(workspace["monthly_budget"])
        if workspace and workspace.get("monthly_budget") is not None
        else settings.default_monthly_budget
    )

    projected_daily = daily_spend + estimated_call_cost
    projected_monthly = monthly_spend + estimated_call_cost
    daily_ratio = (projected_daily / daily_limit) if daily_limit > 0 else 1.0
    monthly_ratio = (projected_monthly / monthly_limit) if monthly_limit > 0 else 1.0

    if projected_daily > daily_limit:
        return {
            "allowed": False,
            "should_downgrade": False,
            "reason": f"Daily budget limit (${daily_limit:.2f}) exceeded (current: ${daily_spend:.4f})",
            "daily_limit": daily_limit,
            "monthly_limit": monthly_limit,
            "daily_ratio": round(daily_ratio, 4),
            "monthly_ratio": round(monthly_ratio, 4),
        }

    if projected_monthly > monthly_limit:
        return {
            "allowed": False,
            "should_downgrade": False,
            "reason": f"Monthly budget limit (${monthly_limit:.2f}) exceeded (current: ${monthly_spend:.4f})",
            "daily_limit": daily_limit,
            "monthly_limit": monthly_limit,
            "daily_ratio": round(daily_ratio, 4),
            "monthly_ratio": round(monthly_ratio, 4),
        }

    threshold = settings.auto_downgrade_threshold
    should_downgrade = (daily_ratio >= threshold) or (monthly_ratio >= threshold)
    return {
        "allowed": True,
        "should_downgrade": should_downgrade,
        "reason": "AUTO_DOWNGRADE" if should_downgrade else "OK",
        "daily_limit": daily_limit,
        "monthly_limit": monthly_limit,
        "daily_ratio": round(daily_ratio, 4),
        "monthly_ratio": round(monthly_ratio, 4),
    }


def check_budget_allowed(
    daily_spend: float,
    monthly_spend: float,
    estimated_call_cost: float,
    workspace: dict | None = None,
) -> tuple[bool, str]:
    decision = evaluate_budget(daily_spend, monthly_spend, estimated_call_cost, workspace)
    return decision["allowed"], decision["reason"]
