import json
from functools import lru_cache
from pathlib import Path
import tiktoken
from app.config import get_settings

FALLBACK_DEFAULT_RATES = (0.00020, 0.00040)


@lru_cache(maxsize=4)
def _load_pricing_file(path_str: str) -> tuple[dict[str, tuple[float, float]], tuple[float, float]]:
    path = Path(path_str)
    if path.exists():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            models = {
                k: (float(v[0]), float(v[1]))
                for k, v in (raw.get("models") or {}).items()
                if isinstance(v, list) and len(v) == 2
            }
            default_raw = raw.get("default")
            default_rates = (
                (float(default_raw[0]), float(default_raw[1]))
                if isinstance(default_raw, list) and len(default_raw) == 2
                else FALLBACK_DEFAULT_RATES
            )
            return models, default_rates
        except Exception:
            pass
    return {}, FALLBACK_DEFAULT_RATES


def get_model_rates() -> tuple[dict[str, tuple[float, float]], tuple[float, float]]:
    settings = get_settings()
    return _load_pricing_file(settings.model_pricing_path)


def normalize_model_name(model: str) -> str:
    """Strip provider prefix (e.g. 'groq/llama-3.3-70b-versatile' -> 'llama-3.3-70b-versatile')."""
    if "/" in model:
        return model.split("/", 1)[1]
    return model


def is_known_model(model: str) -> bool:
    clean_model = normalize_model_name(model)
    models, _ = get_model_rates()
    return clean_model in models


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
    models, default_rates = get_model_rates()
    in_rate, out_rate = models.get(clean_model, default_rates)
    billable_in = max(0, prompt_tokens - cached_tokens)
    cached_in_cost = (cached_tokens / 1000.0) * (in_rate * 0.25)
    cost = (billable_in / 1000.0) * in_rate + cached_in_cost + (completion_tokens / 1000.0) * out_rate
    return round(cost, 8)


def evaluate_budget(
    daily_spend: float,
    monthly_spend: float,
    estimated_call_cost: float,
    workspace: dict | None = None,
    *,
    daily_tokens: int = 0,
    monthly_tokens: int = 0,
    estimated_tokens: int = 0,
) -> dict:
    """Evaluate USD budgets, token limits, and whether graceful model downgrade should trigger."""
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
    daily_tok_limit = (
        int(workspace["daily_token_limit"])
        if workspace and workspace.get("daily_token_limit") is not None
        else settings.default_daily_token_limit
    )
    monthly_tok_limit = (
        int(workspace["monthly_token_limit"])
        if workspace and workspace.get("monthly_token_limit") is not None
        else settings.default_monthly_token_limit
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

    if daily_tok_limit > 0 and (daily_tokens + estimated_tokens) > daily_tok_limit:
        return {
            "allowed": False,
            "should_downgrade": False,
            "reason": f"Daily token limit ({daily_tok_limit:,} tokens) exceeded (current: {daily_tokens:,})",
            "daily_limit": daily_limit,
            "monthly_limit": monthly_limit,
            "daily_ratio": round(daily_ratio, 4),
            "monthly_ratio": round(monthly_ratio, 4),
        }

    if monthly_tok_limit > 0 and (monthly_tokens + estimated_tokens) > monthly_tok_limit:
        return {
            "allowed": False,
            "should_downgrade": False,
            "reason": f"Monthly token limit ({monthly_tok_limit:,} tokens) exceeded (current: {monthly_tokens:,})",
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
