from functools import lru_cache
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    app_env: str = "development"
    port: int = 8000
    secret_key: str = "dev-secret-key"

    # Security: Admin auth, per-team API keys, rate limits & payload cap
    # Leave admin_token empty for open local/demo mode; set in production to lock down all /admin/* routes.
    admin_token: str = ""
    # Format: "team_key_1:engineering,team_key_2:sales" (when set, /v1/chat/completions requires a valid key and derives workspace server-side)
    workspace_api_keys: str = ""
    max_request_bytes: int = 262144  # 256 KB max request payload
    rate_limit_per_minute: int = 60  # Per-key / per-workspace sliding-window rate limit

    # Legacy single-upstream defaults (still supported for backward compatibility)
    upstream_base_url: str = "https://api.groq.com/openai/v1"
    upstream_api_key: str = ""
    upstream_timeout: int = 60

    # Multi-provider configuration (OpenAI-compatible endpoints)
    groq_base_url: str = "https://api.groq.com/openai/v1"
    groq_api_key: str = ""

    gemini_base_url: str = "https://generativelanguage.googleapis.com/v1beta/openai"
    gemini_api_key: str = ""

    openrouter_base_url: str = "https://openrouter.ai/api/v1"
    openrouter_api_key: str = ""

    openai_base_url: str = "https://api.openai.com/v1"
    openai_api_key: str = ""

    ollama_base_url: str = "http://localhost:11434/v1"
    ollama_enabled: bool = False

    # Routing, failover & graceful degradation
    default_model: str = "gemini/gemini-3.5-flash-lite"
    fallback_models: str = "gemini/gemini-3.5-flash-lite,groq/llama-3.3-70b-versatile,groq/llama-3.1-8b-instant"
    auto_downgrade_threshold: float = 0.80
    downgrade_model: str = "gemini/gemini-3.5-flash-lite"

    # Enforcement & resilience policies
    # monitor = log/audit only (never blocks); redact = scrub PII + audit; enforce = full circuit breaker + budgets + downgrade
    enforcement_mode: str = "enforce"
    pii_action: str = "mask"  # mask | block (when block + enforce mode, rejects prompts containing sensitive data)
    block_uninspectable_content: bool = False  # when True + enforce mode, blocks images/files/audio parts
    custom_sensitive_keywords: str = ""  # comma-separated company project names or document labels
    fail_mode: str = "open"  # open | closed (behavior if Redis is unavailable)

    # Redis & cache
    redis_url: str = "redis://localhost:6379/0"
    cache_ttl_seconds: int = 3600

    # Supabase (optional persistent logging & workspace config)
    supabase_url: str = ""
    supabase_key: str = ""
    supabase_service_key: str = ""

    # Budget & token defaults (USD + tokens; 0 token limit = unlimited)
    default_daily_budget: float = 10.00
    default_monthly_budget: float = 100.00
    default_daily_token_limit: int = 0
    default_monthly_token_limit: int = 0
    model_pricing_path: str = "app/model_pricing.json"

    # Guardrails & agent loop circuit breaker
    enable_secret_scrubbing: bool = True
    enable_loop_detection: bool = True
    max_recent_requests: int = 20
    loop_similarity_threshold: float = 0.92
    max_calls_per_minute: int = 30

    # Optional alerting
    slack_webhook_url: str = ""
    usd_to_inr_rate: float = 92.34

    class Config:
        env_file = ".env"
        extra = "ignore"

    def get_fallback_chain(self) -> list[str]:
        return [m.strip() for m in self.fallback_models.split(",") if m.strip()]

    def get_workspace_key_map(self) -> dict[str, str]:
        mapping: dict[str, str] = {}
        for pair in self.workspace_api_keys.split(","):
            if ":" in pair:
                k, ws = pair.split(":", 1)
                if k.strip() and ws.strip():
                    mapping[k.strip()] = ws.strip()
        return mapping

    def get_custom_keywords(self) -> list[str]:
        return [kw.strip() for kw in self.custom_sensitive_keywords.split(",") if kw.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
