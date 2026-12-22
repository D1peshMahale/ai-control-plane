from functools import lru_cache
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    app_env: str = "development"
    port: int = 8000
    secret_key: str = "dev-secret-key"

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
    fail_mode: str = "open"  # open | closed (behavior if Redis is unavailable)

    # Redis & cache
    redis_url: str = "redis://localhost:6379/0"
    cache_ttl_seconds: int = 3600

    # Supabase (optional persistent logging & workspace config)
    supabase_url: str = ""
    supabase_key: str = ""
    supabase_service_key: str = ""

    # Budget defaults (USD)
    default_daily_budget: float = 10.00
    default_monthly_budget: float = 100.00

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


@lru_cache
def get_settings() -> Settings:
    return Settings()
