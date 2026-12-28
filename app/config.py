from functools import lru_cache
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    app_env: str = "development"
    port: int = 8000
    secret_key: str = "dev-secret-key"

    # Security: Admin auth, dynamic persistent keys, legacy env keys, rate limits & payload cap
    # In production (APP_ENV=production), ADMIN_TOKEN and either dynamic keys or WORKSPACE_API_KEYS are required (fail-closed).
    admin_token: str = ""
    # Legacy env-var key map (deprecated in favor of dynamic keys in DB; kept for backward compatibility)
    # Format: "team_key_1:engineering,team_key_2:sales"
    workspace_api_keys: str = ""
    # Persistent key store: Postgres (DATABASE_URL) or Supabase on Render; SQLite (WAL) for self-hosted Docker
    database_url: str = ""
    keys_db_path: str = "data/dhm_keys.db"
    key_hash_pepper: str = ""  # Optional HMAC-SHA256 server-side pepper
    key_cache_ttl_seconds: int = 5  # Short Redis cache TTL; invalidated on revoke/rotate
    key_store_fail_mode: str = "closed"  # closed | open (behavior if key DB is unreachable)
    failed_auth_limit_per_minute: int = 15  # Per-IP and per-key-prefix sliding window (no hard lockout)
    max_tracked_identities: int = 500  # Cap distinct customer/agent IDs tracked per workspace
    max_request_bytes: int = 262144  # 256 KB max request payload
    rate_limit_per_minute: int = 60  # Per-key / per-workspace sliding-window rate limit

    # Legacy single-upstream defaults (backward compatibility)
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

    # Per-provider circuit breaker (skips dead/rate-limited providers temporarily)
    provider_breaker_threshold: int = 3
    provider_breaker_cooldown_seconds: int = 45

    # Enforcement & resilience policies
    enforcement_mode: str = "enforce"
    pii_action: str = "mask"  # mask | block
    block_uninspectable_content: bool = False
    custom_sensitive_keywords: str = ""
    fail_mode: str = "open"  # open | closed (behavior if Redis is unavailable)

    # Redis & cache
    redis_url: str = "redis://localhost:6379/0"
    redis_retry_interval_seconds: int = 15
    cache_ttl_seconds: int = 3600

    # Supabase (optional persistent logging & workspace config)
    supabase_url: str = ""
    supabase_key: str = ""
    supabase_service_key: str = ""

    # Budget & token defaults
    default_daily_budget: float = 10.00
    default_monthly_budget: float = 100.00
    default_daily_token_limit: int = 0
    default_monthly_token_limit: int = 0
    model_pricing_path: str = "app/model_pricing.json"

    # Guardrails & 3-layer agent loop circuit breaker
    enable_secret_scrubbing: bool = True
    enable_loop_detection: bool = True
    breaker_mode: str = "alert_only"  # alert_only | block
    breaker_window_seconds: int = 120
    breaker_similarity_threshold: float = 0.82
    breaker_repeat_limit: int = 3
    breaker_spend_velocity_window_seconds: int = 600
    breaker_max_session_spend_10m_usd: float = 2.0
    max_recent_requests: int = 20
    loop_similarity_threshold: float = 0.92
    max_calls_per_minute: int = 30

    # Optional alerting (Slack, Discord, or generic JSON webhook)
    slack_webhook_url: str = ""
    discord_webhook_url: str = ""
    alert_webhook_url: str = ""
    # Explicitly allow in-memory fallback in production (for free-tier demos only)
    allow_in_memory_prod: bool = False
    usd_to_inr_rate: float = 92.34

    class Config:
        env_file = ".env"
        extra = "ignore"

    def is_production(self) -> bool:
        return self.app_env.strip().lower() in ("production", "prod")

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
