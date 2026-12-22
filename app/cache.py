import hashlib
import json
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
import redis
from app.config import get_settings

_redis_client: redis.Redis | None = None
_redis_available: bool | None = None

# In-memory fallback stores (used automatically when local Redis is unavailable)
_mem_cache: dict[str, tuple[float, str]] = {}
_mem_loop_hashes: dict[str, deque] = defaultdict(lambda: deque(maxlen=50))
_mem_session_timestamps: dict[str, deque] = defaultdict(deque)
_mem_spend: dict[str, float] = defaultdict(float)
_mem_paused: dict[str, bool] = {}
_mem_mode: dict[str, str] = {}
VALID_ENFORCEMENT_MODES = ("monitor", "redact", "enforce")
_mem_audit: dict[str, dict] = defaultdict(
    lambda: {
        "total_requests": 0,
        "cache_hits": 0,
        "estimated_cache_savings_usd": 0.0,
        "loop_savings_usd": 0.0,
        "avoidable_extra_spend_usd": 0.0,
        "loops_blocked": 0,
        "pii_detections": 0,
        "auto_downgrades": 0,
        "fallbacks_used": 0,
        "total_spend_usd": 0.0,
        "provider_counts": defaultdict(int),
        "model_counts": defaultdict(int),
    }
)


def reset_memory_state() -> None:
    """Clear in-memory fallback stores (primarily for unit tests)."""
    _mem_cache.clear()
    _mem_loop_hashes.clear()
    _mem_session_timestamps.clear()
    _mem_spend.clear()
    _mem_paused.clear()
    _mem_mode.clear()
    _mem_audit.clear()


def get_redis() -> redis.Redis | None:
    global _redis_client, _redis_available
    if _redis_available is False:
        return None
    if _redis_client is None:
        settings = get_settings()
        try:
            client = redis.Redis.from_url(
                settings.redis_url,
                decode_responses=True,
                socket_connect_timeout=0.3,
                socket_timeout=0.3,
            )
            client.ping()
            _redis_client = client
            _redis_available = True
        except Exception:
            _redis_available = False
            return None
    return _redis_client


def cache_key(workspace_id: str, model: str, messages: list) -> str:
    payload = json.dumps(
        {"workspace": workspace_id, "model": model, "messages": messages},
        sort_keys=True,
    )
    return f"cc:cache:{hashlib.sha256(payload.encode()).hexdigest()}"


def get_cached(workspace_id: str, model: str, messages: list) -> dict | None:
    key = cache_key(workspace_id, model, messages)
    r = get_redis()
    if r is not None:
        try:
            val = r.get(key)
            return json.loads(val) if val else None
        except Exception:
            pass

    entry = _mem_cache.get(key)
    if entry:
        expires_at, raw = entry
        if time.time() < expires_at:
            return json.loads(raw)
        _mem_cache.pop(key, None)
    return None


def set_cached(
    workspace_id: str,
    model: str,
    messages: list,
    response: dict,
    ttl: int | None = None,
) -> None:
    settings = get_settings()
    ttl_sec = ttl or settings.cache_ttl_seconds
    key = cache_key(workspace_id, model, messages)
    serialized = json.dumps(response)

    r = get_redis()
    if r is not None:
        try:
            r.setex(key, ttl_sec, serialized)
            return
        except Exception:
            pass

    _mem_cache[key] = (time.time() + ttl_sec, serialized)


def _day_month_keys(workspace_id: str) -> tuple[str, str]:
    now = datetime.now(timezone.utc)
    day_key = f"cc:spend:day:{workspace_id}:{now.strftime('%Y-%m-%d')}"
    month_key = f"cc:spend:month:{workspace_id}:{now.strftime('%Y-%m')}"
    return day_key, month_key


def get_spend(workspace_id: str) -> tuple[float, float]:
    """Return (daily_spend_usd, monthly_spend_usd) for a workspace."""
    day_key, month_key = _day_month_keys(workspace_id)
    r = get_redis()
    if r is not None:
        try:
            d_val = float(r.get(day_key) or 0.0)
            m_val = float(r.get(month_key) or 0.0)
            return round(d_val, 8), round(m_val, 8)
        except Exception:
            pass

    return round(_mem_spend[day_key], 8), round(_mem_spend[month_key], 8)


def add_spend(workspace_id: str, cost_usd: float) -> tuple[float, float]:
    """Increment daily and monthly spend and return updated totals."""
    if cost_usd <= 0:
        return get_spend(workspace_id)

    day_key, month_key = _day_month_keys(workspace_id)
    r = get_redis()
    if r is not None:
        try:
            pipe = r.pipeline()
            pipe.incrbyfloat(day_key, cost_usd)
            pipe.expire(day_key, 86400 * 2)
            pipe.incrbyfloat(month_key, cost_usd)
            pipe.expire(month_key, 86400 * 35)
            d_val, _, m_val, _ = pipe.execute()
            return round(float(d_val), 8), round(float(m_val), 8)
        except Exception:
            pass

    _mem_spend[day_key] += cost_usd
    _mem_spend[month_key] += cost_usd
    return round(_mem_spend[day_key], 8), round(_mem_spend[month_key], 8)


def _record_request_hash(workspace_id: str, message_hash: str) -> list[str]:
    settings = get_settings()
    key = f"cc:loop:{workspace_id}"
    r = get_redis()
    if r is not None:
        try:
            r.rpush(key, message_hash)
            r.ltrim(key, -settings.max_recent_requests, -1)
            r.expire(key, 3600)
            return r.lrange(key, 0, -1)
        except Exception:
            pass

    dq = _mem_loop_hashes[key]
    dq.append(message_hash)
    while len(dq) > settings.max_recent_requests:
        dq.popleft()
    return list(dq)


def _check_session_velocity(workspace_id: str, session_id: str | None) -> bool:
    """Detect high-velocity agent loops (> max_calls_per_minute in a 60s sliding window)."""
    settings = get_settings()
    if not session_id:
        return False

    now = time.time()
    cutoff = now - 60.0
    key = f"cc:vel:{workspace_id}:{session_id}"

    r = get_redis()
    if r is not None:
        try:
            pipe = r.pipeline()
            pipe.zremrangebyscore(key, 0, cutoff)
            pipe.zadd(key, {f"{now}": now})
            pipe.zcard(key)
            pipe.expire(key, 120)
            _, _, count, _ = pipe.execute()
            return int(count) > settings.max_calls_per_minute
        except Exception:
            pass

    dq = _mem_session_timestamps[key]
    dq.append(now)
    while dq and dq[0] < cutoff:
        dq.popleft()
    return len(dq) > settings.max_calls_per_minute


def check_runaway_loop(
    workspace_id: str,
    message_hash: str,
    session_id: str | None = None,
) -> tuple[bool, str]:
    """
    Two-layer agent circuit breaker:
    1. Session velocity cap (catches fast tool-calling loops with changing payloads)
    2. Repeated identical prompt ratio
    """
    settings = get_settings()
    if not settings.enable_loop_detection:
        return False, "OK"

    if _check_session_velocity(workspace_id, session_id):
        return (
            True,
            f"Runaway agent velocity loop detected for session '{session_id}': exceeded {settings.max_calls_per_minute} calls/min",
        )

    recent = _record_request_hash(workspace_id, message_hash)
    if len(recent) >= 5:
        matches = sum(1 for h in recent if h == message_hash)
        if matches / len(recent) >= settings.loop_similarity_threshold:
            return True, "Runaway agent loop detected: repeated identical prompt pattern blocked"

    return False, "OK"


def is_runaway_loop(workspace_id: str, message_hash: str) -> bool:
    blocked, _ = check_runaway_loop(workspace_id, message_hash)
    return blocked


def record_audit_event(
    workspace_id: str,
    *,
    cached: bool = False,
    cache_savings_usd: float = 0.0,
    loop_blocked: bool = False,
    loop_savings_usd: float = 0.0,
    avoidable_extra_spend_usd: float = 0.0,
    pii_count: int = 0,
    auto_downgraded: bool = False,
    fallback_used: bool = False,
    spend_usd: float = 0.0,
    provider: str | None = None,
    model: str | None = None,
) -> None:
    # Persist restart-proof counters in Redis hash when Redis is connected
    r = get_redis()
    if r is not None:
        try:
            key = f"cc:audit:{workspace_id}"
            pipe = r.pipeline()
            pipe.hincrby(key, "total_requests", 1)
            if cached:
                pipe.hincrby(key, "cache_hits", 1)
                if cache_savings_usd > 0:
                    pipe.hincrbyfloat(key, "estimated_cache_savings_usd", cache_savings_usd)
            if loop_blocked:
                pipe.hincrby(key, "loops_blocked", 1)
                if loop_savings_usd > 0:
                    pipe.hincrbyfloat(key, "loop_savings_usd", loop_savings_usd)
            if avoidable_extra_spend_usd > 0:
                pipe.hincrbyfloat(key, "avoidable_extra_spend_usd", avoidable_extra_spend_usd)
            if pii_count > 0:
                pipe.hincrby(key, "pii_detections", pii_count)
            if auto_downgraded:
                pipe.hincrby(key, "auto_downgrades", 1)
            if fallback_used:
                pipe.hincrby(key, "fallbacks_used", 1)
            if spend_usd > 0:
                pipe.hincrbyfloat(key, "total_spend_usd", spend_usd)
            pipe.execute()
            return
        except Exception:
            pass

    # Local dev in-memory fallback when Redis is not running
    stats = _mem_audit[workspace_id]
    stats["total_requests"] += 1
    if cached:
        stats["cache_hits"] += 1
        stats["estimated_cache_savings_usd"] += cache_savings_usd
    if loop_blocked:
        stats["loops_blocked"] += 1
        stats["loop_savings_usd"] += loop_savings_usd
    if avoidable_extra_spend_usd > 0:
        stats["avoidable_extra_spend_usd"] += avoidable_extra_spend_usd
    if pii_count > 0:
        stats["pii_detections"] += pii_count
    if auto_downgraded:
        stats["auto_downgrades"] += 1
    if fallback_used:
        stats["fallbacks_used"] += 1
    if spend_usd > 0:
        stats["total_spend_usd"] += spend_usd
    if provider:
        stats["provider_counts"][provider] += 1
    if model:
        stats["model_counts"][model] += 1


def set_workspace_paused(workspace_id: str, paused: bool) -> bool:
    key = f"cc:paused:{workspace_id}"
    r = get_redis()
    if r is not None:
        try:
            if paused:
                r.set(key, "1")
            else:
                r.delete(key)
            return paused
        except Exception:
            pass
    _mem_paused[workspace_id] = paused
    return paused


def is_workspace_paused(workspace_id: str) -> bool:
    key = f"cc:paused:{workspace_id}"
    r = get_redis()
    if r is not None:
        try:
            return r.get(key) == "1"
        except Exception:
            pass
    return bool(_mem_paused.get(workspace_id, False))


def get_waste_audit_summary(workspace_id: str) -> dict:
    settings = get_settings()
    daily_spend, monthly_spend = get_spend(workspace_id)
    rate = settings.usd_to_inr_rate

    total_requests = 0
    cache_hits = 0
    cache_savings = 0.0
    loop_savings = 0.0
    avoidable_extra = 0.0
    total_spend = 0.0
    loops_blocked = 0
    pii_detections = 0
    auto_downgrades = 0
    fallbacks_used = 0
    provider_counts: dict = {}
    model_counts: dict = {}

    loaded_from_redis = False
    r = get_redis()
    if r is not None:
        try:
            raw = r.hgetall(f"cc:audit:{workspace_id}") or {}
            total_requests = int(raw.get("total_requests", 0))
            cache_hits = int(raw.get("cache_hits", 0))
            cache_savings = round(float(raw.get("estimated_cache_savings_usd", 0.0)), 6)
            loop_savings = round(float(raw.get("loop_savings_usd", 0.0)), 6)
            avoidable_extra = round(float(raw.get("avoidable_extra_spend_usd", 0.0)), 6)
            total_spend = round(float(raw.get("total_spend_usd", 0.0)), 6)
            loops_blocked = int(raw.get("loops_blocked", 0))
            pii_detections = int(raw.get("pii_detections", 0))
            auto_downgrades = int(raw.get("auto_downgrades", 0))
            fallbacks_used = int(raw.get("fallbacks_used", 0))
            loaded_from_redis = True
        except Exception:
            pass

    if not loaded_from_redis:
        stats = _mem_audit[workspace_id]
        total_requests = stats["total_requests"]
        cache_hits = stats["cache_hits"]
        cache_savings = round(stats["estimated_cache_savings_usd"], 6)
        loop_savings = round(stats["loop_savings_usd"], 6)
        avoidable_extra = round(stats["avoidable_extra_spend_usd"], 6)
        total_spend = round(stats["total_spend_usd"], 6)
        loops_blocked = stats["loops_blocked"]
        pii_detections = stats["pii_detections"]
        auto_downgrades = stats["auto_downgrades"]
        fallbacks_used = stats["fallbacks_used"]
        provider_counts = dict(stats["provider_counts"])
        model_counts = dict(stats["model_counts"])

    total_savings = round(cache_savings + loop_savings + avoidable_extra, 6)

    return {
        "workspace_id": workspace_id,
        "paused": is_workspace_paused(workspace_id),
        "enforcement_mode": get_enforcement_mode(),
        "total_requests": total_requests,
        "cache_hits": cache_hits,
        "cache_hit_rate_pct": round((cache_hits / total_requests) * 100, 1)
        if total_requests
        else 0.0,
        "daily_spend_usd": daily_spend,
        "daily_spend_inr": round(daily_spend * rate, 2),
        "monthly_spend_usd": monthly_spend,
        "monthly_spend_inr": round(monthly_spend * rate, 2),
        "total_spend_usd": total_spend,
        "total_spend_inr": round(total_spend * rate, 2),
        "estimated_cache_savings_usd": cache_savings,
        "estimated_cache_savings_inr": round(cache_savings * rate, 2),
        "loop_savings_usd": loop_savings,
        "loop_savings_inr": round(loop_savings * rate, 2),
        "avoidable_extra_spend_usd": avoidable_extra,
        "avoidable_extra_spend_inr": round(avoidable_extra * rate, 2),
        "total_savings_usd": total_savings,
        "total_savings_inr": round(total_savings * rate, 2),
        "loops_blocked": loops_blocked,
        "pii_detections": pii_detections,
        "auto_downgrades": auto_downgrades,
        "fallbacks_used": fallbacks_used,
        "provider_counts": provider_counts,
        "model_counts": model_counts,
    }


def get_enforcement_mode() -> str:
    """Return the active enforcement mode (monitor, redact, enforce)."""
    r = get_redis()
    if r is not None:
        try:
            val = r.get("cc:config:enforcement_mode")
            if val and val.lower() in VALID_ENFORCEMENT_MODES:
                return val.lower()
        except Exception:
            pass
    mem_val = _mem_mode.get("mode")
    if mem_val and mem_val in VALID_ENFORCEMENT_MODES:
        return mem_val
    return get_settings().enforcement_mode.lower()


def set_enforcement_mode(mode: str) -> str:
    """Persist a live enforcement mode override (no restart needed)."""
    clean = mode.strip().lower()
    if clean not in VALID_ENFORCEMENT_MODES:
        raise ValueError(f"Invalid mode: {mode}")
    r = get_redis()
    if r is not None:
        try:
            r.set("cc:config:enforcement_mode", clean)
        except Exception:
            pass
    _mem_mode["mode"] = clean
    return clean
