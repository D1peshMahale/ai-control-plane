import hashlib
import json
import threading
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone
import redis
from app.config import get_settings

_redis_client: redis.Redis | None = None
_redis_last_fail_ts: float = 0.0
_mem_lock = threading.Lock()

# Atomic check-and-increment Lua script for budget reservation (avoids parallel race/rollback)
_RESERVE_BUDGET_LUA = """
local day_key = KEYS[1]
local month_key = KEYS[2]
local est = tonumber(ARGV[1])
local day_limit = tonumber(ARGV[2])
local month_limit = tonumber(ARGV[3])
local day_ttl = tonumber(ARGV[4])
local month_ttl = tonumber(ARGV[5])

local cur_day = tonumber(redis.call('GET', day_key) or '0')
local cur_month = tonumber(redis.call('GET', month_key) or '0')

if (cur_day + est) > day_limit then
    return {0, 'DAILY'}
end
if (cur_month + est) > month_limit then
    return {0, 'MONTHLY'}
end

redis.call('INCRBYFLOAT', day_key, est)
redis.call('EXPIRE', day_key, day_ttl)
redis.call('INCRBYFLOAT', month_key, est)
redis.call('EXPIRE', month_key, month_ttl)
return {1, 'OK'}
"""

# Atomic multi-scope (workspace -> customer -> agent) check-and-increment Lua script.
# All scopes succeed together or none are incremented (prevents parent-cap overshoot).
_RESERVE_HIERARCHICAL_BUDGET_LUA = """
local est = tonumber(ARGV[1])
local day_ttl = tonumber(ARGV[2])
local month_ttl = tonumber(ARGV[3])
local count = tonumber(ARGV[4])

for i = 0, count - 1 do
    local dk = KEYS[i * 2 + 1]
    local mk = KEYS[i * 2 + 2]
    local dlim = tonumber(ARGV[5 + i * 3])
    local mlim = tonumber(ARGV[5 + i * 3 + 1])
    local label = ARGV[5 + i * 3 + 2]

    local cur_d = tonumber(redis.call('GET', dk) or '0')
    local cur_m = tonumber(redis.call('GET', mk) or '0')

    if dlim > 0 and (cur_d + est) > (dlim + 1e-9) then
        return {0, label, 'DAILY'}
    end
    if mlim > 0 and (cur_m + est) > (mlim + 1e-9) then
        return {0, label, 'MONTHLY'}
    end
end

for i = 0, count - 1 do
    local dk = KEYS[i * 2 + 1]
    local mk = KEYS[i * 2 + 2]
    redis.call('INCRBYFLOAT', dk, est)
    redis.call('EXPIRE', dk, day_ttl)
    redis.call('INCRBYFLOAT', mk, est)
    redis.call('EXPIRE', mk, month_ttl)
end
return {1, 'OK', 'OK'}
"""

# In-memory fallback stores
_mem_cache: dict[str, tuple[float, str]] = {}
_mem_loop_hashes: dict[str, deque] = defaultdict(lambda: deque(maxlen=50))
_mem_session_timestamps: dict[str, deque] = defaultdict(deque)
_mem_rate_timestamps: dict[str, deque] = defaultdict(deque)
_mem_spend: dict[str, float] = defaultdict(float)
_mem_tokens: dict[str, int] = defaultdict(int)
_mem_paused: dict[str, bool] = {}
_mem_mode: dict[str, str] = {}
_mem_overrides: dict[str, dict] = {}
_mem_compliance_logs: dict[str, deque] = defaultdict(lambda: deque(maxlen=1000))
_mem_compliance_last_hash: dict[str, str] = {}
_mem_provider_failures: dict[str, int] = defaultdict(int)
_mem_provider_open_until: dict[str, float] = {}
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
    with _mem_lock:
        _mem_cache.clear()
        _mem_loop_hashes.clear()
        _mem_session_timestamps.clear()
        _mem_rate_timestamps.clear()
        _mem_spend.clear()
        _mem_tokens.clear()
        _mem_paused.clear()
        _mem_mode.clear()
        _mem_overrides.clear()
        _mem_compliance_logs.clear()
        _mem_compliance_last_hash.clear()
        _mem_provider_failures.clear()
        _mem_provider_open_until.clear()
        _mem_audit.clear()


def _handle_redis_unavailable() -> None:
    """Refuse silent in-memory fallback in production unless explicitly opted in."""
    settings = get_settings()
    if settings.is_production() and not settings.allow_in_memory_prod:
        raise RuntimeError(
            "Redis is unavailable in production and silent in-memory fallback is disabled. "
            "Configure REDIS_URL or explicitly set ALLOW_IN_MEMORY_PROD=true for single-instance demos."
        )


def get_redis() -> redis.Redis | None:
    global _redis_client, _redis_last_fail_ts
    settings = get_settings()
    if _redis_client is not None:
        return _redis_client

    # Retry cooldown instead of permanently locking Redis offline after a single blip
    now = time.time()
    if _redis_last_fail_ts and (now - _redis_last_fail_ts) < settings.redis_retry_interval_seconds:
        _handle_redis_unavailable()
        return None

    try:
        client = redis.Redis.from_url(
            settings.redis_url,
            decode_responses=True,
            socket_connect_timeout=0.3,
            socket_timeout=0.3,
        )
        client.ping()
        _redis_client = client
        _redis_last_fail_ts = 0.0
        return _redis_client
    except Exception:
        _redis_client = None
        _redis_last_fail_ts = now
        _handle_redis_unavailable()
        return None


def _mark_redis_failed() -> None:
    global _redis_client, _redis_last_fail_ts
    _redis_client = None
    _redis_last_fail_ts = time.time()


def check_fail_mode_backend() -> tuple[bool, str]:
    """Enforce fail_mode='closed' or production Redis requirement when Redis is unavailable."""
    settings = get_settings()
    try:
        r = get_redis()
    except RuntimeError as exc:
        return False, str(exc)
    if settings.fail_mode.lower() == "closed" and r is None:
        return False, "Control plane fail_mode is closed and Redis backend is unavailable"
    return True, "OK"


# --- Per-provider circuit breaker ---

def is_provider_open(provider: str) -> bool:
    """Return True if a provider's circuit breaker is currently open (temporarily bypassed)."""
    key = f"cc:breaker:open:{provider}"
    r = get_redis()
    if r is not None:
        try:
            return r.exists(key) == 1
        except Exception:
            _mark_redis_failed()
    with _mem_lock:
        open_until = _mem_provider_open_until.get(provider, 0.0)
        if open_until > time.time():
            return True
        _mem_provider_open_until.pop(provider, None)
        return False


def record_provider_failure(provider: str) -> None:
    """Increment consecutive failures and open the provider breaker once threshold is hit."""
    settings = get_settings()
    threshold = max(1, settings.provider_breaker_threshold)
    cooldown = max(5, settings.provider_breaker_cooldown_seconds)
    fail_key = f"cc:breaker:fail:{provider}"
    open_key = f"cc:breaker:open:{provider}"
    r = get_redis()
    if r is not None:
        try:
            count = r.incr(fail_key)
            r.expire(fail_key, cooldown * 2)
            if int(count) >= threshold:
                r.setex(open_key, cooldown, "1")
                r.delete(fail_key)
            return
        except Exception:
            _mark_redis_failed()
    with _mem_lock:
        _mem_provider_failures[provider] += 1
        if _mem_provider_failures[provider] >= threshold:
            _mem_provider_open_until[provider] = time.time() + cooldown
            _mem_provider_failures[provider] = 0


def record_provider_success(provider: str) -> None:
    """Reset consecutive failure count after a successful provider call."""
    r = get_redis()
    if r is not None:
        try:
            r.delete(f"cc:breaker:fail:{provider}")
            return
        except Exception:
            _mark_redis_failed()
    with _mem_lock:
        _mem_provider_failures[provider] = 0


# --- Response Cache ---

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
            _mark_redis_failed()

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
            _mark_redis_failed()

    _mem_cache[key] = (time.time() + ttl_sec, serialized)


# --- Spend, Atomic Reservation & Tokens ---

def _day_month_keys(workspace_id: str, prefix: str = "spend") -> tuple[str, str]:
    now = datetime.now(timezone.utc)
    day_key = f"cc:{prefix}:day:{workspace_id}:{now.strftime('%Y-%m-%d')}"
    month_key = f"cc:{prefix}:month:{workspace_id}:{now.strftime('%Y-%m')}"
    return day_key, month_key


def get_spend(workspace_id: str) -> tuple[float, float]:
    day_key, month_key = _day_month_keys(workspace_id, "spend")
    r = get_redis()
    if r is not None:
        try:
            d_val = float(r.get(day_key) or 0.0)
            m_val = float(r.get(month_key) or 0.0)
            return round(d_val, 8), round(m_val, 8)
        except Exception:
            _mark_redis_failed()

    with _mem_lock:
        return round(_mem_spend[day_key], 8), round(_mem_spend[month_key], 8)


def add_spend(workspace_id: str, cost_usd: float) -> tuple[float, float]:
    if cost_usd == 0:
        return get_spend(workspace_id)

    day_key, month_key = _day_month_keys(workspace_id, "spend")
    r = get_redis()
    if r is not None:
        try:
            pipe = r.pipeline()
            pipe.incrbyfloat(day_key, cost_usd)
            pipe.expire(day_key, 86400 * 2)
            pipe.incrbyfloat(month_key, cost_usd)
            pipe.expire(month_key, 86400 * 35)
            d_val, _, m_val, _ = pipe.execute()
            return round(max(0.0, float(d_val)), 8), round(max(0.0, float(m_val)), 8)
        except Exception:
            _mark_redis_failed()

    with _mem_lock:
        _mem_spend[day_key] = max(0.0, _mem_spend[day_key] + cost_usd)
        _mem_spend[month_key] = max(0.0, _mem_spend[month_key] + cost_usd)
        return round(_mem_spend[day_key], 8), round(_mem_spend[month_key], 8)


def reserve_budget(
    workspace_id: str,
    est_cost_usd: float,
    daily_limit: float,
    monthly_limit: float,
) -> tuple[bool, str]:
    """Atomically check and reserve budget using Lua on Redis (or lock in-memory)."""
    if est_cost_usd <= 0:
        return True, "OK"

    day_key, month_key = _day_month_keys(workspace_id, "spend")
    r = get_redis()
    if r is not None:
        try:
            allowed, reason = r.eval(
                _RESERVE_BUDGET_LUA,
                2,
                day_key,
                month_key,
                est_cost_usd,
                daily_limit,
                monthly_limit,
                86400 * 2,
                86400 * 35,
            )
            if int(allowed) == 1:
                return True, "OK"
            if reason == "DAILY":
                return False, f"Daily budget limit (${daily_limit:.2f}) exceeded by concurrent request"
            return False, f"Monthly budget limit (${monthly_limit:.2f}) exceeded by concurrent request"
        except Exception:
            _mark_redis_failed()

    with _mem_lock:
        cur_d = _mem_spend[day_key]
        cur_m = _mem_spend[month_key]
        if (cur_d + est_cost_usd) > daily_limit:
            return False, f"Daily budget limit (${daily_limit:.2f}) exceeded by concurrent request"
        if (cur_m + est_cost_usd) > monthly_limit:
            return False, f"Monthly budget limit (${monthly_limit:.2f}) exceeded by concurrent request"
        _mem_spend[day_key] = cur_d + est_cost_usd
        _mem_spend[month_key] = cur_m + est_cost_usd
        return True, "OK"


def settle_budget_reservation(workspace_id: str, reserved_usd: float, actual_usd: float) -> None:
    delta = round(actual_usd - reserved_usd, 8)
    if delta != 0:
        add_spend(workspace_id, delta)


def reserve_hierarchical_budget(
    scopes: list[tuple[str, str, float, float]],
    est_cost_usd: float,
) -> tuple[bool, str]:
    """
    Atomically check and reserve spend across nested scopes (workspace -> customer -> agent).
    Each tuple in `scopes` is (scope_id, label, daily_limit_usd, monthly_limit_usd).
    A limit <= 0 means no cap at that level (still tracks spend).
    All levels succeed together or zero levels are incremented.
    """
    if est_cost_usd <= 0 or not scopes:
        return True, "OK"

    keys: list[str] = []
    args: list[str | float | int] = [est_cost_usd, 86400 * 2, 86400 * 35, len(scopes)]
    for scope_id, label, dlim, mlim in scopes:
        dk, mk = _day_month_keys(scope_id, "spend")
        keys.extend([dk, mk])
        args.extend([float(dlim or 0.0), float(mlim or 0.0), label])

    r = get_redis()
    if r is not None:
        try:
            res = r.eval(_RESERVE_HIERARCHICAL_BUDGET_LUA, len(keys), *keys, *args)
            if int(res[0]) == 1:
                return True, "OK"
            failed_label = res[1].decode() if isinstance(res[1], bytes) else str(res[1])
            failed_period = res[2].decode() if isinstance(res[2], bytes) else str(res[2])
            return False, f"{failed_label} {failed_period.lower()} budget cap exceeded"
        except Exception:
            _mark_redis_failed()

    with _mem_lock:
        resolved: list[tuple[str, str, str, float, float]] = []
        for scope_id, label, dlim, mlim in scopes:
            dk, mk = _day_month_keys(scope_id, "spend")
            cur_d = _mem_spend[dk]
            cur_m = _mem_spend[mk]
            if dlim > 0 and (cur_d + est_cost_usd) > (dlim + 1e-9):
                return False, f"{label} daily budget cap (${dlim:.2f}) exceeded"
            if mlim > 0 and (cur_m + est_cost_usd) > (mlim + 1e-9):
                return False, f"{label} monthly budget cap (${mlim:.2f}) exceeded"
            resolved.append((dk, mk, label, dlim, mlim))
        for dk, mk, _, _, _ in resolved:
            _mem_spend[dk] = round(_mem_spend[dk] + est_cost_usd, 8)
            _mem_spend[mk] = round(_mem_spend[mk] + est_cost_usd, 8)
        return True, "OK"


def settle_hierarchical_budget(
    scope_ids: list[str],
    reserved_usd: float,
    actual_usd: float,
) -> None:
    """Reconcile estimated vs actual spend across all nested scopes."""
    delta = round(actual_usd - reserved_usd, 8)
    if delta == 0:
        return
    for sid in scope_ids:
        add_spend(sid, delta)


def get_tokens(workspace_id: str) -> tuple[int, int]:
    day_key, month_key = _day_month_keys(workspace_id, "tokens")
    r = get_redis()
    if r is not None:
        try:
            return int(r.get(day_key) or 0), int(r.get(month_key) or 0)
        except Exception:
            _mark_redis_failed()
    with _mem_lock:
        return int(_mem_tokens[day_key]), int(_mem_tokens[month_key])


def add_tokens(workspace_id: str, tokens: int) -> tuple[int, int]:
    if tokens <= 0:
        return get_tokens(workspace_id)
    day_key, month_key = _day_month_keys(workspace_id, "tokens")
    r = get_redis()
    if r is not None:
        try:
            pipe = r.pipeline()
            pipe.incrby(day_key, tokens)
            pipe.expire(day_key, 86400 * 2)
            pipe.incrby(month_key, tokens)
            pipe.expire(month_key, 86400 * 35)
            d_val, _, m_val, _ = pipe.execute()
            return int(d_val), int(m_val)
        except Exception:
            _mark_redis_failed()
    with _mem_lock:
        _mem_tokens[day_key] += tokens
        _mem_tokens[month_key] += tokens
        return int(_mem_tokens[day_key]), int(_mem_tokens[month_key])


def check_rate_limit(actor_key: str) -> tuple[bool, str]:
    """Per-key / per-workspace sliding-window rate limit with unique member IDs."""
    settings = get_settings()
    limit = settings.rate_limit_per_minute
    if limit <= 0:
        return True, "OK"

    now = time.time()
    cutoff = now - 60.0
    member = f"{now}:{uuid.uuid4().hex[:6]}"
    key = f"cc:ratelimit:{actor_key}"

    r = get_redis()
    if r is not None:
        try:
            pipe = r.pipeline()
            pipe.zremrangebyscore(key, 0, cutoff)
            pipe.zadd(key, {member: now})
            pipe.zcard(key)
            pipe.expire(key, 120)
            _, _, count, _ = pipe.execute()
            if int(count) > limit:
                return False, f"Rate limit exceeded ({limit} requests/minute)"
            return True, "OK"
        except Exception:
            _mark_redis_failed()

    with _mem_lock:
        dq = _mem_rate_timestamps[key]
        dq.append(now)
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) > limit:
            return False, f"Rate limit exceeded ({limit} requests/minute)"
    return True, "OK"


# --- Manager Override ---

def set_manager_override(
    workspace_id: str,
    manager_id: str,
    reason: str,
    ttl_minutes: int = 30,
) -> dict:
    ttl_sec = max(60, int(ttl_minutes) * 60)
    expires_at = time.time() + ttl_sec
    record = {
        "workspace_id": workspace_id,
        "manager_id": manager_id,
        "reason": reason,
        "expires_at": expires_at,
        "expires_at_iso": datetime.fromtimestamp(expires_at, tz=timezone.utc).isoformat(),
    }
    key = f"cc:override:{workspace_id}"
    r = get_redis()
    if r is not None:
        try:
            r.setex(key, ttl_sec, json.dumps(record))
        except Exception:
            _mark_redis_failed()
    with _mem_lock:
        _mem_overrides[workspace_id] = record
    record_compliance_event(
        workspace_id=workspace_id,
        actor=manager_id,
        data_types=[],
        action="manager_override_granted",
        detail=f"Override active for {ttl_minutes}m: {reason[:120]}",
    )
    return record


def get_active_override(workspace_id: str) -> dict | None:
    key = f"cc:override:{workspace_id}"
    r = get_redis()
    if r is not None:
        try:
            raw = r.get(key)
            if raw:
                rec = json.loads(raw)
                if float(rec.get("expires_at", 0)) > time.time():
                    return rec
        except Exception:
            _mark_redis_failed()
    with _mem_lock:
        rec = _mem_overrides.get(workspace_id)
        if rec:
            if float(rec.get("expires_at", 0)) > time.time():
                return rec
            _mem_overrides.pop(workspace_id, None)
    return None


# --- Per-Workspace Hash-Chained Compliance Logs ---

def record_compliance_event(
    workspace_id: str,
    *,
    actor: str = "anonymous",
    data_types: list[str] | None = None,
    action: str = "allowed",
    model: str = "",
    unknown_model: bool = False,
    detail: str = "",
    trace_id: str | None = None,
) -> dict:
    """
    Record tamper-evident, metadata-only audit event scoped per workspace.
    Links each record to prev_hash via SHA-256 so log tampering is detectable.
    NEVER stores raw prompts or raw sensitive text.
    """
    ws_key = f"cc:compliance:logs:{workspace_id}"
    hash_key = f"cc:compliance:lasthash:{workspace_id}"
    prev_hash = "0" * 64

    r = get_redis()
    if r is not None:
        try:
            stored = r.get(hash_key)
            if stored:
                prev_hash = stored
        except Exception:
            _mark_redis_failed()
    else:
        with _mem_lock:
            prev_hash = _mem_compliance_last_hash.get(workspace_id, "0" * 64)

    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "trace_id": trace_id or "",
        "workspace_id": workspace_id,
        "actor": actor,
        "data_types": sorted(set(data_types or [])),
        "action": action,
        "model": model,
        "unknown_model": unknown_model,
        "detail": detail[:200],
        "prev_hash": prev_hash,
    }
    canonical = json.dumps(event, sort_keys=True, separators=(",", ":"))
    event["record_hash"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    serialized = json.dumps(event)

    if r is not None:
        try:
            pipe = r.pipeline()
            pipe.lpush(ws_key, serialized)
            pipe.ltrim(ws_key, 0, 999)
            pipe.sadd("cc:compliance:workspaces", workspace_id)
            pipe.set(hash_key, event["record_hash"])
            pipe.execute()
        except Exception:
            _mark_redis_failed()

    with _mem_lock:
        _mem_compliance_logs[workspace_id].appendleft(event)
        _mem_compliance_last_hash[workspace_id] = event["record_hash"]
    return event


def get_compliance_events(
    *,
    workspace_id: str | None = None,
    action: str | None = None,
    data_type: str | None = None,
    limit: int = 100,
) -> list[dict]:
    """Filter per-workspace metadata-only compliance audit logs."""
    events: list[dict] = []
    r = get_redis()
    if r is not None:
        try:
            if workspace_id:
                raw_list = r.lrange(f"cc:compliance:logs:{workspace_id}", 0, 999)
                events = [json.loads(x) for x in raw_list]
            else:
                ws_list = sorted(r.smembers("cc:compliance:workspaces") or [])
                for ws in ws_list:
                    raw_list = r.lrange(f"cc:compliance:logs:{ws}", 0, 199)
                    events.extend(json.loads(x) for x in raw_list)
                events.sort(key=lambda e: e.get("timestamp", ""), reverse=True)
        except Exception:
            _mark_redis_failed()
            events = []

    if not events:
        with _mem_lock:
            if workspace_id:
                events = list(_mem_compliance_logs.get(workspace_id, ()))
            else:
                for dq in _mem_compliance_logs.values():
                    events.extend(list(dq))
                events.sort(key=lambda e: e.get("timestamp", ""), reverse=True)

    filtered: list[dict] = []
    for ev in events:
        if workspace_id and ev.get("workspace_id") != workspace_id:
            continue
        if action and ev.get("action") != action:
            continue
        if data_type and data_type not in (ev.get("data_types") or []):
            continue
        filtered.append(ev)
        if len(filtered) >= limit:
            break
    return filtered


# --- Two-Layer Runaway Loop Circuit Breaker ---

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
            _mark_redis_failed()

    dq = _mem_loop_hashes[key]
    dq.append(message_hash)
    while len(dq) > settings.max_recent_requests:
        dq.popleft()
    return list(dq)


def _check_session_velocity(workspace_id: str, session_id: str | None) -> bool:
    settings = get_settings()
    if not session_id:
        return False

    now = time.time()
    cutoff = now - 60.0
    member = f"{now}:{uuid.uuid4().hex[:6]}"
    key = f"cc:vel:{workspace_id}:{session_id}"

    r = get_redis()
    if r is not None:
        try:
            pipe = r.pipeline()
            pipe.zremrangebyscore(key, 0, cutoff)
            pipe.zadd(key, {member: now})
            pipe.zcard(key)
            pipe.expire(key, 120)
            _, _, count, _ = pipe.execute()
            return int(count) > settings.max_calls_per_minute
        except Exception:
            _mark_redis_failed()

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


# --- Audit Telemetry (Redis + In-Memory Parity) ---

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
            if provider:
                pipe.hincrby(f"cc:audit:{workspace_id}:providers", provider, 1)
            if model:
                pipe.hincrby(f"cc:audit:{workspace_id}:models", model, 1)
            pipe.execute()
            return
        except Exception:
            _mark_redis_failed()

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
            _mark_redis_failed()
    _mem_paused[workspace_id] = paused
    return paused


def is_workspace_paused(workspace_id: str) -> bool:
    key = f"cc:paused:{workspace_id}"
    r = get_redis()
    if r is not None:
        try:
            return r.get(key) == "1"
        except Exception:
            _mark_redis_failed()
    return bool(_mem_paused.get(workspace_id, False))


def get_waste_audit_summary(workspace_id: str) -> dict:
    settings = get_settings()
    daily_spend, monthly_spend = get_spend(workspace_id)
    daily_tokens, monthly_tokens = get_tokens(workspace_id)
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
    provider_counts: dict[str, int] = {}
    model_counts: dict[str, int] = {}

    loaded_from_redis = False
    r = get_redis()
    if r is not None:
        try:
            raw = r.hgetall(f"cc:audit:{workspace_id}") or {}
            raw_prov = r.hgetall(f"cc:audit:{workspace_id}:providers") or {}
            raw_mod = r.hgetall(f"cc:audit:{workspace_id}:models") or {}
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
            provider_counts = {k: int(v) for k, v in raw_prov.items()}
            model_counts = {k: int(v) for k, v in raw_mod.items()}
            loaded_from_redis = True
        except Exception:
            _mark_redis_failed()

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
        "active_override": get_active_override(workspace_id),
        "total_requests": total_requests,
        "cache_hits": cache_hits,
        "cache_hit_rate_pct": round((cache_hits / total_requests) * 100, 1)
        if total_requests
        else 0.0,
        "daily_spend_usd": daily_spend,
        "daily_spend_inr": round(daily_spend * rate, 2),
        "monthly_spend_usd": monthly_spend,
        "monthly_spend_inr": round(monthly_spend * rate, 2),
        "daily_tokens": daily_tokens,
        "monthly_tokens": monthly_tokens,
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
    r = get_redis()
    if r is not None:
        try:
            val = r.get("cc:config:enforcement_mode")
            if val and val.lower() in VALID_ENFORCEMENT_MODES:
                return val.lower()
        except Exception:
            _mark_redis_failed()
    mem_val = _mem_mode.get("mode")
    if mem_val and mem_val in VALID_ENFORCEMENT_MODES:
        return mem_val
    return get_settings().enforcement_mode.lower()


def set_enforcement_mode(mode: str) -> str:
    clean = mode.strip().lower()
    if clean not in VALID_ENFORCEMENT_MODES:
        raise ValueError(f"Invalid mode: {mode}")
    r = get_redis()
    if r is not None:
        try:
            r.set("cc:config:enforcement_mode", clean)
        except Exception:
            _mark_redis_failed()
    _mem_mode["mode"] = clean
    return clean
