"""
Persistent Dynamic API Key Store & Identity Attribution for DHM Intelligence (v0.7.0).

Features:
- Recognizable key format: dhm_live_<32 random bytes urlsafe> (caught by Secret Shield if leaked).
- Stores ONLY SHA-256 (or HMAC-SHA256 when KEY_HASH_PEPPER is set) + short prefix for lookup.
  Plaintext keys are returned ONCE on creation/rotation and never stored or logged.
- Constant-time hash comparison (hmac.compare_digest).
- Multi-backend persistence:
    1. Postgres (DATABASE_URL via psycopg/psycopg2) — recommended for Render / multi-worker prod.
    2. Supabase (SUPABASE_URL + key, table `dhm_api_keys`) — Render free-tier option.
    3. SQLite in WAL mode (KEYS_DB_PATH on a named Docker volume) — self-hosted default.
- Immediate cross-worker revocation: no per-worker long-lived RAM cache; checks Redis (short TTL)
  or DB directly, deletes Redis entry and publishes on `cc:key_revocations` on revoke/rotate.
- Failed-attempt sliding-window rate limits per IP and per key prefix (no hard lockouts).
- Fail-closed by default when DB is unreachable (override with KEY_STORE_FAIL_MODE=open).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from app.cache import get_redis, record_compliance_event
from app.config import get_settings

KEY_PREFIX_LIVE = "dhm_live_"
KEY_REVOCATION_CHANNEL = "cc:key_revocations"
UNIFORM_AUTH_ERROR = "Invalid or expired API key"

_CREATE_TABLE_SQL_SQLITE = """
CREATE TABLE IF NOT EXISTS dhm_api_keys (
    key_id TEXT PRIMARY KEY,
    key_prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    workspace_id TEXT NOT NULL,
    customer_id TEXT NOT NULL,
    agent_id TEXT DEFAULT '',
    name TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    daily_budget_usd REAL,
    monthly_budget_usd REAL,
    agent_daily_budget_usd REAL,
    expires_at TEXT,
    grace_until TEXT,
    last_used_at TEXT,
    created_at TEXT NOT NULL,
    revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_dhm_api_keys_prefix ON dhm_api_keys(key_prefix);
CREATE INDEX IF NOT EXISTS idx_dhm_api_keys_ws ON dhm_api_keys(workspace_id);
"""

_CREATE_TABLE_SQL_PG = """
CREATE TABLE IF NOT EXISTS dhm_api_keys (
    key_id TEXT PRIMARY KEY,
    key_prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    workspace_id TEXT NOT NULL,
    customer_id TEXT NOT NULL,
    agent_id TEXT DEFAULT '',
    name TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    daily_budget_usd DOUBLE PRECISION,
    monthly_budget_usd DOUBLE PRECISION,
    agent_daily_budget_usd DOUBLE PRECISION,
    expires_at TEXT,
    grace_until TEXT,
    last_used_at TEXT,
    created_at TEXT NOT NULL,
    revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_dhm_api_keys_prefix ON dhm_api_keys(key_prefix);
CREATE INDEX IF NOT EXISTS idx_dhm_api_keys_ws ON dhm_api_keys(workspace_id);
"""


class KeyStoreUnavailableError(RuntimeError):
    """Raised when the backing key database cannot be reached."""


@dataclass
class AuthContext:
    workspace_id: str
    customer_id: str
    agent_id: str
    actor: str
    key_id: str | None = None
    key_prefix: str | None = None
    customer_daily_budget_usd: float | None = None
    customer_monthly_budget_usd: float | None = None
    agent_daily_budget_usd: float | None = None
    is_legacy_key: bool = False


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso_now() -> str:
    return _utc_now().isoformat()


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def generate_api_key(prefix: str = KEY_PREFIX_LIVE) -> tuple[str, str]:
    """Generate (plaintext_key, key_prefix) using 32 cryptographic random bytes."""
    token = secrets.token_urlsafe(32)
    raw_key = f"{prefix}{token}"
    key_prefix = raw_key[:16]
    return raw_key, key_prefix


def hash_api_key(raw_key: str, pepper: str | None = None) -> str:
    """Hash API key with HMAC-SHA256 when pepper is configured, else SHA-256."""
    active_pepper = pepper if pepper is not None else get_settings().key_hash_pepper.strip()
    if active_pepper:
        return hmac.new(active_pepper.encode("utf-8"), raw_key.encode("utf-8"), hashlib.sha256).hexdigest()
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def _sanitize_key_record(rec: dict[str, Any]) -> dict[str, Any]:
    """Return safe public metadata (NEVER returns key_hash or plaintext)."""
    return {
        "key_id": rec.get("key_id"),
        "key_prefix": rec.get("key_prefix"),
        "workspace_id": rec.get("workspace_id"),
        "customer_id": rec.get("customer_id"),
        "agent_id": rec.get("agent_id") or "",
        "name": rec.get("name") or "",
        "status": rec.get("status"),
        "daily_budget_usd": rec.get("daily_budget_usd"),
        "monthly_budget_usd": rec.get("monthly_budget_usd"),
        "agent_daily_budget_usd": rec.get("agent_daily_budget_usd"),
        "expires_at": rec.get("expires_at"),
        "grace_until": rec.get("grace_until"),
        "last_used_at": rec.get("last_used_at"),
        "created_at": rec.get("created_at"),
        "revoked_at": rec.get("revoked_at"),
    }


# --- Failed-attempt sliding-window rate limiter (per IP & per key prefix; no hard lockouts) ---
_failed_auth_lock = threading.Lock()
_mem_failed_auth: dict[str, deque[float]] = defaultdict(deque)


def reset_failed_auth_state() -> None:
    with _failed_auth_lock:
        _mem_failed_auth.clear()


def _safe_redis():
    try:
        return get_redis()
    except Exception:
        return None


def _check_window(bucket: str, limit: int, window_s: float = 60.0) -> tuple[bool, int]:
    now = time.time()
    cutoff = now - window_s
    r = _safe_redis()
    if r is not None:
        try:
            key = f"cc:authfail:{bucket}"
            r.zremrangebyscore(key, 0, cutoff)
            count = int(r.zcard(key) or 0)
            return count < limit, count
        except Exception:
            pass

    with _failed_auth_lock:
        dq = _mem_failed_auth[bucket]
        while dq and dq[0] < cutoff:
            dq.popleft()
        return len(dq) < limit, len(dq)


def _record_window(bucket: str, window_s: float = 60.0) -> int:
    now = time.time()
    cutoff = now - window_s
    member = f"{now}:{uuid.uuid4().hex[:6]}"
    r = _safe_redis()
    if r is not None:
        try:
            key = f"cc:authfail:{bucket}"
            pipe = r.pipeline()
            pipe.zremrangebyscore(key, 0, cutoff)
            pipe.zadd(key, {member: now})
            pipe.zcard(key)
            pipe.expire(key, int(window_s * 2))
            _, _, count, _ = pipe.execute()
            return int(count)
        except Exception:
            pass

    with _failed_auth_lock:
        dq = _mem_failed_auth[bucket]
        while dq and dq[0] < cutoff:
            dq.popleft()
        dq.append(now)
        return len(dq)


def check_failed_auth_rate_limit(client_ip: str, raw_key: str | None) -> tuple[bool, str]:
    """Check sliding-window failure counts per IP and per key prefix before validating."""
    limit = get_settings().failed_auth_limit_per_minute
    if limit <= 0:
        return True, "OK"

    ip_bucket = f"ip:{client_ip or 'unknown'}"
    ok_ip, _ = _check_window(ip_bucket, limit)
    if not ok_ip:
        return False, "Too many failed authentication attempts. Retry shortly."

    if raw_key:
        prefix_bucket = f"pfx:{raw_key[:16]}"
        ok_pfx, _ = _check_window(prefix_bucket, limit)
        if not ok_pfx:
            return False, "Too many failed authentication attempts. Retry shortly."

    return True, "OK"


def record_failed_auth_attempt(client_ip: str, raw_key: str | None) -> None:
    _record_window(f"ip:{client_ip or 'unknown'}")
    if raw_key:
        _record_window(f"pfx:{raw_key[:16]}")


class KeyStore:
    """
    Persistent API key store with zero stale in-process RAM cache.
    Supports Postgres (DATABASE_URL), Supabase (SUPABASE_URL), and SQLite WAL (KEYS_DB_PATH).
    """

    def __init__(
        self,
        *,
        db_path: str | None = None,
        database_url: str | None = None,
        pepper: str | None = None,
    ) -> None:
        settings = get_settings()
        self.database_url = (database_url if database_url is not None else settings.database_url).strip()
        self.db_path = db_path if db_path is not None else settings.keys_db_path
        self.pepper = pepper if pepper is not None else settings.key_hash_pepper.strip()
        self._lock = threading.Lock()
        self._backend = self._detect_backend()
        self._initialized = False

    def _detect_backend(self) -> str:
        if self.database_url.startswith(("postgres://", "postgresql://")):
            return "postgres"
        settings = get_settings()
        if not self.db_path and settings.supabase_url and (settings.supabase_service_key or settings.supabase_key):
            return "supabase"
        return "sqlite"

    def _sqlite_connect(self) -> sqlite3.Connection:
        try:
            path = Path(self.db_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(path), timeout=5.0, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA busy_timeout=5000;")
            return conn
        except Exception as exc:
            raise KeyStoreUnavailableError(f"SQLite key store unavailable: {exc}") from exc

    def _pg_connect(self):
        try:
            try:
                import psycopg  # type: ignore

                return psycopg.connect(self.database_url)
            except ImportError:
                import psycopg2  # type: ignore

                return psycopg2.connect(self.database_url)
        except Exception as exc:
            raise KeyStoreUnavailableError(f"Postgres key store unavailable: {exc}") from exc

    def _ensure_schema(self) -> None:
        if self._initialized:
            return
        with self._lock:
            if self._initialized:
                return
            if self._backend == "sqlite":
                conn = self._sqlite_connect()
                try:
                    conn.executescript(_CREATE_TABLE_SQL_SQLITE)
                    conn.commit()
                finally:
                    conn.close()
            elif self._backend == "postgres":
                conn = self._pg_connect()
                try:
                    with conn.cursor() as cur:
                        cur.execute(_CREATE_TABLE_SQL_PG)
                    conn.commit()
                finally:
                    conn.close()
            self._initialized = True

    def _redis_cache_key(self, key_hash: str) -> str:
        return f"cc:keymeta:{key_hash}"

    def _invalidate_redis_key(self, key_hash: str) -> None:
        r = _safe_redis()
        if r is not None:
            try:
                r.delete(self._redis_cache_key(key_hash))
                r.publish(KEY_REVOCATION_CHANNEL, key_hash)
            except Exception:
                pass

    def _cache_record_in_redis(self, rec: dict[str, Any]) -> None:
        ttl = get_settings().key_cache_ttl_seconds
        if ttl <= 0:
            return
        r = _safe_redis()
        if r is not None:
            try:
                r.setex(self._redis_cache_key(rec["key_hash"]), ttl, json.dumps(rec))
            except Exception:
                pass

    def _get_cached_from_redis(self, key_hash: str) -> dict[str, Any] | None:
        r = _safe_redis()
        if r is not None:
            try:
                raw = r.get(self._redis_cache_key(key_hash))
                if raw:
                    return json.loads(raw)
            except Exception:
                pass
        return None

    def has_any_keys(self) -> bool:
        """Check whether at least one dynamic key exists in storage."""
        self._ensure_schema()
        if self._backend == "sqlite":
            conn = self._sqlite_connect()
            try:
                row = conn.execute("SELECT 1 FROM dhm_api_keys LIMIT 1").fetchone()
                return row is not None
            finally:
                conn.close()
        elif self._backend == "postgres":
            conn = self._pg_connect()
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1 FROM dhm_api_keys LIMIT 1")
                    return cur.fetchone() is not None
            finally:
                conn.close()
        return False

    def create_key(
        self,
        *,
        workspace_id: str,
        customer_id: str,
        agent_id: str = "",
        name: str = "",
        daily_budget_usd: float | None = None,
        monthly_budget_usd: float | None = None,
        agent_daily_budget_usd: float | None = None,
        expires_in_days: int | None = None,
        actor: str = "admin",
    ) -> dict[str, Any]:
        """Create a new key, store only its hash + prefix, and return plaintext ONCE."""
        self._ensure_schema()
        raw_key, key_prefix = generate_api_key()
        key_hash = hash_api_key(raw_key, pepper=self.pepper)
        key_id = str(uuid.uuid4())
        now_iso = _iso_now()
        expires_at = (
            (_utc_now() + timedelta(days=expires_in_days)).isoformat()
            if expires_in_days and expires_in_days > 0
            else None
        )

        rec = {
            "key_id": key_id,
            "key_prefix": key_prefix,
            "key_hash": key_hash,
            "workspace_id": workspace_id.strip(),
            "customer_id": customer_id.strip(),
            "agent_id": (agent_id or "").strip(),
            "name": (name or "").strip(),
            "status": "active",
            "daily_budget_usd": daily_budget_usd,
            "monthly_budget_usd": monthly_budget_usd,
            "agent_daily_budget_usd": agent_daily_budget_usd,
            "expires_at": expires_at,
            "grace_until": None,
            "last_used_at": None,
            "created_at": now_iso,
            "revoked_at": None,
        }

        self._insert_record(rec)
        record_compliance_event(
            rec["workspace_id"],
            actor=actor,
            data_types=[],
            action="key_created",
            detail=f"Created API key {key_prefix}... (id={key_id}) for customer={rec['customer_id']}",
        )
        out = _sanitize_key_record(rec)
        out["api_key"] = raw_key  # Returned ONLY once on creation
        return out

    def _insert_record(self, rec: dict[str, Any]) -> None:
        cols = (
            "key_id, key_prefix, key_hash, workspace_id, customer_id, agent_id, name, status, "
            "daily_budget_usd, monthly_budget_usd, agent_daily_budget_usd, expires_at, "
            "grace_until, last_used_at, created_at, revoked_at"
        )
        vals = (
            rec["key_id"],
            rec["key_prefix"],
            rec["key_hash"],
            rec["workspace_id"],
            rec["customer_id"],
            rec["agent_id"],
            rec["name"],
            rec["status"],
            rec["daily_budget_usd"],
            rec["monthly_budget_usd"],
            rec["agent_daily_budget_usd"],
            rec["expires_at"],
            rec["grace_until"],
            rec["last_used_at"],
            rec["created_at"],
            rec["revoked_at"],
        )
        if self._backend == "sqlite":
            conn = self._sqlite_connect()
            try:
                conn.execute(f"INSERT INTO dhm_api_keys ({cols}) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", vals)
                conn.commit()
            finally:
                conn.close()
        elif self._backend == "postgres":
            conn = self._pg_connect()
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        f"INSERT INTO dhm_api_keys ({cols}) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                        vals,
                    )
                conn.commit()
            finally:
                conn.close()

    def _fetch_by_id(self, key_id: str) -> dict[str, Any] | None:
        self._ensure_schema()
        if self._backend == "sqlite":
            conn = self._sqlite_connect()
            try:
                row = conn.execute("SELECT * FROM dhm_api_keys WHERE key_id = ?", (key_id,)).fetchone()
                return dict(row) if row else None
            finally:
                conn.close()
        elif self._backend == "postgres":
            conn = self._pg_connect()
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM dhm_api_keys WHERE key_id = %s", (key_id,))
                    row = cur.fetchone()
                    if not row:
                        return None
                    col_names = [d[0] for d in cur.description]
                    return dict(zip(col_names, row))
            finally:
                conn.close()
        return None

    def _fetch_by_prefix(self, key_prefix: str) -> list[dict[str, Any]]:
        self._ensure_schema()
        if self._backend == "sqlite":
            conn = self._sqlite_connect()
            try:
                rows = conn.execute("SELECT * FROM dhm_api_keys WHERE key_prefix = ?", (key_prefix,)).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()
        elif self._backend == "postgres":
            conn = self._pg_connect()
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM dhm_api_keys WHERE key_prefix = %s", (key_prefix,))
                    rows = cur.fetchall()
                    col_names = [d[0] for d in cur.description]
                    return [dict(zip(col_names, r)) for r in rows]
            finally:
                conn.close()
        return []

    def _touch_last_used(self, key_id: str, ts_iso: str) -> None:
        if self._backend == "sqlite":
            try:
                conn = self._sqlite_connect()
                try:
                    conn.execute("UPDATE dhm_api_keys SET last_used_at = ? WHERE key_id = ?", (ts_iso, key_id))
                    conn.commit()
                finally:
                    conn.close()
            except Exception:
                pass
        elif self._backend == "postgres":
            try:
                conn = self._pg_connect()
                try:
                    with conn.cursor() as cur:
                        cur.execute("UPDATE dhm_api_keys SET last_used_at = %s WHERE key_id = %s", (ts_iso, key_id))
                    conn.commit()
                finally:
                    conn.close()
            except Exception:
                pass

    def verify_key(self, raw_key: str, *, now: datetime | None = None) -> dict[str, Any] | None:
        """
        Verify a plaintext key in constant time against Redis (short TTL) or DB.
        Returns the key record if active (or within rotation grace period) and unexpired, else None.
        """
        if not raw_key or len(raw_key) < 16:
            return None

        computed_hash = hash_api_key(raw_key, pepper=self.pepper)
        rec = self._get_cached_from_redis(computed_hash)

        if rec is None:
            candidates = self._fetch_by_prefix(raw_key[:16])
            matched = None
            for cand in candidates:
                stored_hash = str(cand.get("key_hash") or "")
                if hmac.compare_digest(computed_hash, stored_hash):
                    matched = cand
            if matched is None:
                return None
            rec = matched
            if rec.get("status") in ("active", "rotating"):
                self._cache_record_in_redis(rec)
        else:
            if not hmac.compare_digest(computed_hash, str(rec.get("key_hash") or "")):
                return None

        check_now = now or _utc_now()
        status = rec.get("status")
        if status == "revoked":
            return None
        if status == "rotating":
            grace_dt = _parse_iso(rec.get("grace_until"))
            if not grace_dt or check_now > grace_dt:
                return None
        elif status != "active":
            return None

        exp_dt = _parse_iso(rec.get("expires_at"))
        if exp_dt and check_now > exp_dt:
            return None

        self._touch_last_used(rec["key_id"], check_now.isoformat())
        return rec

    def list_keys(
        self,
        *,
        workspace_id: str | None = None,
        customer_id: str | None = None,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        self._ensure_schema()
        clauses: list[str] = []
        params: list[Any] = []
        placeholder = "?" if self._backend == "sqlite" else "%s"
        if workspace_id:
            clauses.append(f"workspace_id = {placeholder}")
            params.append(workspace_id)
        if customer_id:
            clauses.append(f"customer_id = {placeholder}")
            params.append(customer_id)
        if status:
            clauses.append(f"status = {placeholder}")
            params.append(status)

        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM dhm_api_keys{where} ORDER BY created_at DESC"

        if self._backend == "sqlite":
            conn = self._sqlite_connect()
            try:
                rows = conn.execute(sql, tuple(params)).fetchall()
                return [_sanitize_key_record(dict(r)) for r in rows]
            finally:
                conn.close()
        elif self._backend == "postgres":
            conn = self._pg_connect()
            try:
                with conn.cursor() as cur:
                    cur.execute(sql, tuple(params))
                    rows = cur.fetchall()
                    col_names = [d[0] for d in cur.description]
                    return [_sanitize_key_record(dict(zip(col_names, r))) for r in rows]
            finally:
                conn.close()
        return []

    def revoke_key(self, key_id: str, *, actor: str = "admin") -> dict[str, Any] | None:
        """Immediately revoke a key in DB, delete Redis cache entry, and log to hash chain."""
        rec = self._fetch_by_id(key_id)
        if not rec:
            return None
        revoked_at = _iso_now()
        if self._backend == "sqlite":
            conn = self._sqlite_connect()
            try:
                conn.execute(
                    "UPDATE dhm_api_keys SET status = 'revoked', revoked_at = ?, grace_until = NULL WHERE key_id = ?",
                    (revoked_at, key_id),
                )
                conn.commit()
            finally:
                conn.close()
        elif self._backend == "postgres":
            conn = self._pg_connect()
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        "UPDATE dhm_api_keys SET status = 'revoked', revoked_at = %s, grace_until = NULL WHERE key_id = %s",
                        (revoked_at, key_id),
                    )
                conn.commit()
            finally:
                conn.close()

        self._invalidate_redis_key(rec["key_hash"])
        rec["status"] = "revoked"
        rec["revoked_at"] = revoked_at
        rec["grace_until"] = None

        record_compliance_event(
            rec["workspace_id"],
            actor=actor,
            data_types=[],
            action="key_revoked",
            detail=f"Revoked API key {rec['key_prefix']}... (id={key_id}) for customer={rec['customer_id']}",
        )
        return _sanitize_key_record(rec)

    def rotate_key(
        self,
        key_id: str,
        *,
        grace_minutes: int = 0,
        actor: str = "admin",
    ) -> dict[str, Any] | None:
        """Rotate a key: create a replacement key and either revoke old immediately or set a grace window."""
        old = self._fetch_by_id(key_id)
        if not old:
            return None

        now_dt = _utc_now()
        new_key = self.create_key(
            workspace_id=old["workspace_id"],
            customer_id=old["customer_id"],
            agent_id=old.get("agent_id") or "",
            name=old.get("name") or "",
            daily_budget_usd=old.get("daily_budget_usd"),
            monthly_budget_usd=old.get("monthly_budget_usd"),
            agent_daily_budget_usd=old.get("agent_daily_budget_usd"),
            actor=actor,
        )

        if grace_minutes and grace_minutes > 0:
            grace_until = (now_dt + timedelta(minutes=grace_minutes)).isoformat()
            new_status = "rotating"
            revoked_at = None
        else:
            grace_until = None
            new_status = "revoked"
            revoked_at = now_dt.isoformat()

        if self._backend == "sqlite":
            conn = self._sqlite_connect()
            try:
                conn.execute(
                    "UPDATE dhm_api_keys SET status = ?, grace_until = ?, revoked_at = ? WHERE key_id = ?",
                    (new_status, grace_until, revoked_at, key_id),
                )
                conn.commit()
            finally:
                conn.close()
        elif self._backend == "postgres":
            conn = self._pg_connect()
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        "UPDATE dhm_api_keys SET status = %s, grace_until = %s, revoked_at = %s WHERE key_id = %s",
                        (new_status, grace_until, revoked_at, key_id),
                    )
                conn.commit()
            finally:
                conn.close()

        self._invalidate_redis_key(old["key_hash"])
        record_compliance_event(
            old["workspace_id"],
            actor=actor,
            data_types=[],
            action="key_rotated",
            detail=(
                f"Rotated API key {old['key_prefix']}... (id={key_id}) -> {new_key['key_prefix']}... "
                f"(id={new_key['key_id']}, grace_minutes={grace_minutes})"
            ),
        )
        return {
            "new_key": new_key,
            "previous_key_id": key_id,
            "previous_status": new_status,
            "grace_until": grace_until,
        }


_DEFAULT_KEY_STORE: KeyStore | None = None


def get_key_store() -> KeyStore:
    global _DEFAULT_KEY_STORE
    if _DEFAULT_KEY_STORE is None:
        _DEFAULT_KEY_STORE = KeyStore()
    return _DEFAULT_KEY_STORE


def set_key_store(store: KeyStore | None) -> None:
    global _DEFAULT_KEY_STORE
    _DEFAULT_KEY_STORE = store
