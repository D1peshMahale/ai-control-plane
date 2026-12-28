"""
Persistent 7-Day Spend & Incident Event Store for DHM Intelligence (v0.7.0).

Reuses the same SQLite (WAL) or Postgres (DATABASE_URL) database as app/keys.py.
Stores strictly metadata (timestamps, workspace/customer/agent IDs, model, spend,
savings, incident codes) — NEVER raw prompts, responses, or secrets.
"""

from __future__ import annotations

import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from app.config import get_settings

_CREATE_EVENTS_SQL_SQLITE = """
CREATE TABLE IF NOT EXISTS dhm_usage_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_epoch REAL NOT NULL,
    created_at TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    customer_id TEXT DEFAULT '',
    agent_id TEXT DEFAULT '',
    model TEXT DEFAULT '',
    event_type TEXT NOT NULL,
    trigger_code TEXT DEFAULT '',
    cost_usd REAL DEFAULT 0.0,
    saved_usd REAL DEFAULT 0.0,
    pii_count INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_dhm_events_ws_ts ON dhm_usage_events(workspace_id, ts_epoch);
"""

_CREATE_EVENTS_SQL_PG = """
CREATE TABLE IF NOT EXISTS dhm_usage_events (
    id BIGSERIAL PRIMARY KEY,
    ts_epoch DOUBLE PRECISION NOT NULL,
    created_at TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    customer_id TEXT DEFAULT '',
    agent_id TEXT DEFAULT '',
    model TEXT DEFAULT '',
    event_type TEXT NOT NULL,
    trigger_code TEXT DEFAULT '',
    cost_usd DOUBLE PRECISION DEFAULT 0.0,
    saved_usd DOUBLE PRECISION DEFAULT 0.0,
    pii_count INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_dhm_events_ws_ts ON dhm_usage_events(workspace_id, ts_epoch);
"""


class EventStore:
    """Thread-safe persistent spend & incident store for 7-day weekly digests."""

    def __init__(
        self,
        *,
        db_path: str | None = None,
        database_url: str | None = None,
    ) -> None:
        settings = get_settings()
        self.database_url = (database_url if database_url is not None else settings.database_url).strip()
        self.db_path = db_path if db_path is not None else settings.keys_db_path
        self._backend = "postgres" if self.database_url.startswith(("postgres://", "postgresql://")) else "sqlite"
        self._lock = threading.Lock()
        self._initialized = False

    def _sqlite_connect(self) -> sqlite3.Connection:
        path = Path(self.db_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(path), timeout=5.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _pg_connect(self):
        try:
            import psycopg  # type: ignore

            return psycopg.connect(self.database_url)
        except ImportError:
            import psycopg2  # type: ignore

            return psycopg2.connect(self.database_url)

    def _ensure_schema(self) -> None:
        if self._initialized:
            return
        with self._lock:
            if self._initialized:
                return
            if self._backend == "sqlite":
                conn = self._sqlite_connect()
                try:
                    conn.executescript(_CREATE_EVENTS_SQL_SQLITE)
                    conn.commit()
                finally:
                    conn.close()
            else:
                conn = self._pg_connect()
                try:
                    with conn.cursor() as cur:
                        cur.execute(_CREATE_EVENTS_SQL_PG)
                    conn.commit()
                finally:
                    conn.close()
            self._initialized = True

    def record_event(
        self,
        workspace_id: str,
        *,
        event_type: str,
        customer_id: str = "",
        agent_id: str = "",
        model: str = "",
        trigger_code: str = "",
        cost_usd: float = 0.0,
        saved_usd: float = 0.0,
        pii_count: int = 0,
        now: float | None = None,
    ) -> bool:
        """Persist a single metadata-only usage or incident event. Best-effort (never raises)."""
        try:
            self._ensure_schema()
            ts = float(now) if now is not None else time.time()
            created_at = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
            vals = (
                ts,
                created_at,
                (workspace_id or "default").strip(),
                (customer_id or "").strip()[:120],
                (agent_id or "").strip()[:120],
                (model or "").strip()[:120],
                (event_type or "request").strip()[:48],
                (trigger_code or "").strip()[:64],
                round(float(cost_usd or 0.0), 8),
                round(float(saved_usd or 0.0), 8),
                int(pii_count or 0),
            )
            cols = (
                "ts_epoch, created_at, workspace_id, customer_id, agent_id, model, "
                "event_type, trigger_code, cost_usd, saved_usd, pii_count"
            )
            if self._backend == "sqlite":
                conn = self._sqlite_connect()
                try:
                    conn.execute(f"INSERT INTO dhm_usage_events ({cols}) VALUES (?,?,?,?,?,?,?,?,?,?,?)", vals)
                    conn.commit()
                finally:
                    conn.close()
            else:
                conn = self._pg_connect()
                try:
                    with conn.cursor() as cur:
                        cur.execute(
                            f"INSERT INTO dhm_usage_events ({cols}) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                            vals,
                        )
                    conn.commit()
                finally:
                    conn.close()
            return True
        except Exception:
            return False

    def list_workspaces(self, *, days: int = 7, now: float | None = None) -> list[str]:
        """List distinct workspaces that recorded events in the last `days`."""
        self._ensure_schema()
        end_ts = float(now) if now is not None else time.time()
        cutoff = end_ts - (max(1, days) * 86400.0)
        if self._backend == "sqlite":
            conn = self._sqlite_connect()
            try:
                rows = conn.execute(
                    "SELECT DISTINCT workspace_id FROM dhm_usage_events WHERE ts_epoch >= ? ORDER BY workspace_id",
                    (cutoff,),
                ).fetchall()
                return [str(r["workspace_id"]) for r in rows]
            finally:
                conn.close()
        conn = self._pg_connect()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT DISTINCT workspace_id FROM dhm_usage_events WHERE ts_epoch >= %s ORDER BY workspace_id",
                    (cutoff,),
                )
                return [str(r[0]) for r in cur.fetchall()]
        finally:
            conn.close()

    def get_window_summary(
        self,
        workspace_id: str,
        *,
        days: int = 7,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Aggregate spend, waste prevented, top agents/customers, and incidents over the last `days`."""
        self._ensure_schema()
        end_ts = float(now) if now is not None else time.time()
        window_days = max(1, int(days))
        cutoff = end_ts - (window_days * 86400.0)

        rows: list[dict[str, Any]] = []
        if self._backend == "sqlite":
            conn = self._sqlite_connect()
            try:
                cur = conn.execute(
                    "SELECT customer_id, agent_id, model, event_type, trigger_code, cost_usd, saved_usd, pii_count "
                    "FROM dhm_usage_events WHERE workspace_id = ? AND ts_epoch >= ?",
                    (workspace_id, cutoff),
                )
                rows = [dict(r) for r in cur.fetchall()]
            finally:
                conn.close()
        else:
            conn = self._pg_connect()
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT customer_id, agent_id, model, event_type, trigger_code, cost_usd, saved_usd, pii_count "
                        "FROM dhm_usage_events WHERE workspace_id = %s AND ts_epoch >= %s",
                        (workspace_id, cutoff),
                    )
                    col_names = [d[0] for d in cur.description]
                    rows = [dict(zip(col_names, r)) for r in cur.fetchall()]
            finally:
                conn.close()

        total_requests = 0
        cache_hits = 0
        total_spend = 0.0
        waste_prevented = 0.0
        incidents = {
            "loops_blocked": 0,
            "loops_alerted": 0,
            "budget_blocks": 0,
            "pii_scrubbed": 0,
            "kill_switches": 0,
        }
        agent_stats: dict[str, dict[str, Any]] = {}
        customer_stats: dict[str, dict[str, Any]] = {}
        model_stats: dict[str, float] = {}

        for r in rows:
            ev = str(r.get("event_type") or "")
            cost = float(r.get("cost_usd") or 0.0)
            saved = float(r.get("saved_usd") or 0.0)
            pii = int(r.get("pii_count") or 0)
            cust = str(r.get("customer_id") or "")
            agent = str(r.get("agent_id") or "")
            model = str(r.get("model") or "")

            total_spend += cost
            waste_prevented += saved
            incidents["pii_scrubbed"] += pii

            if ev == "request":
                total_requests += 1
            elif ev == "cache_hit":
                total_requests += 1
                cache_hits += 1
            elif ev == "loop_blocked":
                incidents["loops_blocked"] += 1
            elif ev == "loop_alert":
                incidents["loops_alerted"] += 1
            elif ev == "budget_blocked":
                incidents["budget_blocks"] += 1
            elif ev == "kill_switch":
                incidents["kill_switches"] += 1

            if agent and (cost > 0 or ev in ("request", "cache_hit")):
                a_rec = agent_stats.setdefault(agent, {"agent_id": agent, "customer_id": cust, "spend_usd": 0.0, "requests": 0})
                a_rec["spend_usd"] = round(a_rec["spend_usd"] + cost, 6)
                a_rec["requests"] += 1

            if cust and (cost > 0 or ev in ("request", "cache_hit")):
                c_rec = customer_stats.setdefault(cust, {"customer_id": cust, "spend_usd": 0.0, "requests": 0})
                c_rec["spend_usd"] = round(c_rec["spend_usd"] + cost, 6)
                c_rec["requests"] += 1

            if model and cost > 0:
                model_stats[model] = round(model_stats.get(model, 0.0) + cost, 6)

        top_agents = sorted(agent_stats.values(), key=lambda x: (-x["spend_usd"], -x["requests"]))[:5]
        top_customers = sorted(customer_stats.values(), key=lambda x: (-x["spend_usd"], -x["requests"]))[:5]
        top_models = [
            {"model": m, "spend_usd": s}
            for m, s in sorted(model_stats.items(), key=lambda kv: -kv[1])[:5]
        ]

        start_dt = datetime.fromtimestamp(cutoff, tz=timezone.utc)
        end_dt = datetime.fromtimestamp(end_ts, tz=timezone.utc)
        return {
            "workspace_id": workspace_id,
            "window_days": window_days,
            "period_start": start_dt.strftime("%Y-%m-%d"),
            "period_end": end_dt.strftime("%Y-%m-%d"),
            "total_requests": total_requests,
            "cache_hits": cache_hits,
            "total_spend_usd": round(total_spend, 4),
            "waste_prevented_usd": round(waste_prevented, 4),
            "incidents": incidents,
            "top_agents": top_agents,
            "top_customers": top_customers,
            "top_models": top_models,
        }

    def prune_old_events(self, *, retention_days: int = 30, now: float | None = None) -> int:
        """Delete events older than `retention_days` to keep storage bounded."""
        self._ensure_schema()
        end_ts = float(now) if now is not None else time.time()
        cutoff = end_ts - (max(7, retention_days) * 86400.0)
        if self._backend == "sqlite":
            conn = self._sqlite_connect()
            try:
                cur = conn.execute("DELETE FROM dhm_usage_events WHERE ts_epoch < ?", (cutoff,))
                conn.commit()
                return int(cur.rowcount or 0)
            finally:
                conn.close()
        conn = self._pg_connect()
        try:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM dhm_usage_events WHERE ts_epoch < %s", (cutoff,))
                deleted = int(cur.rowcount or 0)
            conn.commit()
            return deleted
        finally:
            conn.close()


_DEFAULT_EVENT_STORE: EventStore | None = None


def get_event_store() -> EventStore:
    global _DEFAULT_EVENT_STORE
    if _DEFAULT_EVENT_STORE is None:
        _DEFAULT_EVENT_STORE = EventStore()
    return _DEFAULT_EVENT_STORE


def set_event_store(store: EventStore | None) -> None:
    global _DEFAULT_EVENT_STORE
    _DEFAULT_EVENT_STORE = store
