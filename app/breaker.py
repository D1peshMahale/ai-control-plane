"""
3-Layer Agent Circuit Breaker for DHM Intelligence (v0.7.0).

Zero external dependencies (stdlib only). Designed to run in-process inside the
standalone proxy or as a drop-in add-on (LiteLLM / Python SDK) with sub-ms
overhead and strict false-positive protection for batch jobs and polling.

Signals:
  1. Exact & normalized prompt similarity (session-scoped, short window):
     - Exact identical prompt repeats -> high-confidence loop.
     - Normalized similarity (strips volatile numbers/timestamps/UUIDs) ALONE
       only alerts; it blocks ONLY when combined with no-progress (repeating
       assistant response or repeating tool error) OR a spend-velocity spike.
  2. Canonical tool-call / tool-error repetition within a session.
  3. Rolling 10-minute spend-velocity cap per session/agent (catches runaway
     spend even when every prompt is completely unique).
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any

_RE_UUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_RE_ISO_TS = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
_RE_HEX = re.compile(r"\b(?:0x)?[0-9a-fA-F]{12,}\b")
_RE_RETRY = re.compile(r"(?i)\b(?:retry|attempt|try|iteration|step)\s*#?\s*\d+\b")
_RE_NUM = re.compile(r"\b\d+(?:\.\d+)?\b")
_RE_WS = re.compile(r"\s+")
_RE_ERROR_HINT = re.compile(r"(?i)\b(?:error|exception|traceback|failed|timeout|timed out|429|500|502|503|rate limit)\b")


@dataclass
class BreakerDecision:
    tripped: bool
    should_block: bool
    trigger: str  # none | exact_loop | tool_loop | mutated_loop_no_progress | similarity_spend_spike | spend_velocity | similarity_alert_only | velocity_rate
    severity: str  # info | warning | critical
    reason: str
    repetitions: int = 0
    rolling_spend_usd: float = 0.0


def _normalize_text(text: str) -> str:
    s = _RE_UUID.sub("<uuid>", text)
    s = _RE_ISO_TS.sub("<ts>", s)
    s = _RE_RETRY.sub("<retry>", s)
    s = _RE_HEX.sub("<hex>", s)
    s = _RE_NUM.sub("<n>", s)
    s = _RE_WS.sub(" ", s).strip().lower()
    return s


def _normalize_response(text: str) -> str:
    """Normalize responses for no-progress checks without stripping entity numbers/amounts/SKUs."""
    s = _RE_UUID.sub("<uuid>", text)
    s = _RE_ISO_TS.sub("<ts>", s)
    s = _RE_RETRY.sub("<retry>", s)
    s = _RE_HEX.sub("<hex>", s)
    s = _RE_WS.sub(" ", s).strip().lower()
    return s


def _shingle_hashes(normalized: str) -> frozenset[int]:
    tokens = normalized.split()
    if not tokens:
        return frozenset()
    if len(tokens) < 3:
        return frozenset([hash(" ".join(tokens))])
    return frozenset(hash(" ".join(tokens[i : i + 3])) for i in range(len(tokens) - 2))


def _jaccard(a: frozenset[int], b: frozenset[int]) -> float:
    if not a or not b:
        return 0.0
    inter = len(a & b)
    if inter == 0:
        return 0.0
    return inter / len(a | b)


def _extract_last_user_and_tools(messages: list[dict[str, Any]]) -> tuple[str, list[str], list[str]]:
    """Return (last_user_text, canonical_tool_calls, normalized_tool_errors)."""
    last_user = ""
    tool_sigs: list[str] = []
    tool_errors: list[str] = []

    for msg in messages:
        role = str(msg.get("role", "")).lower()
        content = msg.get("content")
        text = ""
        if isinstance(content, str):
            text = content
        elif isinstance(content, list):
            text = " ".join(
                p.get("text", "") if isinstance(p, dict) else str(p)
                for p in content
            )

        if role == "user" and text.strip():
            last_user = text.strip()
        elif role == "tool" and text.strip():
            if _RE_ERROR_HINT.search(text):
                tool_errors.append(hashlib.sha256(_normalize_response(text).encode("utf-8")).hexdigest()[:16])

        if isinstance(msg.get("tool_calls"), list):
            for tc in msg["tool_calls"]:
                if isinstance(tc, dict):
                    fn = tc.get("function") or {}
                    name = str(fn.get("name", ""))
                    raw_args = fn.get("arguments", "")
                    canon_args = _canonical_json_str(raw_args)
                    if name:
                        sig = hashlib.sha256(f"{name}:{canon_args}".encode("utf-8")).hexdigest()[:16]
                        tool_sigs.append(f"{name}#{sig}")

        if isinstance(msg.get("function_call"), dict):
            fc = msg["function_call"]
            name = str(fc.get("name", ""))
            canon_args = _canonical_json_str(fc.get("arguments", ""))
            if name:
                sig = hashlib.sha256(f"{name}:{canon_args}".encode("utf-8")).hexdigest()[:16]
                tool_sigs.append(f"{name}#{sig}")

    return last_user, tool_sigs, tool_errors


def _canonical_json_str(raw: Any) -> str:
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
            return json.dumps(parsed, sort_keys=True, separators=(",", ":"))
        except Exception:
            return raw.strip()
    try:
        return json.dumps(raw, sort_keys=True, separators=(",", ":"))
    except Exception:
        return str(raw)


class AgentCircuitBreaker:
    """Thread-safe, bounded-memory 3-layer agent circuit breaker."""

    def __init__(
        self,
        *,
        mode: str = "alert_only",  # alert_only | block
        window_seconds: int = 120,
        similarity_threshold: float = 0.82,
        repeat_limit: int = 3,
        max_calls_per_minute: int = 30,
        spend_velocity_window_seconds: int = 600,
        max_session_spend_10m_usd: float = 2.0,
        max_tracked_sessions: int = 500,
    ) -> None:
        self.mode = mode.lower() if mode else "alert_only"
        self.window_seconds = max(10, window_seconds)
        self.similarity_threshold = similarity_threshold
        self.repeat_limit = max(2, repeat_limit)
        self.max_calls_per_minute = max(1, max_calls_per_minute)
        self.spend_velocity_window_seconds = max(60, spend_velocity_window_seconds)
        self.max_session_spend_10m_usd = max(0.01, max_session_spend_10m_usd)
        self.max_tracked_sessions = max(50, max_tracked_sessions)

        self._lock = threading.Lock()
        # Bounded per-session history: (ts, raw_hash, norm_shingles)
        self._prompts: dict[str, deque[tuple[float, str, frozenset[int]]]] = defaultdict(lambda: deque(maxlen=12))
        # Per-session tool-call / tool-error signatures: (ts, sig)
        self._tools: dict[str, deque[tuple[float, str]]] = defaultdict(lambda: deque(maxlen=20))
        self._tool_errors: dict[str, deque[tuple[float, str]]] = defaultdict(lambda: deque(maxlen=20))
        # Per-session response hashes for no-progress detection: (ts, resp_norm_hash)
        self._responses: dict[str, deque[tuple[float, str]]] = defaultdict(lambda: deque(maxlen=10))
        # Per-session spend velocity entries: (ts, cost_usd)
        self._spend: dict[str, deque[tuple[float, float]]] = defaultdict(lambda: deque(maxlen=200))
        # Per-session 60s call timestamps
        self._calls: dict[str, deque[float]] = defaultdict(lambda: deque(maxlen=200))

    def reset(self) -> None:
        with self._lock:
            self._prompts.clear()
            self._tools.clear()
            self._tool_errors.clear()
            self._responses.clear()
            self._spend.clear()
            self._calls.clear()

    def _evict_if_needed(self) -> None:
        if len(self._prompts) > self.max_tracked_sessions:
            oldest_key = next(iter(self._prompts))
            self._prompts.pop(oldest_key, None)
            self._tools.pop(oldest_key, None)
            self._tool_errors.pop(oldest_key, None)
            self._responses.pop(oldest_key, None)
            self._spend.pop(oldest_key, None)
            self._calls.pop(oldest_key, None)

    def _scope_key(self, workspace_id: str, session_id: str) -> str:
        return f"{workspace_id}::{session_id}"

    def _rolling_spend(self, key: str, now: float) -> float:
        dq = self._spend[key]
        cutoff = now - self.spend_velocity_window_seconds
        while dq and dq[0][0] < cutoff:
            dq.popleft()
        return round(sum(c for _, c in dq), 6)

    def record_outcome(
        self,
        workspace_id: str,
        session_id: str | None,
        *,
        actual_cost_usd: float = 0.0,
        response_text: str = "",
        tool_error: bool = False,
        now: float | None = None,
    ) -> None:
        """Feed post-call spend and response signature back for no-progress & velocity checks."""
        if not session_id:
            return
        ts = now if now is not None else time.time()
        key = self._scope_key(workspace_id, session_id)
        with self._lock:
            if actual_cost_usd > 0:
                self._spend[key].append((ts, float(actual_cost_usd)))
            if response_text:
                norm_resp = hashlib.sha256(_normalize_response(response_text).encode("utf-8")).hexdigest()[:16]
                self._responses[key].append((ts, norm_resp))
                if tool_error or _RE_ERROR_HINT.search(response_text):
                    self._tool_errors[key].append((ts, norm_resp))

    def evaluate(
        self,
        workspace_id: str,
        session_id: str | None,
        messages: list[dict[str, Any]],
        *,
        est_cost_usd: float = 0.0,
        mode_override: str | None = None,
        now: float | None = None,
    ) -> BreakerDecision:
        """Evaluate 3-layer circuit breaker rules before sending a prompt upstream."""
        if not session_id:
            return BreakerDecision(False, False, "none", "info", "OK")

        ts = now if now is not None else time.time()
        key = self._scope_key(workspace_id, session_id)
        active_mode = (mode_override or self.mode).lower()
        can_block = active_mode == "block"

        last_user, tool_sigs, tool_errors = _extract_last_user_and_tools(messages)
        raw_hash = hashlib.sha256(last_user.encode("utf-8", errors="replace")).hexdigest()[:16] if last_user else ""
        norm_text = _normalize_text(last_user) if last_user else ""
        shingles = _shingle_hashes(norm_text) if norm_text else frozenset()

        with self._lock:
            self._evict_if_needed()

            # 1) Rolling 10-minute spend velocity (catches runaway spend even with unique prompts)
            rolling_spend = self._rolling_spend(key, ts)
            projected_spend = round(rolling_spend + max(0.0, est_cost_usd), 6)
            if projected_spend > self.max_session_spend_10m_usd:
                return BreakerDecision(
                    tripped=True,
                    should_block=can_block,
                    trigger="spend_velocity",
                    severity="critical",
                    reason=(
                        f"Spend-velocity limit exceeded for session '{session_id}': "
                        f"${projected_spend:.2f} > ${self.max_session_spend_10m_usd:.2f} "
                        f"within {self.spend_velocity_window_seconds // 60}m"
                    ),
                    rolling_spend_usd=projected_spend,
                )

            # 2) Per-minute call velocity
            calls_dq = self._calls[key]
            while calls_dq and ts - calls_dq[0] > 60.0:
                calls_dq.popleft()
            calls_dq.append(ts)
            if len(calls_dq) > self.max_calls_per_minute:
                return BreakerDecision(
                    tripped=True,
                    should_block=can_block,
                    trigger="velocity_rate",
                    severity="critical",
                    reason=f"Call velocity exceeded {self.max_calls_per_minute}/min for session '{session_id}'",
                    repetitions=len(calls_dq),
                    rolling_spend_usd=rolling_spend,
                )

            cutoff = ts - self.window_seconds

            # 3) Canonical tool-call repetition
            tools_dq = self._tools[key]
            while tools_dq and tools_dq[0][0] < cutoff:
                tools_dq.popleft()
            if tool_sigs:
                latest_sig = tool_sigs[-1]
                tools_dq.append((ts, latest_sig))
                same_tool_count = sum(1 for _, s in tools_dq if s == latest_sig)
                if same_tool_count >= self.repeat_limit:
                    tool_name = latest_sig.split("#", 1)[0]
                    return BreakerDecision(
                        tripped=True,
                        should_block=can_block,
                        trigger="tool_loop",
                        severity="critical",
                        reason=f"Repeated identical tool call '{tool_name}' ({same_tool_count}x in {self.window_seconds}s)",
                        repetitions=same_tool_count,
                        rolling_spend_usd=rolling_spend,
                    )

            # 4) Repeating tool error signature
            err_dq = self._tool_errors[key]
            while err_dq and err_dq[0][0] < cutoff:
                err_dq.popleft()
            if tool_errors:
                latest_err = tool_errors[-1]
                err_dq.append((ts, latest_err))
                same_err_count = sum(1 for _, e in err_dq if e == latest_err)
                if same_err_count >= self.repeat_limit:
                    return BreakerDecision(
                        tripped=True,
                        should_block=can_block,
                        trigger="tool_loop",
                        severity="critical",
                        reason=f"Same tool error repeated {same_err_count}x in {self.window_seconds}s without progress",
                        repetitions=same_err_count,
                        rolling_spend_usd=rolling_spend,
                    )

            # 5) Exact & normalized prompt similarity (session-scoped)
            prompts_dq = self._prompts[key]
            while prompts_dq and prompts_dq[0][0] < cutoff:
                prompts_dq.popleft()

            if raw_hash:
                exact_hits = sum(1 for _, rh, _ in prompts_dq if rh == raw_hash) + 1
                sim_hits = sum(
                    1 for _, _, sh in prompts_dq if _jaccard(shingles, sh) >= self.similarity_threshold
                ) + 1
                prompts_dq.append((ts, raw_hash, shingles))

                # High-confidence exact identical repeat in same session
                if exact_hits >= self.repeat_limit:
                    return BreakerDecision(
                        tripped=True,
                        should_block=can_block,
                        trigger="exact_loop",
                        severity="critical",
                        reason=f"Identical prompt repeated {exact_hits}x in {self.window_seconds}s for session '{session_id}'",
                        repetitions=exact_hits,
                        rolling_spend_usd=rolling_spend,
                    )

                # Normalized similarity hit: check for no-progress or spend spike before blocking
                if sim_hits >= self.repeat_limit:
                    resp_dq = self._responses[key]
                    while resp_dq and resp_dq[0][0] < cutoff:
                        resp_dq.popleft()

                    no_progress = False
                    if len(resp_dq) >= 2 and resp_dq[-1][1] == resp_dq[-2][1]:
                        no_progress = True
                    if len(err_dq) >= 2 and err_dq[-1][1] == err_dq[-2][1]:
                        no_progress = True

                    spend_spike = projected_spend >= (self.max_session_spend_10m_usd * 0.5)

                    if no_progress:
                        return BreakerDecision(
                            tripped=True,
                            should_block=can_block,
                            trigger="mutated_loop_no_progress",
                            severity="critical",
                            reason=(
                                f"Mutated retry loop ({sim_hits}x similar prompts) with no progress "
                                f"in session '{session_id}'"
                            ),
                            repetitions=sim_hits,
                            rolling_spend_usd=rolling_spend,
                        )
                    if spend_spike:
                        return BreakerDecision(
                            tripped=True,
                            should_block=can_block,
                            trigger="similarity_spend_spike",
                            severity="critical",
                            reason=(
                                f"Similar prompts ({sim_hits}x) combined with elevated spend "
                                f"(${projected_spend:.2f}) in session '{session_id}'"
                            ),
                            repetitions=sim_hits,
                            rolling_spend_usd=projected_spend,
                        )

                    # Similarity alone (e.g., legitimate batch job with changing IDs) NEVER blocks
                    return BreakerDecision(
                        tripped=True,
                        should_block=False,
                        trigger="similarity_alert_only",
                        severity="warning",
                        reason=(
                            f"Similar prompt pattern ({sim_hits}x) in session '{session_id}' — "
                            f"alert-only (no stagnation or spend spike)"
                        ),
                        repetitions=sim_hits,
                        rolling_spend_usd=rolling_spend,
                    )

        return BreakerDecision(False, False, "none", "info", "OK", rolling_spend_usd=rolling_spend)


# Default singleton used by the proxy (re-reads config thresholds cleanly)
_DEFAULT_BREAKER = AgentCircuitBreaker()


def get_breaker() -> AgentCircuitBreaker:
    return _DEFAULT_BREAKER
