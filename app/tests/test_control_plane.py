import unittest
from unittest.mock import AsyncMock, MagicMock, patch
from fastapi.testclient import TestClient

from app.agent import _execute_tool
from app.budget import estimate_cost, evaluate_budget, is_known_model
from app.cache import (
    add_spend,
    check_runaway_loop,
    get_compliance_events,
    get_spend,
    is_provider_open,
    record_compliance_event,
    record_provider_failure,
    reserve_budget,
    reset_memory_state,
    settle_budget_reservation,
)
from app.config import get_settings
from app.main import app
from app.secrets import inspect_and_scrub, inspect_and_scrub_messages, sanitize_error_message


class FakeHTTPResponse:
    def __init__(self, status_code: int, json_data: dict | None = None, text: str = ""):
        self.status_code = status_code
        self._json = json_data or {}
        self.text = text

    def json(self):
        return self._json


class FakeStreamResponse:
    def __init__(self, lines: list[str], status_code: int = 200, error_body: bytes = b"stream error"):
        self.status_code = status_code
        self._lines = lines
        self._error_body = error_body

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    async def aiter_lines(self):
        for line in self._lines:
            yield line

    async def aread(self):
        return self._error_body


class TestAIControlPlaneV05(unittest.TestCase):
    def setUp(self):
        reset_memory_state()
        get_settings.cache_clear()
        self.client = TestClient(app)

    def test_health_trace_id_and_providers(self):
        res = self.client.get("/health")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["status"], "ok")
        self.assertEqual(res.json()["version"], "0.7.0")
        self.assertTrue(res.headers.get("X-Request-Id"))

        prov = self.client.get("/admin/providers")
        self.assertEqual(prov.status_code, 200)
        names = [p["provider"] for p in prov.json()["providers"]]
        self.assertIn("groq", names)
        self.assertIn("gemini", names)
        self.assertIn("ollama", names)

    def test_production_fail_closed_auth(self):
        settings = get_settings()
        orig_env = settings.app_env
        orig_admin = settings.admin_token
        orig_keys = settings.workspace_api_keys
        settings.app_env = "production"
        settings.admin_token = ""
        settings.workspace_api_keys = ""
        try:
            admin_res = self.client.get("/admin/mode")
            self.assertEqual(admin_res.status_code, 503)

            chat_res = self.client.post(
                "/v1/chat/completions",
                headers={"X-Workspace-Id": "spoofed"},
                json={"model": "groq/llama-3.3-70b-versatile", "messages": [{"role": "user", "content": "Hi"}]},
            )
            self.assertEqual(chat_res.status_code, 503)
        finally:
            settings.app_env = orig_env
            settings.admin_token = orig_admin
            settings.workspace_api_keys = orig_keys

    def test_agent_tool_locks_to_authorized_workspace(self):
        add_spend("ws-secret", 42.0)
        add_spend("ws-caller", 1.0)
        # Attempt cross-tenant read by injecting another workspace_id
        data = _execute_tool(
            "get_workspace_telemetry",
            {"workspace_id": "ws-secret"},
            default_workspace="ws-caller",
        )
        self.assertEqual(data["workspace_id"], "ws-caller")
        self.assertAlmostEqual(data["daily_spend_usd"], 1.0, places=4)

    def test_secret_patterns_including_stripe_db_url_and_jwt(self):
        sample = (
            "Stripe sk_live_1234567890ABCDEF1234 "
            "DB postgres://admin:superpass@db.internal:5432/prod "
            "JWT eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        )
        redacted, findings = inspect_and_scrub(sample, mode="redact")
        self.assertIn("stripe_api_key", findings)
        self.assertIn("db_connection_url", findings)
        self.assertIn("jwt_token", findings)
        self.assertNotIn("sk_live_", redacted)
        self.assertNotIn("superpass", redacted)
        self.assertNotIn("eyJhbGciOi", redacted)

    def test_per_workspace_hash_chained_compliance_logs(self):
        e1 = record_compliance_event("ws-a", action="masked", data_types=["indian_pan"], trace_id="t1")
        e2 = record_compliance_event("ws-a", action="loop_blocked", trace_id="t2")
        record_compliance_event("ws-b", action="masked", data_types=["email_address"], trace_id="t3")

        self.assertEqual(e2["prev_hash"], e1["record_hash"])
        ws_a_logs = get_compliance_events(workspace_id="ws-a")
        self.assertEqual(len(ws_a_logs), 2)
        self.assertTrue(all(ev["workspace_id"] == "ws-a" for ev in ws_a_logs))

    def test_provider_circuit_breaker_opens_after_threshold(self):
        settings = get_settings()
        orig = settings.provider_breaker_threshold
        settings.provider_breaker_threshold = 2
        try:
            self.assertFalse(is_provider_open("groq"))
            record_provider_failure("groq")
            self.assertFalse(is_provider_open("groq"))
            record_provider_failure("groq")
            self.assertTrue(is_provider_open("groq"))
        finally:
            settings.provider_breaker_threshold = orig

    def test_budget_evaluation_and_atomic_reservation(self):
        decision = evaluate_budget(8.5, 8.5, 0.01, {"daily_budget": 10.0, "monthly_budget": 100.0})
        self.assertTrue(decision["allowed"])
        self.assertTrue(decision["should_downgrade"])

        ok1, _ = reserve_budget("ws-atom", 6.0, daily_limit=10.0, monthly_limit=100.0)
        ok2, _ = reserve_budget("ws-atom", 6.0, daily_limit=10.0, monthly_limit=100.0)
        self.assertTrue(ok1)
        self.assertFalse(ok2)
        settle_budget_reservation("ws-atom", 6.0, 2.0)
        d_after, _ = get_spend("ws-atom")
        self.assertAlmostEqual(d_after, 2.0, places=4)

        self.assertTrue(is_known_model("gpt-4o"))
        self.assertFalse(is_known_model("mystery-model-9000"))

    def test_sanitized_upstream_errors(self):
        raw = "Upstream auth failed for sk-proj-secret1234567890abcdef and Bearer tok_9999999999"
        clean = sanitize_error_message(raw)
        self.assertNotIn("sk-proj-secret", clean)
        self.assertNotIn("tok_9999999999", clean)

    def test_multi_provider_fallback_no_cache_poisoning(self):
        settings = get_settings()
        settings.groq_api_key = "gsk_test_key"
        settings.gemini_api_key = "gem_test_key"

        rate_limited = FakeHTTPResponse(429, text="rate limited")
        ok_resp = FakeHTTPResponse(
            200,
            json_data={
                "id": "chatcmpl-test",
                "choices": [{"message": {"role": "assistant", "content": "Hello from Gemini fallback!"}}],
                "usage": {"prompt_tokens": 20, "completion_tokens": 10},
            },
        )
        mock_client = MagicMock()
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock(return_value=False)
        mock_client.post = AsyncMock(side_effect=[rate_limited, ok_resp])

        with patch("app.proxy.httpx.AsyncClient", return_value=mock_client):
            r1 = self.client.post(
                "/v1/chat/completions",
                headers={"X-Workspace-Id": "ws-fb"},
                json={"model": "groq/llama-3.3-70b-versatile", "messages": [{"role": "user", "content": "Ping"}]},
            )
            self.assertEqual(r1.status_code, 200)
            self.assertTrue(r1.json()["control_plane"]["fallback_used"])
            self.assertEqual(r1.json()["control_plane"]["provider"], "gemini")

            # Calling the actual served model directly hits cache cleanly without poisoning Groq's cache
            r2 = self.client.post(
                "/v1/chat/completions",
                headers={"X-Workspace-Id": "ws-fb"},
                json={"model": "gemini/gemini-3.5-flash-lite", "messages": [{"role": "user", "content": "Ping"}]},
            )
            self.assertEqual(r2.status_code, 200)

        audit = self.client.get("/admin/audit/ws-fb").json()
        self.assertEqual(audit["fallbacks_used"], 1)
        self.assertEqual(audit["cache_hits"], 1)

    def test_workspace_kill_switch_pause_and_resume(self):
        self.assertEqual(self.client.post("/admin/workspaces/ws-kill/pause").status_code, 200)
        blocked = self.client.post(
            "/v1/chat/completions",
            headers={"X-Workspace-Id": "ws-kill"},
            json={"model": "gemini/gemini-3.5-flash-lite", "messages": [{"role": "user", "content": "Hi"}]},
        )
        self.assertEqual(blocked.status_code, 423)
        self.assertEqual(self.client.post("/admin/workspaces/ws-kill/resume").status_code, 200)

    def test_velocity_agent_loop_circuit_breaker(self):
        settings = get_settings()
        orig = settings.max_calls_per_minute
        settings.max_calls_per_minute = 3
        try:
            for i in range(3):
                blocked, _ = check_runaway_loop("ws-vel", f"unique-{i}", session_id="agent-1")
                self.assertFalse(blocked)
            blocked, _ = check_runaway_loop("ws-vel", "unique-3", session_id="agent-1")
            self.assertTrue(blocked)
        finally:
            settings.max_calls_per_minute = orig

    def test_live_enforcement_mode_switch(self):
        r = self.client.post("/admin/mode", json={"mode": "monitor"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.client.get("/health").json()["enforcement_mode"], "monitor")
        self.assertEqual(self.client.post("/admin/mode", json={"mode": "turbo"}).status_code, 400)

    def test_production_refuses_silent_in_memory_fallback(self):
        import app.cache as cache_mod

        settings = get_settings()
        orig_env = settings.app_env
        orig_allow = settings.allow_in_memory_prod
        orig_client = cache_mod._redis_client
        orig_fail_ts = cache_mod._redis_last_fail_ts

        settings.app_env = "production"
        settings.allow_in_memory_prod = False
        cache_mod._redis_client = None
        cache_mod._redis_last_fail_ts = 0.0
        try:
            with patch("app.cache.redis.Redis.from_url", side_effect=ConnectionError("redis down")):
                with self.assertRaises(RuntimeError):
                    cache_mod.get_redis()

                ok, reason = cache_mod.check_fail_mode_backend()
                self.assertFalse(ok)
                self.assertIn("ALLOW_IN_MEMORY_PROD", reason)

                settings.allow_in_memory_prod = True
                cache_mod._redis_last_fail_ts = 0.0
                self.assertIsNone(cache_mod.get_redis())
                ok_demo, _ = cache_mod.check_fail_mode_backend()
                self.assertTrue(ok_demo)
        finally:
            settings.app_env = orig_env
            settings.allow_in_memory_prod = orig_allow
            cache_mod._redis_client = orig_client
            cache_mod._redis_last_fail_ts = orig_fail_ts

    def test_three_layer_breaker_and_batch_job_safety(self):
        from app.breaker import AgentCircuitBreaker

        # 1) Legitimate batch job: changing invoice IDs with distinct outputs must NEVER block
        br = AgentCircuitBreaker(mode="block", repeat_limit=3, max_session_spend_10m_usd=5.0)
        t = 1_700_000_000.0
        for idx in range(1001, 1011):
            dec = br.evaluate(
                "ws-batch",
                "batch-worker-1",
                [{"role": "user", "content": f"Summarize invoice #{idx} for Acme Corp."}],
                est_cost_usd=0.01,
                now=t + idx,
            )
            self.assertFalse(dec.should_block, f"Batch job falsely blocked at invoice #{idx}: {dec.reason}")
            br.record_outcome(
                "ws-batch",
                "batch-worker-1",
                actual_cost_usd=0.01,
                response_text=f"Invoice #{idx} summary: vendor Alpha-{idx}, amount ${idx * 3}.00 approved.",
                now=t + idx + 0.2,
            )

        # 2) Mutated retry loop with no progress must block by repetition 3
        br.reset()
        blocked_at = None
        for step in range(1, 5):
            dec = br.evaluate(
                "ws-loop",
                "agent-retry",
                [{"role": "user", "content": f"Attempt #{step} at 2026-12-28T10:00:0{step}Z: fetch customer billing record."}],
                est_cost_usd=0.02,
                now=t + step * 5,
            )
            if dec.should_block:
                blocked_at = step
                break
            br.record_outcome(
                "ws-loop",
                "agent-retry",
                actual_cost_usd=0.02,
                response_text="Error 502: billing API timed out, please retry.",
                tool_error=True,
                now=t + step * 5 + 0.5,
            )
        self.assertEqual(blocked_at, 3)

        # 3) Spend-velocity cap trips even when every prompt is 100% unique
        br.reset()
        br.max_session_spend_10m_usd = 0.50
        for i in range(3):
            br.record_outcome("ws-spend", "agent-expensive", actual_cost_usd=0.20, now=t + i * 10)
        dec = br.evaluate(
            "ws-spend",
            "agent-expensive",
            [{"role": "user", "content": "Completely brand-new unique task about orbital mechanics."}],
            est_cost_usd=0.05,
            now=t + 40,
        )
        self.assertTrue(dec.tripped)
        self.assertTrue(dec.should_block)
        self.assertEqual(dec.trigger, "spend_velocity")

        # 4) alert_only mode trips without blocking
        br_alert = AgentCircuitBreaker(mode="alert_only", repeat_limit=2)
        br_alert.evaluate("ws-a", "sess-1", [{"role": "user", "content": "Same prompt"}], now=t)
        dec_alert = br_alert.evaluate("ws-a", "sess-1", [{"role": "user", "content": "Same prompt"}], now=t + 2)
        self.assertTrue(dec_alert.tripped)
        self.assertFalse(dec_alert.should_block)

    def test_alert_webhook_ssrf_guard(self):
        from app.alerts import is_safe_webhook_url

        for scheme, host, expected in [
            ("http", "example.com", False),
            ("https", "localhost", False),
            ("https", "127.0.0.1", False),
            ("https", "10.0.0.5", False),
            ("https", "169.254.169.254", False),
            ("https", "example.com", True),
        ]:
            target = f"{scheme}://{host}/webhook"
            self.assertEqual(is_safe_webhook_url(target), expected, f"Unexpected SSRF result for {host}")

    def test_litellm_guardrail_plugin_compatibility(self):
        import asyncio
        from types import SimpleNamespace
        from plugins.litellm_guardrail import DHMGuardrail

        guard = DHMGuardrail(breaker_mode="alert_only", pii_action="mask")
        key_obj = SimpleNamespace(team_id="ws-litellm", user_id="agent-7")
        payload = {"messages": [{"role": "user", "content": "Check PAN ABCDE1234F for onboarding"}]}
        updated = asyncio.run(guard.async_pre_call_hook(key_obj, None, payload, "completion"))
        self.assertNotIn("ABCDE1234F", updated["messages"][0]["content"])
        self.assertIn("[PAN_HIDDEN]", updated["messages"][0]["content"])

    def test_step3_cross_worker_revocation_persistence_and_no_plaintext(self):
        import tempfile
        from datetime import datetime, timedelta, timezone
        from pathlib import Path
        from app.cache import get_compliance_events
        from app.keys import KeyStore, set_key_store
        from app.secrets import inspect_and_scrub

        with tempfile.TemporaryDirectory() as tmp:
            db_file = str(Path(tmp) / "keys.db")
            worker1 = KeyStore(db_path=db_file, database_url="", pepper="test-pepper-secret")
            worker2 = KeyStore(db_path=db_file, database_url="", pepper="test-pepper-secret")

            created = worker1.create_key(
                workspace_id="ws-keys",
                customer_id="cust_alpha",
                name="prod-key",
                daily_budget_usd=5.0,
            )
            raw_key = created["api_key"]
            self.assertTrue(raw_key.startswith("dhm_live_"))

            # 1) Secret Shield catches leaked DHM key
            scrubbed, findings = inspect_and_scrub(f"Use key {raw_key} to call API", mode="redact")
            self.assertIn("dhm_api_key", findings)
            self.assertNotIn(raw_key, scrubbed)
            self.assertIn("[DHM_KEY_HIDDEN]", scrubbed)

            # 2) Plaintext key NEVER exists anywhere in the SQLite DB file
            db_bytes = Path(db_file).read_bytes()
            self.assertNotIn(raw_key.encode("utf-8"), db_bytes)

            # 3) Survives restart (fresh KeyStore instance against same DB)
            restarted_worker = KeyStore(db_path=db_file, database_url="", pepper="test-pepper-secret")
            self.assertIsNotNone(restarted_worker.verify_key(raw_key))

            # 4) Rotation with 15-minute grace period: old works within grace, fails after grace
            rot = worker1.rotate_key(created["key_id"], grace_minutes=15)
            new_raw = rot["new_key"]["api_key"]
            self.assertIsNotNone(worker2.verify_key(new_raw))
            self.assertIsNotNone(worker2.verify_key(raw_key))
            future_dt = datetime.now(timezone.utc) + timedelta(minutes=20)
            self.assertIsNone(worker2.verify_key(raw_key, now=future_dt))

            # 5) Revoke on worker1 -> worker2 rejects immediately (and HTTP /v1 returns 401)
            worker1.revoke_key(rot["new_key"]["key_id"])
            self.assertIsNone(worker2.verify_key(new_raw))

            set_key_store(worker2)
            try:
                resp = self.client.post(
                    "/v1/chat/completions",
                    headers={"Authorization": f"Bearer {new_raw}"},
                    json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]},
                )
                self.assertEqual(resp.status_code, 401)
            finally:
                set_key_store(None)

            # 6) Create, rotate, and revoke all appear in the hash-chained compliance log
            actions = {ev["action"] for ev in get_compliance_events(workspace_id="ws-keys", limit=50)}
            self.assertTrue({"key_created", "key_rotated", "key_revoked"}.issubset(actions))

    def test_step3_failed_auth_rate_limit_and_uniform_401(self):
        import tempfile
        from pathlib import Path
        from app.keys import KeyStore, UNIFORM_AUTH_ERROR, reset_failed_auth_state, set_key_store

        reset_failed_auth_state()
        with tempfile.TemporaryDirectory() as tmp:
            store = KeyStore(db_path=str(Path(tmp) / "keys.db"), database_url="")
            created = store.create_key(workspace_id="ws-rl", customer_id="cust_rl")
            store.revoke_key(created["key_id"])
            revoked_key = created["api_key"]

            set_key_store(store)
            try:
                statuses = []
                details_401 = set()
                for i in range(50):
                    guess = revoked_key if i % 2 == 0 else f"dhm_live_wrong_guess_{i:02d}_abcdefghijklmnop"
                    r = self.client.post(
                        "/v1/chat/completions",
                        headers={"Authorization": f"Bearer {guess}"},
                        json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]},
                    )
                    statuses.append(r.status_code)
                    if r.status_code == 401:
                        details_401.add(r.json().get("detail"))

                self.assertEqual(details_401, {UNIFORM_AUTH_ERROR})
                self.assertIn(401, statuses)
                self.assertIn(429, statuses)
                self.assertGreaterEqual(statuses.count(429), 30)
            finally:
                set_key_store(None)
                reset_failed_auth_state()

    def test_step3_hierarchical_budget_isolation_and_concurrency(self):
        from concurrent.futures import ThreadPoolExecutor
        from app.cache import get_spend, reserve_hierarchical_budget

        # 1) Customer A exhausts its $0.50 cap -> Customer B in same workspace keeps working
        scopes_a = [
            ("ws-iso", "Workspace 'ws-iso'", 5.0, 50.0),
            ("ws-iso::cust::cust_a", "Customer 'cust_a'", 0.50, 5.0),
        ]
        scopes_b = [
            ("ws-iso", "Workspace 'ws-iso'", 5.0, 50.0),
            ("ws-iso::cust::cust_b", "Customer 'cust_b'", 0.50, 5.0),
        ]
        ok1, _ = reserve_hierarchical_budget(scopes_a, 0.30)
        ok2, _ = reserve_hierarchical_budget(scopes_a, 0.20)
        ok3, reason3 = reserve_hierarchical_budget(scopes_a, 0.05)
        self.assertTrue(ok1 and ok2)
        self.assertFalse(ok3)
        self.assertIn("cust_a", reason3)

        ok_b, _ = reserve_hierarchical_budget(scopes_b, 0.30)
        self.assertTrue(ok_b, "Customer B should keep working after Customer A hits its cap")

        # 2) 20 concurrent threads racing at a $1.00 parent workspace cap -> zero overshoot
        def _race_worker(idx: int) -> bool:
            scopes = [
                ("ws-race", "Workspace 'ws-race'", 1.00, 10.0),
                (f"ws-race::cust::c{idx % 4}", f"Customer 'c{idx % 4}'", 5.00, 10.0),
                (f"ws-race::cust::c{idx % 4}::agent::a1", "Agent 'a1'", 5.00, 10.0),
            ]
            ok, _ = reserve_hierarchical_budget(scopes, 0.25)
            return ok

        with ThreadPoolExecutor(max_workers=10) as pool:
            results = list(pool.map(_race_worker, range(20)))

        self.assertEqual(sum(1 for x in results if x), 4)
        ws_day, _ = get_spend("ws-race")
        self.assertAlmostEqual(ws_day, 1.00, places=6)

    def test_step4_seven_day_history_and_weekly_slack_digest(self):
        import tempfile
        from pathlib import Path
        from app.digest import send_weekly_digest
        from app.history import EventStore, set_event_store

        now_ts = 1_750_000_000.0
        with tempfile.TemporaryDirectory() as tmp:
            store = EventStore(db_path=str(Path(tmp) / "events.db"), database_url="")

            # Old event (9 days ago -> must be excluded from 7-day digest)
            store.record_event(
                "ws-digest",
                event_type="request",
                customer_id="cust_old",
                agent_id="agent_old",
                model="gpt-4o",
                cost_usd=99.0,
                now=now_ts - 9 * 86400,
            )
            # Very old event (40 days ago -> must be deleted by 30-day prune)
            store.record_event(
                "ws-digest",
                event_type="request",
                customer_id="cust_ancient",
                agent_id="agent_ancient",
                cost_usd=50.0,
                now=now_ts - 40 * 86400,
            )

            # Recent events within 7-day window
            store.record_event(
                "ws-digest",
                event_type="request",
                customer_id="cust_acme",
                agent_id="billing-bot",
                model="groq/llama-3.3-70b-versatile",
                cost_usd=1.25,
                pii_count=2,
                now=now_ts - 2 * 86400,
            )
            store.record_event(
                "ws-digest",
                event_type="cache_hit",
                customer_id="cust_acme",
                agent_id="billing-bot",
                model="groq/llama-3.3-70b-versatile",
                saved_usd=0.45,
                now=now_ts - 1 * 86400,
            )
            store.record_event(
                "ws-digest",
                event_type="loop_blocked",
                customer_id="cust_beta",
                agent_id="research-agent",
                model="gpt-4o",
                trigger_code="mutated_loop_no_progress",
                saved_usd=2.10,
                now=now_ts - 3600,
            )
            store.record_event(
                "ws-digest",
                event_type="budget_blocked",
                customer_id="cust_beta",
                agent_id="research-agent",
                trigger_code="budget_cap",
                now=now_ts - 1800,
            )

            summary = store.get_window_summary("ws-digest", days=7, now=now_ts)
            self.assertEqual(summary["total_requests"], 2)
            self.assertEqual(summary["cache_hits"], 1)
            self.assertAlmostEqual(summary["total_spend_usd"], 1.25, places=4)
            self.assertAlmostEqual(summary["waste_prevented_usd"], 2.55, places=4)
            self.assertEqual(summary["incidents"]["loops_blocked"], 1)
            self.assertEqual(summary["incidents"]["budget_blocks"], 1)
            self.assertEqual(summary["incidents"]["pii_scrubbed"], 2)
            self.assertEqual(summary["top_agents"][0]["agent_id"], "billing-bot")
            self.assertNotIn("cust_old", [c["customer_id"] for c in summary["top_customers"]])

            # Retention prune removes 40-day-old record only
            pruned = store.prune_old_events(retention_days=30, now=now_ts)
            self.assertEqual(pruned, 1)

            # Dry-run Slack formatting + admin API preview
            set_event_store(store)
            try:
                res = self.client.post("/admin/digest/ws-digest/send?days=7&dry_run=true")
                self.assertEqual(res.status_code, 200)
                body = res.json()
                self.assertEqual(body["status"], "dry_run")
                self.assertIn("DHM Intelligence", body["slack_text"])
                self.assertIn("ws-digest", body["slack_text"])
            finally:
                set_event_store(None)

            # Live Slack dispatch via mocked _post_json
            settings = get_settings()
            orig_slack = settings.slack_webhook_url
            scheme = "https"
            host = "hooks.slack.com"
            settings.slack_webhook_url = f"{scheme}://{host}/services/T000/B000/XXXX"
            try:
                with patch("app.digest._post_json", return_value=True) as mock_post:
                    sent = send_weekly_digest("ws-digest", days=7, dry_run=False, store=store, now=now_ts)
                    self.assertTrue(sent["delivered"])
                    self.assertEqual(sent["status"], "sent")
                    self.assertEqual(sent["channel"], "slack")
                    mock_post.assert_called_once()
                    sent_payload = mock_post.call_args[0][1]
                    self.assertIn("billing-bot", sent_payload["text"])
                    self.assertIn("$1.2500", sent_payload["text"])
                    self.assertIn("$2.5500", sent_payload["text"])
            finally:
                settings.slack_webhook_url = orig_slack

    def test_dashboard_security_headers_csp_and_no_innerhtml(self):
        from pathlib import Path

        res = self.client.get("/dashboard/")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(res.headers.get("x-frame-options"), "DENY")
        self.assertEqual(res.headers.get("referrer-policy"), "no-referrer")
        csp = res.headers.get("content-security-policy", "")
        self.assertIn("default-src 'self'", csp)
        self.assertIn("font-src 'self'", csp)
        self.assertIn("connect-src 'self'", csp)

        html = Path("web/dashboard/index.html").read_text(encoding="utf-8")
        self.assertNotIn("innerHTML", html)
        self.assertNotIn("fonts.googleapis.com", html)
        self.assertNotIn("unpkg.com", html)
        self.assertNotIn("cdn.jsdelivr.net", html)
        self.assertIn("Demo workspace — synthetic data", html)
        self.assertIn("scripts/benchmark_breaker.py", html)


if __name__ == "__main__":
    unittest.main()
