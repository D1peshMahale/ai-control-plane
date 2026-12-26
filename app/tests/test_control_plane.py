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
        self.assertEqual(res.json()["version"], "0.6.0")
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


if __name__ == "__main__":
    unittest.main()
