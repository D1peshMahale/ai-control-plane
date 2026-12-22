import unittest
from unittest.mock import AsyncMock, MagicMock, patch
from fastapi.testclient import TestClient

from app.budget import estimate_cost, evaluate_budget
from app.cache import add_spend, check_runaway_loop, get_spend, reset_memory_state
from app.config import get_settings
from app.main import app
from app.secrets import inspect_and_scrub


class FakeHTTPResponse:
    def __init__(self, status_code: int, json_data: dict | None = None, text: str = ""):
        self.status_code = status_code
        self._json = json_data or {}
        self.text = text

    def json(self):
        return self._json


class FakeStreamResponse:
    def __init__(self, lines: list[str], status_code: int = 200):
        self.status_code = status_code
        self._lines = lines

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    async def aiter_lines(self):
        for line in self._lines:
            yield line

    async def aread(self):
        return b"stream error"


class TestAIControlPlane(unittest.TestCase):
    def setUp(self):
        reset_memory_state()
        get_settings.cache_clear()
        self.client = TestClient(app)

    def test_health_and_providers(self):
        res = self.client.get("/health")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["status"], "ok")

        prov = self.client.get("/admin/providers")
        self.assertEqual(prov.status_code, 200)
        names = [p["provider"] for p in prov.json()["providers"]]
        self.assertIn("groq", names)
        self.assertIn("gemini", names)
        self.assertIn("ollama", names)

    def test_secret_and_india_pii_scrubbing(self):
        sample = "My PAN is ABCDE1234F, email test@example.com, key sk-1234567890abcdefghij12345"
        # Monitor mode detects without modifying
        mon_text, mon_findings = inspect_and_scrub(sample, mode="monitor")
        self.assertEqual(mon_text, sample)
        self.assertIn("indian_pan", mon_findings)
        self.assertIn("email_address", mon_findings)
        self.assertIn("openai_api_key", mon_findings)

        # Redact mode masks all findings
        red_text, red_findings = inspect_and_scrub(sample, mode="redact")
        self.assertIn("[PAN_HIDDEN]", red_text)
        self.assertIn("[EMAIL_HIDDEN]", red_text)
        self.assertIn("[API_KEY_HIDDEN]", red_text)
        self.assertEqual(len(red_findings), 3)

    def test_budget_evaluation_and_auto_downgrade(self):
        # 85% of $10 daily limit -> allowed, triggers auto-downgrade
        decision = evaluate_budget(8.5, 8.5, 0.01, {"daily_budget": 10.0, "monthly_budget": 100.0})
        self.assertTrue(decision["allowed"])
        self.assertTrue(decision["should_downgrade"])

        # Over $10 daily limit -> blocked with formatted dollar limit
        over = evaluate_budget(10.01, 10.01, 0.05, {"daily_budget": 10.0, "monthly_budget": 100.0})
        self.assertFalse(over["allowed"])
        self.assertIn("$10.00", over["reason"])

    def test_velocity_agent_loop_circuit_breaker(self):
        settings = get_settings()
        original_limit = settings.max_calls_per_minute
        settings.max_calls_per_minute = 3
        try:
            for i in range(3):
                blocked, _ = check_runaway_loop("ws-vel", f"unique-hash-{i}", session_id="agent-1")
                self.assertFalse(blocked)
            blocked, reason = check_runaway_loop("ws-vel", "unique-hash-3", session_id="agent-1")
            self.assertTrue(blocked)
            self.assertIn("velocity loop", reason.lower())
        finally:
            settings.max_calls_per_minute = original_limit

    def test_multi_provider_fallback_and_cache_audit(self):
        settings = get_settings()
        settings.groq_api_key = "gsk_test_key"
        settings.gemini_api_key = "gem_test_key"

        # Primary (Groq) returns 429; fallback (Gemini) succeeds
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
                json={
                    "model": "groq/llama-3.3-70b-versatile",
                    "messages": [{"role": "user", "content": "Ping test"}],
                },
            )
            self.assertEqual(r1.status_code, 200)
            body = r1.json()
            self.assertTrue(body["control_plane"]["fallback_used"])
            self.assertEqual(body["control_plane"]["provider"], "gemini")

            # Second identical call should hit cache without calling httpx again
            r2 = self.client.post(
                "/v1/chat/completions",
                headers={"X-Workspace-Id": "ws-fb"},
                json={
                    "model": "groq/llama-3.3-70b-versatile",
                    "messages": [{"role": "user", "content": "Ping test"}],
                },
            )
            self.assertEqual(r2.status_code, 200)

        # Verify live spend & audit summary updated
        daily, _ = get_spend("ws-fb")
        self.assertGreater(daily, 0.0)
        audit = self.client.get("/admin/audit/ws-fb").json()
        self.assertEqual(audit["cache_hits"], 1)
        self.assertEqual(audit["fallbacks_used"], 1)

    def test_sse_streaming_passthrough(self):
        settings = get_settings()
        settings.groq_api_key = "gsk_test_key"

        sse_lines = [
            'data: {"choices":[{"delta":{"content":"Hello "}}]}',
            'data: {"choices":[{"delta":{"content":"world!"}}],"usage":{"prompt_tokens":12,"completion_tokens":4}}',
            "data: [DONE]",
        ]
        mock_client = MagicMock()
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock(return_value=False)
        mock_client.stream = MagicMock(return_value=FakeStreamResponse(sse_lines))

        with patch("app.proxy.httpx.AsyncClient", return_value=mock_client):
            res = self.client.post(
                "/v1/chat/completions",
                headers={"X-Workspace-Id": "ws-stream"},
                json={
                    "model": "groq/llama-3.3-70b-versatile",
                    "stream": True,
                    "messages": [{"role": "user", "content": "Stream hello"}],
                },
            )
            self.assertEqual(res.status_code, 200)
            self.assertIn("Hello ", res.text)
            self.assertIn("[DONE]", res.text)

    def test_workspace_kill_switch_pause_and_resume(self):
        p = self.client.post("/admin/workspaces/ws-kill/pause")
        self.assertEqual(p.status_code, 200)
        self.assertTrue(p.json()["paused"])

        blocked = self.client.post(
            "/v1/chat/completions",
            headers={"X-Workspace-Id": "ws-kill"},
            json={"model": "gemini/gemini-3.5-flash-lite", "messages": [{"role": "user", "content": "Hi"}]},
        )
        self.assertEqual(blocked.status_code, 423)

        r = self.client.post("/admin/workspaces/ws-kill/resume")
        self.assertEqual(r.status_code, 200)
        self.assertFalse(r.json()["paused"])

    def test_finops_ai_agent_tool_calling_loop(self):
        settings = get_settings()
        settings.gemini_api_key = "gem_test_key"

        tool_call_resp = FakeHTTPResponse(
            200,
            json_data={
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {
                                        "name": "get_workspace_telemetry",
                                        "arguments": '{"workspace_id": "ws-agent"}',
                                    },
                                }
                            ],
                        }
                    }
                ]
            },
        )
        final_resp = FakeHTTPResponse(
            200,
            json_data={
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": "Executive Audit: Workspace spend is ₹0.00. Enable caching to save 20%.",
                        }
                    }
                ]
            },
        )

        mock_client = MagicMock()
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock(return_value=False)
        mock_client.post = AsyncMock(side_effect=[tool_call_resp, final_resp])

        with patch("app.agent.httpx.AsyncClient", return_value=mock_client):
            res = self.client.post("/admin/agent/audit/ws-agent")
            self.assertEqual(res.status_code, 200)
            body = res.json()
            self.assertEqual(len(body["tool_calls_executed"]), 1)
            self.assertEqual(body["tool_calls_executed"][0]["tool"], "get_workspace_telemetry")
            self.assertIn("Executive Audit", body["report"])

    def test_avoidable_extra_spend_and_loop_savings_tracked(self):
        settings = get_settings()
        settings.openai_api_key = "sk-test-key"
        settings.max_calls_per_minute = 1

        ok_resp = FakeHTTPResponse(
            200,
            json_data={
                "id": "chatcmpl-exp",
                "choices": [{"message": {"role": "assistant", "content": "Billing"}}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 50},
            },
        )
        mock_client = MagicMock()
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock(return_value=False)
        mock_client.post = AsyncMock(return_value=ok_resp)

        try:
            with patch("app.proxy.httpx.AsyncClient", return_value=mock_client):
                # Call 1: short routine prompt sent to expensive gpt-4o -> tracks avoidable_extra_spend_usd
                r1 = self.client.post(
                    "/v1/chat/completions",
                    headers={"X-Workspace-Id": "ws-roi", "X-Agent-Session-Id": "sess-roi"},
                    json={
                        "model": "openai/gpt-4o",
                        "messages": [{"role": "user", "content": "Classify ticket: refund needed"}],
                    },
                )
                self.assertEqual(r1.status_code, 200)

                # Call 2 in same session -> blocked by velocity cap, tracks loop_savings_usd
                r2 = self.client.post(
                    "/v1/chat/completions",
                    headers={"X-Workspace-Id": "ws-roi", "X-Agent-Session-Id": "sess-roi"},
                    json={
                        "model": "openai/gpt-4o",
                        "messages": [{"role": "user", "content": "Classify ticket: another refund"}],
                    },
                )
                self.assertEqual(r2.status_code, 429)
        finally:
            settings.max_calls_per_minute = 30

        audit = self.client.get("/admin/audit/ws-roi").json()
        self.assertGreater(audit["avoidable_extra_spend_usd"], 0.0)
        self.assertGreater(audit["loop_savings_usd"], 0.0)
        self.assertGreater(audit["total_savings_usd"], 0.0)
        self.assertGreater(audit["total_savings_inr"], 0.0)

    def test_live_enforcement_mode_switch(self):
        # Switch to monitor mode live via API
        r = self.client.post("/admin/mode", json={"mode": "monitor"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["mode"], "monitor")

        self.assertEqual(self.client.get("/admin/mode").json()["mode"], "monitor")
        self.assertEqual(self.client.get("/health").json()["enforcement_mode"], "monitor")
        self.assertEqual(self.client.get("/admin/audit/ws-mode").json()["enforcement_mode"], "monitor")

        # Invalid mode returns 400
        bad = self.client.post("/admin/mode", json={"mode": "turbo"})
        self.assertEqual(bad.status_code, 400)


if __name__ == "__main__":
    unittest.main()
