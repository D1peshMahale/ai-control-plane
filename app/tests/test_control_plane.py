import unittest
from unittest.mock import AsyncMock, MagicMock, patch
from fastapi.testclient import TestClient

from app.budget import estimate_cost, evaluate_budget, is_known_model
from app.cache import (
    add_spend,
    check_runaway_loop,
    get_spend,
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
        sample = (
            "My PAN is ABCDE1234F, email test@example.com, "
            "key sk-proj-1234567890abcdefghij12345, google AIzaSyD1234567890abcdefghijklmno12345"
        )
        # Monitor mode detects without modifying
        mon_text, mon_findings = inspect_and_scrub(sample, mode="monitor")
        self.assertEqual(mon_text, sample)
        self.assertIn("indian_pan", mon_findings)
        self.assertIn("email_address", mon_findings)
        self.assertIn("openai_api_key", mon_findings)
        self.assertIn("google_api_key", mon_findings)

        # Redact mode masks all findings
        red_text, red_findings = inspect_and_scrub(sample, mode="redact")
        self.assertIn("[PAN_HIDDEN]", red_text)
        self.assertIn("[EMAIL_HIDDEN]", red_text)
        self.assertIn("[API_KEY_HIDDEN]", red_text)
        self.assertNotIn("AIzaSyD", red_text)
        self.assertEqual(len(red_findings), 4)

    def test_tightened_aadhaar_phone_and_custom_keywords(self):
        settings = get_settings()
        # 12-digit order ID should NOT trigger Aadhaar false positive
        benign = "Order ID 123456789012 shipped on 2026-12-24."
        _, benign_findings = inspect_and_scrub(benign, mode="redact")
        self.assertEqual(benign_findings, [])

        # Formatted Aadhaar + valid India mobile + custom keyword SHOULD trigger
        settings.custom_sensitive_keywords = "Project Falcon"
        try:
            sensitive = "Aadhaar 2345 6789 0123 phone +91 9876543210 Project Falcon Confidential"
            scrubbed, findings = inspect_and_scrub(sensitive, mode="redact")
        finally:
            settings.custom_sensitive_keywords = ""
        self.assertIn("indian_aadhaar", findings)
        self.assertIn("indian_phone", findings)
        self.assertIn("custom_keyword", findings)
        self.assertNotIn("2345 6789 0123", scrubbed)
        self.assertNotIn("9876543210", scrubbed)
        self.assertNotIn("Project Falcon", scrubbed)

    def test_recursive_message_scanning_and_uninspectable_media(self):
        messages = [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "Here is my key sk-proj-abcdef1234567890abcdef1234"},
                    {"type": "image_url", "image_url": {"url": "https://example.com/id.png"}},
                ],
            },
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": "call_1",
                        "type": "function",
                        "function": {
                            "name": "lookup_user",
                            "arguments": '{"pan": "ABCDE1234F"}',
                        },
                    }
                ],
            },
        ]
        scrubbed_msgs, findings, uninspectable = inspect_and_scrub_messages(messages, mode="redact")
        self.assertIn("openai_api_key", findings)
        self.assertIn("indian_pan", findings)
        self.assertIn("image_url", uninspectable)
        self.assertIn("[API_KEY_HIDDEN]", scrubbed_msgs[0]["content"][0]["text"])
        self.assertIn("[PAN_HIDDEN]", scrubbed_msgs[1]["tool_calls"][0]["function"]["arguments"])

    def test_pii_block_mode_and_uninspectable_content_block(self):
        settings = get_settings()
        settings.groq_api_key = "gsk_test_key"
        settings.pii_action = "block"
        settings.block_uninspectable_content = True
        try:
            # PII should be blocked with 400
            r_pii = self.client.post(
                "/v1/chat/completions",
                headers={"X-Workspace-Id": "ws-block"},
                json={
                    "model": "groq/llama-3.3-70b-versatile",
                    "messages": [{"role": "user", "content": "My PAN is ABCDE1234F"}],
                },
            )
            self.assertEqual(r_pii.status_code, 400)
            self.assertIn("blocked", r_pii.json()["detail"].lower())

            # Image/file payload should be blocked with 400
            r_img = self.client.post(
                "/v1/chat/completions",
                headers={"X-Workspace-Id": "ws-block"},
                json={
                    "model": "groq/llama-3.3-70b-versatile",
                    "messages": [
                        {
                            "role": "user",
                            "content": [
                                {"type": "text", "text": "Read this"},
                                {"type": "image_url", "image_url": {"url": "https://example.com/a.png"}},
                            ],
                        }
                    ],
                },
            )
            self.assertEqual(r_img.status_code, 400)
            self.assertIn("uninspectable", r_img.json()["detail"].lower())
        finally:
            settings.pii_action = "mask"
            settings.block_uninspectable_content = False

    def test_admin_auth_and_team_api_key_workspace_derivation(self):
        settings = get_settings()
        settings.admin_token = "super-secret-admin-token"
        settings.workspace_api_keys = "team_sales_key:sales-ws,team_eng_key:eng-ws"
        settings.groq_api_key = "gsk_test_key"

        ok_resp = FakeHTTPResponse(
            200,
            json_data={
                "id": "chatcmpl-auth",
                "choices": [{"message": {"role": "assistant", "content": "OK"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5},
            },
        )
        mock_client = MagicMock()
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock(return_value=False)
        mock_client.post = AsyncMock(return_value=ok_resp)

        try:
            # Unauthenticated /admin call -> 401
            self.assertEqual(self.client.get("/admin/mode").status_code, 401)
            # Valid X-Admin-Token -> 200
            self.assertEqual(
                self.client.get("/admin/mode", headers={"X-Admin-Token": "super-secret-admin-token"}).status_code,
                200,
            )
            # Valid Authorization: Bearer -> 200
            self.assertEqual(
                self.client.get(
                    "/admin/mode",
                    headers={"Authorization": "Bearer super-secret-admin-token"},
                ).status_code,
                200,
            )

            # Missing/invalid team key -> 401
            bad_key = self.client.post(
                "/v1/chat/completions",
                headers={"Authorization": "Bearer wrong_key", "X-Workspace-Id": "spoofed-ws"},
                json={"model": "groq/llama-3.3-70b-versatile", "messages": [{"role": "user", "content": "Hi"}]},
            )
            self.assertEqual(bad_key.status_code, 401)

            # Valid team key derives workspace on server, ignoring spoofed X-Workspace-Id
            with patch("app.proxy.httpx.AsyncClient", return_value=mock_client):
                good_key = self.client.post(
                    "/v1/chat/completions",
                    headers={"Authorization": "Bearer team_sales_key", "X-Workspace-Id": "spoofed-ws"},
                    json={"model": "groq/llama-3.3-70b-versatile", "messages": [{"role": "user", "content": "Hi"}]},
                )
                self.assertEqual(good_key.status_code, 200)
                sales_spend, _ = get_spend("sales-ws")
                spoofed_spend, _ = get_spend("spoofed-ws")
                self.assertGreater(sales_spend, 0.0)
                self.assertEqual(spoofed_spend, 0.0)
        finally:
            settings.admin_token = ""
            settings.workspace_api_keys = ""

    def test_max_request_size_and_rate_limit(self):
        settings = get_settings()
        orig_size = settings.max_request_bytes
        orig_rate = settings.rate_limit_per_minute
        settings.max_request_bytes = 200
        settings.rate_limit_per_minute = 2
        settings.groq_api_key = "gsk_test_key"

        ok_resp = FakeHTTPResponse(
            200,
            json_data={
                "id": "chatcmpl-rl",
                "choices": [{"message": {"role": "assistant", "content": "OK"}}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 5},
            },
        )
        mock_client = MagicMock()
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock(return_value=False)
        mock_client.post = AsyncMock(return_value=ok_resp)

        try:
            # Oversized payload -> 413
            big = self.client.post(
                "/v1/chat/completions",
                headers={"X-Workspace-Id": "ws-size"},
                json={"model": "groq/llama-3.3-70b-versatile", "messages": [{"role": "user", "content": "A" * 500}]},
            )
            self.assertEqual(big.status_code, 413)

            settings.max_request_bytes = 262144
            with patch("app.proxy.httpx.AsyncClient", return_value=mock_client):
                for i in range(2):
                    r = self.client.post(
                        "/v1/chat/completions",
                        headers={"X-Workspace-Id": "ws-rl"},
                        json={"model": "groq/llama-3.3-70b-versatile", "messages": [{"role": "user", "content": f"Hi {i}"}]},
                    )
                    self.assertEqual(r.status_code, 200)
                r3 = self.client.post(
                    "/v1/chat/completions",
                    headers={"X-Workspace-Id": "ws-rl"},
                    json={"model": "groq/llama-3.3-70b-versatile", "messages": [{"role": "user", "content": "Hi 3"}]},
                )
                self.assertEqual(r3.status_code, 429)
        finally:
            settings.max_request_bytes = orig_size
            settings.rate_limit_per_minute = orig_rate

    def test_sanitized_upstream_errors(self):
        raw = "Upstream auth failed for sk-proj-secret1234567890abcdef and Bearer tok_9999999999"
        clean = sanitize_error_message(raw)
        self.assertNotIn("sk-proj-secret", clean)
        self.assertNotIn("tok_9999999999", clean)

    def test_budget_evaluation_token_limits_and_atomic_reservation(self):
        # 85% of $10 daily limit -> allowed, triggers auto-downgrade
        decision = evaluate_budget(8.5, 8.5, 0.01, {"daily_budget": 10.0, "monthly_budget": 100.0})
        self.assertTrue(decision["allowed"])
        self.assertTrue(decision["should_downgrade"])

        # Over $10 daily limit -> blocked with formatted dollar limit
        over = evaluate_budget(10.01, 10.01, 0.05, {"daily_budget": 10.0, "monthly_budget": 100.0})
        self.assertFalse(over["allowed"])
        self.assertIn("$10.00", over["reason"])

        # Daily token limit exceeded -> blocked
        tok_over = evaluate_budget(
            0.0,
            0.0,
            0.0,
            {"daily_budget": 10.0, "monthly_budget": 100.0, "daily_token_limit": 1000},
            daily_tokens=950,
            estimated_tokens=100,
        )
        self.assertFalse(tok_over["allowed"])
        self.assertIn("token limit", tok_over["reason"].lower())

        # Atomic budget reservation prevents parallel overshoot
        ok1, _ = reserve_budget("ws-atom", 6.0, daily_limit=10.0, monthly_limit=100.0)
        ok2, reason2 = reserve_budget("ws-atom", 6.0, daily_limit=10.0, monthly_limit=100.0)
        self.assertTrue(ok1)
        self.assertFalse(ok2)
        self.assertIn("limit", reason2.lower())
        settle_budget_reservation("ws-atom", 6.0, 2.0)
        d_after, _ = get_spend("ws-atom")
        self.assertAlmostEqual(d_after, 2.0, places=4)

        # Known vs unknown model detection
        self.assertTrue(is_known_model("gpt-4o"))
        self.assertFalse(is_known_model("mystery-model-9000"))

    def test_manager_override_and_compliance_log_export(self):
        settings = get_settings()
        settings.groq_api_key = "gsk_test_key"

        # Exhaust daily budget for ws-ovr
        add_spend("ws-ovr", 99.0)

        # Without override -> blocked 402
        blocked = self.client.post(
            "/v1/chat/completions",
            headers={"X-Workspace-Id": "ws-ovr"},
            json={"model": "groq/llama-3.3-70b-versatile", "messages": [{"role": "user", "content": "Need urgent help"}]},
        )
        self.assertEqual(blocked.status_code, 402)

        # Grant temporary manager override
        ovr = self.client.post(
            "/admin/workspaces/ws-ovr/override",
            json={"manager_id": "manager@company.com", "reason": "Month-end close", "ttl_minutes": 15},
        )
        self.assertEqual(ovr.status_code, 200)
        self.assertEqual(ovr.json()["override"]["manager_id"], "manager@company.com")

        ok_resp = FakeHTTPResponse(
            200,
            json_data={
                "id": "chatcmpl-ovr",
                "choices": [{"message": {"role": "assistant", "content": "Approved"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5},
            },
        )
        mock_client = MagicMock()
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock(return_value=False)
        mock_client.post = AsyncMock(return_value=ok_resp)

        with patch("app.proxy.httpx.AsyncClient", return_value=mock_client):
            allowed = self.client.post(
                "/v1/chat/completions",
                headers={"X-Workspace-Id": "ws-ovr"},
                json={
                    "model": "groq/llama-3.3-70b-versatile",
                    "messages": [{"role": "user", "content": "Urgent PAN ABCDE1234F"}],
                },
            )
            self.assertEqual(allowed.status_code, 200)
            self.assertTrue(allowed.json()["control_plane"]["override_used"])

        # Compliance logs filter + CSV export (and verify raw PAN is NEVER stored)
        logs_json = self.client.get("/admin/logs?workspace_id=ws-ovr").json()
        self.assertGreaterEqual(logs_json["count"], 2)
        self.assertNotIn("ABCDE1234F", str(logs_json))

        logs_csv = self.client.get("/admin/logs?workspace_id=ws-ovr&format=csv")
        self.assertEqual(logs_csv.status_code, 200)
        self.assertIn("text/csv", logs_csv.headers["content-type"])
        self.assertIn("indian_pan", logs_csv.text)
        self.assertNotIn("ABCDE1234F", logs_csv.text)

    def test_fail_mode_closed_when_redis_unavailable(self):
        settings = get_settings()
        orig_fail = settings.fail_mode
        settings.fail_mode = "closed"
        try:
            with patch("app.cache.get_redis", return_value=None):
                res = self.client.post(
                    "/v1/chat/completions",
                    headers={"X-Workspace-Id": "ws-fail"},
                    json={"model": "groq/llama-3.3-70b-versatile", "messages": [{"role": "user", "content": "Hi"}]},
                )
                self.assertEqual(res.status_code, 503)
        finally:
            settings.fail_mode = orig_fail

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

    def test_sse_streaming_passthrough_and_fallback(self):
        settings = get_settings()
        settings.groq_api_key = "gsk_test_key"
        settings.gemini_api_key = "gem_test_key"

        # Primary returns 500 stream error; fallback returns 200 SSE stream
        failed_stream = FakeStreamResponse([], status_code=500, error_body=b"upstream 500")
        ok_sse_lines = [
            'data: {"choices":[{"delta":{"content":"Hello "}}]}',
            'data: {"choices":[{"delta":{"content":"fallback!"}}],"usage":{"prompt_tokens":12,"completion_tokens":4}}',
            "data: [DONE]",
        ]
        ok_stream = FakeStreamResponse(ok_sse_lines, status_code=200)

        mock_client = MagicMock()
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock(return_value=False)
        mock_client.aclose = AsyncMock()
        mock_client.stream = MagicMock(side_effect=[failed_stream, ok_stream])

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
            self.assertIn("fallback!", res.text)
            self.assertIn("[DONE]", res.text)
            self.assertEqual(res.headers.get("X-Control-Plane-Fallback"), "true")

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
