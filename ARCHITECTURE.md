# Architecture & Technical Reference — DHM Intelligence AI Control Plane

**Version:** `0.7.0` | **License:** MIT | **Maintainer:** DHM Intelligence  
**Repository:** https://github.com/D1peshMahale/ai-control-plane

This document answers the five technical pre-screen areas engineering teams typically review before testing DHM Intelligence: **system architecture, API key handling, data storage, external telemetry, and reproducible benchmark results**.

---

## 1. System Architecture

DHM Intelligence is a lightweight, self-hosted **FastAPI reverse proxy** (`app/main.py`, `app/proxy.py`, `app/routes.py`) that sits between your AI agents and upstream LLM providers (OpenAI, OpenRouter, Gemini, Groq, or local Ollama). Teams already running LiteLLM can also drop in `plugins/litellm_guardrail.py` without replacing their gateway.

### Request Pipeline (Hot Path)

```
Client / Agent
  │  POST /v1/chat/completions  (Authorization: Bearer dhm_live_...)
  ▼
1. Middleware (app/main.py)
   - Attaches X-Request-Id trace_id
   - Stream-counts body bytes (returns 413 if > MAX_REQUEST_BYTES)
   - Applies strict security headers (CSP default-src 'self', nosniff, DENY)
  ▼
2. Auth & Failed-Auth Rate Limit (app/routes.py, app/keys.py)
   - Verifies workspace API key hash against Redis cache / SQLite WAL or Postgres
   - Uniform 401 on invalid/revoked key; rate-limits repeated failed auth attempts
  ▼
3. Local Secret & PII Scrubber (app/secrets.py)
   - Deterministic regex scan in memory for API keys, Stripe/DB/Redis URLs,
     JWTs, DHM keys (dhm_live_...), and Indian PII (PAN, Aadhaar, phone, email)
  ▼
4. 3-Layer Agent Circuit Breaker (app/breaker.py)
   - Detects mutated loops, repeated tool errors, and runaway spend patterns
   - Keeps benign batch/polling jobs safe
  ▼
5. Atomic Hierarchical Budget Reservation (app/cache.py)
   - Single-Lua Redis reservation across workspace -> customer -> agent
   - Auto-downgrades or blocks when caps are hit
  ▼
6. Response Cache & Per-Provider Circuit Breaker (app/cache.py, app/proxy.py)
   - Serves exact cached hits when enabled (skips auto-downgraded responses)
   - Routes to healthy upstream providers; opens cooldown breaker on 404/429/5xx
  ▼
7. Metadata-Only Logging (app/history.py, app/cache.py)
   - Writes usage/incident metadata to SQLite/Postgres + SHA-256 hash chain
   - Zero raw prompt text, completions, or secret values persisted
```

### Deployment Topology

- **Local / Self-Hosted (`docker-compose.yml`):** Non-root `appuser` container (`Dockerfile`) paired with `redis:7-alpine` (AOF enabled) and a persistent volume for SQLite WAL (`/data/dhm_keys.db`). Ports bind to `127.0.0.1:8000` by default.
- **Database Option:** Automatically switches from SQLite WAL (`KEYS_DB_PATH`) to Postgres when `DATABASE_URL` starts with `postgres://` or `postgresql://`.
- **Production Guardrails (`APP_ENV=production`):** Fails closed if `ADMIN_TOKEN` is unset, if `WORKSPACE_API_KEYS` is unset (no spoofable `X-Workspace-Id`), or if Redis is unavailable (unless explicitly overridden for demos via `ALLOW_IN_MEMORY_PROD`).

---

## 2. API Key Handling

- **Dynamic Workspace Keys (`app/keys.py`, `scripts/dhm_keys.py`):**
  - Prefixed `dhm_live_...` and shown **once** on creation.
  - Stored **only as a SHA-256 hash** — or **HMAC-SHA256** when `KEY_HASH_PEPPER` is configured — alongside a short prefix for lookup. Plaintext keys are never written to disk or database.
  - Revocation propagates immediately via Redis across workers.
- **Admin Auth (`/admin/*`, `app/routes.py`):**
  - Protected by `ADMIN_TOKEN` (fail-closed `503` if unset in production, `401` on mismatch).
  - Admin actions (including weekly Slack digest triggers and kill-switch changes) require credentials and are rate-limited.
  - Key creation, rotation, and revocation are CLI/API-only (`scripts/dhm_keys.py`) and intentionally **not exposed** on the public web dashboard.
- **Upstream Provider Keys:** Remain strictly in your own server environment variables (e.g., `OPENAI_API_KEY`, `GROQ_API_KEY`, `OPENROUTER_API_KEY`, `GEMINI_API_KEY`) and are never logged or returned in error messages (sanitized upstream errors).

---

## 3. Data Storage

**No raw prompts, completions, or detected secret values are persisted.**

| Store | What Is Stored | Retention / Scope |
|---|---|---|
| **Redis** (`app/cache.py`) | Ephemeral sliding-window rate limits, atomic budget counters, kill-switch flags, provider circuit-breaker state, revoked-key cache, optional response cache, and per-workspace SHA-256 hash-chained compliance metadata (`cc:compliance:logs:{workspace_id}`). | Ephemeral / TTL-managed |
| **SQLite WAL / Postgres** (`app/keys.py`) | Hashed workspace API keys (`prefix`, `key_hash`, status, scope metadata). | Persistent until revoked/deleted |
| **SQLite WAL / Postgres** (`app/history.py`, table `dhm_usage_events`) | Metadata only: `ts_epoch`, `created_at`, `workspace_id`, `customer_id`, `agent_id`, `model`, `event_type`, `trigger_code`, `cost_usd`, `saved_usd`, `pii_count`. | Bounded via `prune_old_events(retention_days=30)` (minimum clamp: 7 days) |

---

## 4. External Telemetry

**Zero phone-home telemetry, zero analytics, and zero third-party tracking.**

- **Outbound HTTP (`app/proxy.py`, `app/agent.py`, `app/alerts.py`):** The server only makes outbound requests to:
  1. Upstream LLM providers you explicitly configure (OpenAI, OpenRouter, Gemini, Groq, or local Ollama).
  2. Optional alert/digest webhooks (`SLACK_WEBHOOK_URL`, `DISCORD_WEBHOOK_URL`, `ALERT_WEBHOOK_URL`) you explicitly configure, protected by an SSRF guard (`test_alert_webhook_ssrf_guard`).
- **Local-only option:** Pointing upstream traffic to a local Ollama instance keeps prompts strictly on your machine.
- **Dashboard (`web/dashboard/index.html`):** Single-file vanilla JS using `textContent` (no `innerHTML` for API data), system font stack, **zero external CDN fonts or scripts**, and a strict CSP (`default-src 'self'`).

---

## 5. Benchmark Results (Reproducible, Self-Authored Harnesses)

All benchmarks below are **self-authored** synthetic test harnesses included in this repository so any reviewer can verify them locally. They should be read as reproducible baseline checks rather than third-party audits.

**Last verified:** 2026-12-29 (commit `79227b6` on Python `.venv`)

### A. 3-Layer Agent Circuit Breaker (`scripts/benchmark_breaker.py`)
```powershell
python scripts/benchmark_breaker.py
```
- **Group 1 (Mutated/Tool/Spend loops caught in <= 3 reps):** `20/20` (`100.0%`)
- **Group 2 (Benign batch/polling/tools false blocks):** `0/60` (`0.0%`)
- **Group 3 (Mixed traffic):** `5/5` loops caught, `0/20` false blocks
- **Overall loop catch (<= 3 reps):** `25/25` (`100.0%`)
- **Overall benign false-block rate:** `0/80` (`0.0%`, target `< 2.0%`)
- **Avg added delay:** `0.030 ms / call` (`155` calls)

### B. Secret & PII Scrubber (`scripts/benchmark_security.py`)
```powershell
python scripts/benchmark_security.py
```
- **Dataset:** `220` cases (`120` sensitive, `100` benign)
- **Confusion matrix:** `TP=100`, `FN=20`, `TN=100`, `FP=0`
- **Precision:** `100.0%` | **Recall:** `83.3%` (`100/120`) | **F1:** `90.9%`
- **False alarm rate:** `0.0%` (`0/100`)
- **Avg added delay:** `0.018 ms / request` (`1,100` runs)
- **Category breakdown:** `api_keys` `24/24`, `auth_and_db` `20/20`, `india_pii` `24/24`, `email_and_custom` `16/16`, `structured_payloads` `16/16`, `adversarial_evasion` `0/20`
- **Honest gap:** All `20` misses are in `adversarial_evasion` (base64-encoded, split/spaced, leetspeak, or reversed secrets). Deterministic regex does not defend against obfuscated evasion or arbitrary semantic prompt injection.

### C. Automated Test Suite (`app/tests/test_control_plane.py`)
```powershell
python -m unittest discover -s app/tests -v
```
- **Result:** `21/21` unit tests passing (`1.682s`), covering fail-closed auth, cross-tenant locks, SSRF guards, CSP/no-`innerHTML` checks, atomic hierarchical budgets, hashed key persistence/revocation, 7-day history + Slack digest, and 3-layer circuit breaker behavior.
