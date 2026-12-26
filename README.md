# DHM Intelligence — AI Control Plane

A lightweight, **self-hosted AI Control Plane & Agent Circuit Breaker** by **DHM Intelligence** (MIT License). **Version `0.6.0`** adds printable AI Waste Audit reports, multi-channel webhook alerts, a drop-in LiteLLM guardrail plugin, and `SECURITY.md` with honest data-flow disclosures.

> **Honest Data-Flow:** Secrets and Indian PII are redacted locally before prompts are forwarded to the upstream LLM provider you configure (Gemini, Groq, OpenRouter, OpenAI, or local Ollama). Compliance logs store metadata only — zero raw prompt text or secret values are stored.

## What's New in v0.6.0 (Sales & Trust Edition)

- **Printable 7-Day AI Waste Audit Report (`GET /admin/audit/{workspace_id}/report`):** One-click **Audit Report (PDF)** button in the dashboard showing spend in `₹` and `$`, projected 30-day burn, cache savings, caught PII/secrets, model traffic, and circuit-breaker health.
- **Slack, Discord & Generic Webhook Alerts (`app/alerts.py`):** Non-blocking alerts with cooldown deduplication; wired to the Kill Switch and `POST /admin/alerts/test`.
- **Drop-In LiteLLM Guardrail Plugin (`plugins/litellm_guardrail.py`):** Lets teams already using LiteLLM add DHM's local secret/PII scrubber and velocity/loop breaker in minutes without replacing their gateway.
- **Trust Policy (`SECURITY.md`):** Clear production checklist, honest data-flow statement, and transparent known limitations.
- **Optional Production Flag (`ALLOW_IN_MEMORY_PROD`):** Documents when Redis is required vs. free-tier demos.

## What Was Upgraded in v0.5.0

- **Fail-closed production auth (`app/routes.py`):** Rejects `/admin/*` if `ADMIN_TOKEN` is unset and rejects spoofable `X-Workspace-Id` headers if `WORKSPACE_API_KEYS` is unset when `APP_ENV=production`.
- **Cross-tenant agent lock + fallback (`app/agent.py`):** Locks FinOps AI Agent tool calls to the authorized workspace (blocking prompt-injection cross-tenant reads) and adds multi-provider fallback.
- **Per-workspace hash-chained compliance logs (`app/cache.py`):** Scopes audit logs per workspace (`cc:compliance:logs:{workspace_id}`) and links every event with SHA-256 `prev_hash` / `record_hash` plus `trace_id`.
- **Redis reliability & atomic Lua reservations (`app/cache.py`):** Adds retry cooldown so Redis reconnects after transient errors, unique member IDs in sliding-window rate/velocity checks, atomic Lua budget reservations, and Redis `provider_counts`/`model_counts` parity.
- **Per-provider circuit breaker (`app/cache.py`, `app/proxy.py`):** Opens a cooldown breaker after consecutive 404/429/5xx/network errors and prioritizes healthy providers.
- **Non-poisoned caching & `unknown_model` fix (`app/proxy.py`):** Stores cache under the actual model served, skips caching auto-downgraded responses, and always logs `unknown_model_flagged` even when PII is also detected.
- **Streaming body size guard & `X-Request-Id` (`app/main.py`):** Counts streamed bytes so spoofed/missing `Content-Length` cannot OOM workers, and propagates `trace_id`.
- **Expanded secret patterns (`app/secrets.py`):** Adds Stripe live/test keys, database/Redis URLs with credentials, and JWT detection.
- **Supabase schema & RLS (`supabase/schema.sql`):** Adds missing `daily_token_limit`, `monthly_token_limit`, and `trace_id` columns, enables Row-Level Security, and denies direct `anon`/`authenticated` access.
- **Hardened container (`Dockerfile`):** Runs as non-root `appuser`.

## Quick Start (Local)

Copy your own `.env` file into this folder (do not commit it), then run:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

## Run Automated Tests & Security Benchmark

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s app/tests -v
.\.venv\Scripts\python.exe scripts/benchmark_security.py
```
