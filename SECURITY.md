# Security & Trust Policy — DHM Intelligence AI Control Plane

**Version:** `0.7.0` | **License:** MIT | **Maintainer:** DHM Intelligence | **Architecture:** [`ARCHITECTURE.md`](ARCHITECTURE.md)

## Honest Data-Flow Statement

DHM Intelligence is designed as a **self-hosted gateway** that runs on your own server or cloud VPC:

1. **Before leaving your server:** Incoming prompts, message arrays, and tool arguments are scanned in memory for API keys, credentials, database/Redis URLs, JWTs, and Indian PII (PAN, Aadhaar, phone numbers, emails, and custom keywords).
2. **After redaction:** Scrubbed prompts **are forwarded to the upstream LLM provider you configure** (Gemini, Groq, OpenRouter, OpenAI, or local Ollama). If you want zero data to leave your machine at all, route only to a local Ollama endpoint.
3. **Zero prompt storage:** Compliance audit logs store **metadata only** (`timestamp`, `trace_id`, `workspace_id`, `actor`, `data_types`, `action`, `model`, `prev_hash`, `record_hash`) — never raw prompt text or detected secret values.

> **Important scope note:** Automated secret and PII redaction supports **DPDP-aware data hygiene**, but this software is **not legal advice** and does not by itself constitute statutory DPDP, SOC 2, or ISO 27001 certification.

## Production Security Checklist

Before exposing a production deployment to live traffic:

- Set `APP_ENV=production`.
- Set a strong random `ADMIN_TOKEN` (fail-closed: `/admin/*` returns `503` if unset, `401` on mismatch).
- Set `WORKSPACE_API_KEYS` (fail-closed: `/v1/*` rejects spoofable `X-Workspace-Id` headers if unset).
- Attach **managed Redis** for shared atomic budget reservations, rate limits, and kill-switch state across workers.
- Configure `SLACK_WEBHOOK_URL`, `DISCORD_WEBHOOK_URL`, or `ALERT_WEBHOOK_URL` so circuit-breaker trips and budget warnings notify your team immediately.
- Run the container with the included non-root `appuser` (`Dockerfile`).
- Rotate any API key that has ever been pasted into a chat, screenshot, ticket, or Git commit at the provider first.

## Known Limitations (Transparent Disclosure)

- Per-workspace SHA-256 hash-chained compliance logs detect accidental modification or row deletion inside the log stream, **not** an attacker with full write access to the database/Redis store who recomputes the entire chain. Export CSV snapshots or anchor the latest head hash externally for stronger tamper evidence.
- Current default secret/PII detection uses deterministic regex rules (`scripts/benchmark_security.py`: `100.0%` precision, `83.3%` recall, `0.0%` false alarms across 220 cases). All 20 misses are in the `adversarial_evasion` category (base64, split/spaced, leetspeak, or reversed secrets), and it does not yet defend against arbitrary semantic prompt injection.
- Dynamic workspace API keys (`dhm_live_...`, `app/keys.py`) are stored as SHA-256 hashes (or HMAC-SHA256 when `KEY_HASH_PEPPER` is set); set `KEY_HASH_PEPPER` in production for stronger resistance against offline dictionary attacks.
- Independent third-party penetration testing has not yet been performed on this open-source release.

## Reporting a Vulnerability

Do **not** open a public GitHub issue with live exploit details, secrets, or customer data. Report security issues privately via the repository's GitHub Security Advisory tab.
