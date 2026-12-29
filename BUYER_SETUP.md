# DHM Intelligence — 7-Day AI Waste Audit Setup Guide

Welcome to your **self-hosted 7-Day AI Waste Audit** by **DHM Intelligence**.
Everything runs inside your own server or VPC. Secrets and Indian PII are scrubbed locally before prompts are forwarded to the upstream LLM provider you configure (or stay 100% local if you route to Ollama), and zero raw prompts or secret values are stored.

> **Time required:** ~5 minutes · **Downtime:** Zero · **Recommended start mode:** `monitor` (log-only)

## Step 1: 1-Command Launch (Fastest)

- **Windows (PowerShell):** `.\install.ps1`
- **Mac / Linux (Terminal):** `bash install.sh`

For production (`APP_ENV=production`), set `ADMIN_TOKEN`, `WORKSPACE_API_KEYS` (or create hashed `dhm_live_...` keys via `scripts/dhm_keys.py`), and managed Redis in your local `.env`—v0.7.0 fails closed if required production auth or Redis is missing.

## Step 2: Connect 1 App or Agent (1 minute)

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://localhost:8000/v1",
    api_key="your-workspace-team-key",
    default_headers={
        "X-Agent-Session-Id": "agent-run-id",
    },
)
```

## Step 3: Verify Health & Dashboard

- Health: `http://localhost:8000/health` (returns `"version": "0.7.0"`)
- Dashboard: `http://localhost:8000/dashboard/`

## Step 4: Quick Smoke Test

- Run **Standard Prompt** twice in Live Policy Simulator -> confirm cache hit & savings increment.
- Run **PAN & Phone Leak** -> confirm **Sensitive Data Shielded** increments.
- Click **Generate Audit** -> confirm Executive Waste Audit loads cleanly.

**DHM Intelligence** · Founded by **Dipesh Hemant Mahale**
