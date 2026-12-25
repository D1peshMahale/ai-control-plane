# DHM Intelligence — 7-Day AI Waste Audit Setup Guide

Welcome to your **self-hosted 7-Day AI Waste Audit** by **DHM Intelligence**.
Everything runs **100% inside your own server or VPC**—your prompts, customer data, and API keys never leave your infrastructure.

> **Time required:** ~5 minutes · **Downtime:** Zero · **Recommended start mode:** `monitor` (log-only)

## Step 1: 1-Command Launch (Fastest)

- **Windows (PowerShell):** `.\install.ps1`
- **Mac / Linux (Terminal):** `bash install.sh`

For production (`APP_ENV=production`), be sure to set both `ADMIN_TOKEN` and `WORKSPACE_API_KEYS` in your local `.env`—v0.5.0 fails closed if either is blank in production.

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

- Health: `http://localhost:8000/health` (returns `"version": "0.5.0"`)
- Dashboard: `http://localhost:8000/dashboard/`

## Step 4: Quick Smoke Test

- Run **Standard Prompt** twice in Live Policy Simulator -> confirm cache hit & savings increment.
- Run **PAN & Phone Leak** -> confirm **Sensitive Data Shielded** increments.
- Click **Generate Audit** -> confirm Executive Waste Audit loads cleanly.

**DHM Intelligence** · Founded by **Dipesh Hemant Mahale**
