# DHM Intelligence — AI Control Plane

A lightweight, **self-hosted AI Control Plane & Agent Circuit Breaker** by **DHM Intelligence** (MIT License) to stop runaway AI agent loops, auto-downgrade models at 80% budget, route across multiple LLM providers with automatic failover, redact secrets & India DPDP PII locally, and run a built-in **FinOps AI Agent** for automated Waste Audits.

Founded by **Dipesh Hemant Mahale** · Built in the open alongside the IIT Roorkee GenAI & Agentic AI program (starting at ₹0).

## Why Teams Use It
- **Stop 3 AM Runaway Agent Bills:** Two-layer circuit breaker (session velocity + repeated prompt detection) plus a **1-click Emergency Kill Switch** (`HTTP 423 Locked`).
- **Graceful 80% Auto-Downgrade:** Instead of crashing production when a team hits its cap, automatically downgrade from expensive frontier models to fast cheap models.
- **Zero-Trust Self-Hosting:** Runs inside your own Docker/VPC—raw prompts never leave your infrastructure.
- **Multi-AI Failover:** Unified OpenAI-compatible `/v1/chat/completions` endpoint across **Google Gemini**, **Groq**, **OpenRouter**, **OpenAI (BYOK)**, and local **Ollama** (with full SSE `stream: true` and tool-call pass-through).
- **Secrets & India DPDP PII Shield:** Detects and masks API keys, Bearer tokens, emails, phone numbers, PAN, and Aadhaar with `monitor`, `redact`, and `enforce` modes.
- **Built-in FinOps AI Agent:** Autonomous tool-calling agent (`POST /admin/agent/audit/{workspace_id}`) that inspects live spend, cache hit rate, and provider health to generate an executive **INR (₹) / USD ($)** Waste Audit.

## Architecture
```mermaid
flowchart LR
    App["App / AI Agent (1-line base_url)"] --> GW["DHM Intelligence (FastAPI)"]
    GW --> KS["Kill Switch & Loop Breaker"]
    KS --> PII["Secrets & DPDP PII Shield"]
    PII --> Cache["Redis / In-Memory Cache"]
    Cache --> Budget["Spend Caps & 80% Auto-Downgrade"]
    Budget --> Pool["Multi-AI Pool (Gemini / Groq / OpenAI / Ollama)"]
    GW --> Agent["FinOps AI Agent (Tool-Calling Waste Audit)"]
    GW --> UI["Live INR/USD Dashboard (/dashboard/)"]
```

## 1-Line Drop-In Setup (OpenAI SDK / LangChain / CrewAI)
```python
from openai import OpenAI

client = OpenAI(
    base_url="http://localhost:8000/v1",
    api_key="managed-by-control-plane",
    default_headers={
        "X-Workspace-Id": "team-alpha",
        "X-Agent-Session-Id": "agent-run-42",
    },
)
```

## Quick Start (Local, ₹0)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Add GEMINI_API_KEY and/or GROQ_API_KEY to a local .env file, then run:
uvicorn app.main:app --reload --port 8000
```

Open `http://localhost:8000/dashboard/` for the live INR/USD Dashboard, Playground, Kill Switch, and FinOps AI Agent.

## Self-Hosted Docker & Persistent Supabase Logs
```bash
docker compose up --build
```
To persist request logs and workspace budgets in Supabase/PostgreSQL, run [`supabase/schema.sql`](supabase/schema.sql) in your Supabase SQL Editor and add `SUPABASE_URL` and `SUPABASE_KEY` to `.env`.

## Run Automated Tests
```powershell
.\.venv\Scripts\python.exe -m unittest discover -s app/tests -v
```
