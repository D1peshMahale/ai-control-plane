# AI Control Plane

A lightweight, self-hosted Python gateway and **Agent Circuit Breaker** to control AI spend, stop runaway agent loops, auto-downgrade models at 80% budget, cache repeated answers, and scrub secrets & India DPDP PII—built alongside IIT Roorkee (Jan–Aug 2027) starting at ₹0.

## Key Features (v0.2.0)
- **Multi-AI Routing & Auto-Failover:** Supports **Groq**, **Google Gemini**, **OpenRouter**, **OpenAI (BYOK)**, and local **Ollama** behind one OpenAI-compatible `/v1/chat/completions` endpoint with automatic fallback on `429` / `5xx`.
- **SSE Streaming & Tool-Call Pass-Through:** Drop-in compatible with OpenAI SDK, LangChain, CrewAI, and custom agent frameworks (`stream: true` supported).
- **Live Spend Caps + 80% Graceful Auto-Downgrade:** Tracks real daily/monthly spend in Redis (with automatic in-memory fallback for local dev) and downgrades expensive models to fast cheap models at 80% budget instead of crashing production.
- **2-Layer Runaway Agent Circuit Breaker:** Catches both repeated prompt loops and high-velocity tool-calling loops per `X-Agent-Session-Id`.
- **Secrets & India DPDP PII Shield:** Detects and redacts API keys, Bearer tokens, emails, phone numbers, PAN, and Aadhaar with `monitor`, `redact`, and `enforce` modes.
- **Live Waste Audit Dashboard:** Visit `/dashboard/` or `GET /admin/audit/{workspace_id}` for real-time USD/INR spend, cache savings, loops blocked, and provider status.

## Quick Start (Local, ₹0)
```powershell
# 1. Activate venv and install dependencies
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 2. Run the gateway (works even without Redis running locally)
uvicorn app.main:app --reload --port 8000

# 3. Open the live dashboard
# http://localhost:8000/dashboard/
```

## Self-Hosted Docker Deployment
```bash
docker compose up --build
```

## Run Tests
```powershell
.\.venv\Scripts\python.exe -m unittest discover -s app/tests -v
```
