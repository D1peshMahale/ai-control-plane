# DHM Intelligence — 7-Day AI Waste Audit Setup Guide

Welcome to your **self-hosted 7-Day AI Waste Audit** by **DHM Intelligence**.  
Everything runs **100% inside your own server or VPC**—your prompts, customer data, and API keys never leave your infrastructure.

> **Time required:** ~5 minutes · **Downtime:** Zero · **Recommended start mode:** `monitor` (log-only)

---

## Step 1: 1-Command Launch (Fastest)

Clone `D1peshMahale/ai-control-plane`, enter the folder, and run **one command**:

- **Windows (PowerShell):** `.\install.ps1`
- **Mac / Linux (Terminal):** `bash install.sh`

The installer automatically asks for your local API key (saved privately in `.env` in safe `monitor` mode), detects Docker or Python, and starts DHM Intelligence on `http://localhost:8000/dashboard/`.

### Or Manual Docker Setup

```bash
cd ai-control-plane
```

Create a local `.env` file in the project root with whichever AI provider key(s) you already use *(keep this file private—never send keys to DHM Intelligence)*:

```env
GEMINI_API_KEY=your_gemini_key_here
GROQ_API_KEY=your_groq_key_here
OPENAI_API_KEY=your_openai_key_here
ENFORCEMENT_MODE=monitor
```

Start the Control Plane and persistent Redis store:

```bash
docker compose up -d --build
```

Verify it is healthy:

```bash
curl http://localhost:8000/health
```

*(Expected: `"status": "ok"`, `"service": "DHM Intelligence"`, `"enforcement_mode": "monitor"`.)*

---

## Step 2: Connect 1 App or Agent (1 minute)

Point any OpenAI-compatible SDK (Python, Node, LangChain, CrewAI) to your private Control Plane URL—just **1 line changed**:

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://localhost:8000/v1",  # or internal Docker/VPC IP
    api_key="managed-by-control-plane",
    default_headers={
        "X-Workspace-Id": "your-team-or-client-name",
        "X-Agent-Session-Id": "agent-run-id",  # optional, enables velocity loop tracking
    },
)
```

---

## Step 3: Open Your Private Dashboard

- **Local machine:** Open `http://localhost:8000/dashboard/`
- **Remote server (recommended, keeps port `8000` private):** Run an SSH tunnel from your laptop:
  ```bash
  ssh -L 8000:localhost:8000 user@your-server-ip
  ```
  Then open `http://localhost:8000/dashboard/` in your browser.

### Choosing Your Protection Mode (Live Toggle — No Restart Needed)
Use the top-bar **`Monitor | Redact | Enforce`** switch anytime:
- **`Monitor`** *(best for Days 1–7)* — Logs spend, cache savings, avoidable extra spend, loops, and PII leaks **without blocking or altering** live traffic.
- **`Redact`** — Masks API keys, Bearer tokens, emails, phone numbers, PAN, and Aadhaar locally before requests leave your server.
- **`Enforce`** — Full active protection: masks PII, blocks runaway loops (`HTTP 429`), enforces budget caps (`HTTP 402`), and auto-downgrades models at 80% budget.

Use the **`Kill Switch`** button anytime to immediately pause a workspace (`HTTP 423 Locked`), and toggle **`₹ INR / $ USD`** for instant executive reporting.

---

## Step 4: Quick Smoke Test (30 seconds)
- [ ] Run **Standard Prompt** twice in **Live Policy Simulator** → confirm cache hit & savings increment.
- [ ] Run **PAN & Phone Leak** → confirm **Sensitive Data Shielded** increments.
- [ ] Click **Generate Audit** → confirm your live Executive Waste Audit loads cleanly.

---

## Step 5: Day-7 Waste Audit Review
At the end of Day 7, open your dashboard and review 4 numbers together with DHM Intelligence:
1. **Cache Savings (`₹` / `$`)** — Exact cost saved on repeated prompts.
2. **Avoidable Extra Spend (`₹` / `$`)** — Routine short prompts sent to oversized models.
3. **Loop Spend Prevented (`₹` / `$`)** — Runaway agent loops caught by the circuit breaker.
4. **Sensitive Data Shielded** — Leaked secrets or India DPDP PII intercepted locally.

If the audit shows zero meaningful savings or risk, simply stop the container (`docker compose down`) or keep using the MIT open-source edition free—zero obligation.

---

**DHM Intelligence** · Founded by **Dipesh Hemant Mahale**  
GitHub Repository: `D1peshMahale/ai-control-plane`
