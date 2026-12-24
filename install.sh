#!/usr/bin/env bash
set -e

echo ""
echo "==============================================="
echo "  DHM Intelligence — AI Control Plane Setup"
echo "==============================================="
echo ""

# 1. Create .env if missing
if [ ! -f ".env" ]; then
  echo "No .env file found. Let's configure your private API key (stays 100% local)."
  echo "Choose your primary AI provider:"
  echo "  1) Google Gemini (default)"
  echo "  2) OpenAI"
  echo "  3) Groq"
  echo "  4) Skip for now (edit .env manually later)"
  read -r -p "Enter 1, 2, 3, or 4 [1]: " choice
  choice="${choice:-1}"

  {
    echo "ENFORCEMENT_MODE=monitor"
    if [ "$choice" = "1" ]; then
      read -r -p "Paste GEMINI_API_KEY: " key
      echo "GEMINI_API_KEY=$key"
      echo "DEFAULT_MODEL=gemini/gemini-3.5-flash-lite"
    elif [ "$choice" = "2" ]; then
      read -r -p "Paste OPENAI_API_KEY: " key
      echo "OPENAI_API_KEY=$key"
      echo "DEFAULT_MODEL=openai/gpt-4o-mini"
    elif [ "$choice" = "3" ]; then
      read -r -p "Paste GROQ_API_KEY: " key
      echo "GROQ_API_KEY=$key"
      echo "DEFAULT_MODEL=groq/llama-3.3-70b-versatile"
    fi
  } > .env
  echo "Created local .env in safe MONITOR mode."
else
  echo "Found existing .env file (keeping your settings)."
fi

# 2. Prefer Docker if installed and running
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  echo ""
  echo "Docker detected! Starting DHM Intelligence + Redis..."
  docker compose up -d --build
  echo ""
  echo "DHM Intelligence is LIVE!"
  echo "  Website:   http://localhost:8000/"
  echo "  Dashboard: http://localhost:8000/dashboard/"
  echo "  Stop with: docker compose down"
  exit 0
fi

# 3. Fallback to Python virtual environment
echo ""
echo "Docker not running — setting up with Python..."
PYTHON_BIN="python3"
if ! command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN="python"
fi

if [ ! -d ".venv" ]; then
  "$PYTHON_BIN" -m venv .venv
fi

echo "Installing dependencies..."
.venv/bin/pip install --quiet --upgrade pip
.venv/bin/pip install --quiet -r requirements.txt

echo ""
echo "DHM Intelligence is starting!"
echo "  Website:   http://localhost:8000/"
echo "  Dashboard: http://localhost:8000/dashboard/"
echo "  Press Ctrl+C to stop."
echo ""

exec .venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000
