#!/usr/bin/env bash
set -e

echo "==============================================="
echo "  DHM Intelligence — AI Control Plane Setup"
echo "==============================================="

if [ ! -f ".env" ]; then
  read -r -p "Choose primary provider (1=Gemini, 2=OpenAI, 3=Groq, 4=Skip) [1]: " choice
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
fi

if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  docker compose up -d --build
  echo "DHM Intelligence is LIVE at http://localhost:8000/dashboard/"
  exit 0
fi

PYTHON_BIN="python3"
command -v python3 >/dev/null 2>&1 || PYTHON_BIN="python"
[ ! -d ".venv" ] && "$PYTHON_BIN" -m venv .venv
.venv/bin/pip install --quiet --upgrade pip
.venv/bin/pip install --quiet -r requirements.txt
exec .venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000
