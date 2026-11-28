#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

if [ -x "$HOME/.venvs/cipherchat/bin/python" ]; then
  PY="$HOME/.venvs/cipherchat/bin/python"
elif [ -x ".venv/bin/python" ]; then
  PY=".venv/bin/python"
else
  echo "[SETUP] Pertama kali jalan - menyiapkan environment & dependency..."
  python3 -m venv .venv
  ./.venv/bin/pip install --quiet -r requirements.txt
  PY=".venv/bin/python"
fi

exec "$PY" run_chat.py "$@"
