#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
if [ -x "$HOME/.venvs/cipherchat/bin/python" ]; then
  PY="$HOME/.venvs/cipherchat/bin/python"
elif [ -x ".venv/bin/python" ]; then
  PY=".venv/bin/python"
else
  PY="python3"
fi
exec "$PY" run_server.py "$@"
