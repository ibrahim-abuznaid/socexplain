#!/usr/bin/env bash
# Fast launcher for the SOC-Explain demo (WSL).
# Starts the FastAPI backend (:8000) and the Vite frontend (:5173), then opens the UI.
# Usage:  bash start-app.sh
set -u
ROOT="/mnt/c/ttu/socexplain"

echo "▶ starting SOC-Explain…"

# Backend — system python3 has uvicorn/fastapi (backend/.venv is a Windows venv, unusable in WSL)
if curl -s -o /dev/null --max-time 2 http://127.0.0.1:8000/api/live/status; then
  echo "  • backend already up on :8000"
else
  ( cd "$ROOT/backend" && nohup python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8000 \
      >/tmp/socexplain_backend.log 2>&1 & )
  echo "  • backend launching on :8000  (log: /tmp/socexplain_backend.log)"
fi

# Frontend — Vite dev server, proxies /api -> :8000
if curl -s -o /dev/null --max-time 2 http://127.0.0.1:5173/; then
  echo "  • frontend already up on :5173"
else
  ( cd "$ROOT/frontend" && nohup npm run dev >/tmp/socexplain_frontend.log 2>&1 & )
  echo "  • frontend launching on :5173 (log: /tmp/socexplain_frontend.log)"
fi

# Wait for both to answer, then open the browser
printf "  • waiting for servers"
for _ in $(seq 1 40); do
  if curl -s -o /dev/null --max-time 1 http://127.0.0.1:8000/api/live/status \
     && curl -s -o /dev/null --max-time 1 http://127.0.0.1:5173/; then
    echo " — ready ✓"
    cmd.exe /c start "" "http://localhost:5173/" >/dev/null 2>&1
    echo "▶ opened http://localhost:5173  — go to the Live tab. Fire alerts with fire-alert.bat or: python3 wazuh/simulate.py --once"
    exit 0
  fi
  printf "."
  sleep 1
done
echo ""
echo "⚠ servers didn't both come up in time — check /tmp/socexplain_*.log"
exit 1
