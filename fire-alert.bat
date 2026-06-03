@echo off
setlocal enabledelayedexpansion
title SOC-Explain - Fire Wazuh Alert
cd /d "%~dp0"

REM ── Find a Python interpreter (prefer the backend venv) ──
set "PY="
if exist "backend\.venv\Scripts\python.exe" set "PY=backend\.venv\Scripts\python.exe"
if not defined PY ( where python >nul 2>&1 && set "PY=python" )
if not defined PY ( where py     >nul 2>&1 && set "PY=py" )
if not defined PY (
  echo.
  echo   ERROR: Python not found on this machine.
  echo.
  pause
  exit /b 1
)

:menu
cls
echo.
echo   ====================================================
echo       SOC-Explain   -   Fire a Wazuh Alert
echo   ====================================================
echo.
echo      1   Password Spray -^> Account Takeover    [critical]
echo      2   Lateral Movement via RDP              [high]
echo      3   Data Exfiltration via C2              [high]
echo      4   Privilege Escalation (Sched. Task)    [high]
echo      5   Phishing -^> Malware Execution         [critical]
echo      6   Kerberoasting -^> Domain Compromise    [critical]
echo      7   Ransomware (Living-off-the-Land)      [critical]
echo.
echo      A   Fire ALL 7 at once
echo      L   Loop - fire every 20s (close window to stop)
echo      Q   Quit
echo.
set "choice="
set /p "choice=   Pick 1-7, A, L, or Q  then Enter:  "

if /i "!choice!"=="Q" exit /b 0

set "ARGS="
if /i "!choice!"=="A" set "ARGS=--once"
if /i "!choice!"=="L" set "ARGS=--loop --interval 20"
if "!choice!"=="1" set "ARGS=--scenario 01 --once"
if "!choice!"=="2" set "ARGS=--scenario 02 --once"
if "!choice!"=="3" set "ARGS=--scenario 03 --once"
if "!choice!"=="4" set "ARGS=--scenario 04 --once"
if "!choice!"=="5" set "ARGS=--scenario 05 --once"
if "!choice!"=="6" set "ARGS=--scenario 06 --once"
if "!choice!"=="7" set "ARGS=--scenario 07 --once"

if not defined ARGS (
  echo   Invalid choice - try again.
  timeout /t 1 >nul
  goto menu
)

echo.
echo   Firing...
"%PY%" "wazuh\simulate.py" !ARGS!

if errorlevel 1 (
  echo.
  echo   ^>^> Could not fire. Is the backend running at http://localhost:8000 ?
  echo      Start it:  cd backend  ^&  .venv\Scripts\uvicorn app.main:app
  echo.
  pause
) else (
  echo.
  echo   Done.  Alt-Tab to the browser -^> Live tab and click the alert.
  timeout /t 2 >nul
)
goto menu
