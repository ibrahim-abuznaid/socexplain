# SOC-Explain Live Demo Launcher
# Run from the project root: .\wazuh\start-live-demo.ps1
#
# Fires the 5 built-in attack scenarios as Wazuh-formatted alerts
# into the Live tab. No Wazuh Docker stack required.
#
# Prerequisites:
#   - Backend running: cd backend && .venv\Scripts\uvicorn app.main:app --reload
#   - Frontend running: cd frontend && npm run dev

param(
    [float]$Interval = 10,
    [string]$Scenario = "",
    [switch]$Loop,
    [switch]$Once
)

$ErrorActionPreference = "Stop"

Write-Host ""
Write-Host "  SOC-Explain Live Demo" -ForegroundColor Cyan
Write-Host "  Checking backend..." -ForegroundColor Gray

# Verify backend is up
try {
    $status = Invoke-RestMethod -Uri "http://localhost:8000/api/live/status" -TimeoutSec 5
    Write-Host "  Backend OK - Wazuh configured: $($status.wazuh_configured)" -ForegroundColor Green
} catch {
    Write-Host "  ERROR: Backend is not running at http://localhost:8000" -ForegroundColor Red
    Write-Host "  Start it with: cd backend && .venv\Scripts\uvicorn app.main:app --reload" -ForegroundColor Yellow
    exit 1
}

Write-Host ""
Write-Host "  Starting alert simulation..." -ForegroundColor Cyan
Write-Host "  Open the SOC-Explain UI and click the [Live] tab." -ForegroundColor Yellow
Write-Host ""

# Find Python
$python = $null
foreach ($p in @("python", "python3", ".venv\Scripts\python")) {
    try {
        $v = & $p --version 2>&1
        if ($v -match "Python 3") { $python = $p; break }
    } catch {}
}

if (-not $python) {
    Write-Host "  ERROR: Python 3 not found. Activate your venv first." -ForegroundColor Red
    exit 1
}

# Build args
$args_list = @("wazuh\simulate.py", "--interval", $Interval)
if ($Scenario) { $args_list += @("--scenario", $Scenario) }
if ($Loop)     { $args_list += "--loop" }
if ($Once)     { $args_list += "--once" }

& $python @args_list
