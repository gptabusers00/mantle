# MantleAudit - one-command boot (Windows PowerShell)
# Runs in demo mode by default, no keys required.

$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

if (-not (Test-Path ".venv")) {
    Write-Host "[mantleaudit] creating virtual env..."
    python -m venv .venv
}

# Activate venv
. .\.venv\Scripts\Activate.ps1

Write-Host "[mantleaudit] installing dependencies..."
python -m pip install --quiet --upgrade pip
python -m pip install --quiet -r requirements.txt

if (-not $env:MANTLEAUDIT_MODE) { $env:MANTLEAUDIT_MODE = "demo" }
$env:PYTHONPATH = $PSScriptRoot

Write-Host ""
Write-Host "============================================================"
Write-Host " MantleAudit running on http://localhost:8000"
Write-Host " Mode: $env:MANTLEAUDIT_MODE  (set MANTLEAUDIT_MODE=live for live LLM)"
Write-Host " Press Ctrl+C to stop."
Write-Host "============================================================"
Write-Host ""

python -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8000
