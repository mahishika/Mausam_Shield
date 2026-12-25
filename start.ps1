param(
    [switch]$Docker
)

$ErrorActionPreference = "Stop"

if ($Docker) {
    docker-compose up --build
    exit $LASTEXITCODE
}

if (-not (Test-Path ".env")) {
    Copy-Item ".env.example" ".env"
}

Write-Host "[MausamShield] Running pre-deploy security gate..."
.\.venv\Scripts\python.exe scripts\security_scan.py
if ($LASTEXITCODE -ne 0) {
    Write-Error "Security gate failed! Deployment blocked."
    exit 1
}

Write-Host "[MausamShield] Starting all services..."
.\.venv\Scripts\python.exe scripts\run_all.py
