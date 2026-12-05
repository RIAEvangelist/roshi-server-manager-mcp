# Cross-platform Windows setup script for Roshi's Server Manager MCP
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Test-Path ".venv")) {
    python -m venv .venv
}

.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"

Write-Host ""
Write-Host "Roshi's Server Manager MCP installed!" -ForegroundColor Green
Write-Host "  Start daemon & open dashboard: .\.venv\Scripts\roshi-servers.exe dashboard"
Write-Host "  Run tests:                     .\.venv\Scripts\pytest.exe"
