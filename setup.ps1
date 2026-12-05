# Cross-platform Windows setup script for Roshi's Server Manager MCP
param(
    [switch]$SkipTrust,
    [switch]$NoElevate,
    [switch]$Autostart
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Test-Path ".venv")) {
    python -m venv .venv
}

.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"

if (-not $SkipTrust) {
    Write-Host ""
    Write-Host "Configuring Shared Roshi Local HTTPS CA & roshi.*.local hostnames..." -ForegroundColor Cyan
    $setupArgs = @("setup")
    if ($NoElevate) { $setupArgs += "--no-elevate" }
    if ($Autostart) { $setupArgs += "--autostart" }
    & .\.venv\Scripts\roshi-servers.exe @setupArgs
}

Write-Host ""
Write-Host "Roshi's Server Manager MCP installed!" -ForegroundColor Green
Write-Host "  Shared HTTPS dashboard:        https://roshi.servers.local/  (or https://roshi.servers.localhost/)"
Write-Host "  Start daemon & open dashboard: .\.venv\Scripts\roshi-servers.exe dashboard"
Write-Host "  Re-run HTTPS/hosts setup:      .\.venv\Scripts\roshi-servers.exe setup"
Write-Host "  Run tests:                     .\.venv\Scripts\pytest.exe"
