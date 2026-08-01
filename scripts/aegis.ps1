<#
.SYNOPSIS
  Start AEGIS and open the dashboard.

.DESCRIPTION
  Idempotent: if the proxy is already answering on its port, this just opens
  the browser instead of starting a second copy. Otherwise it starts the lab
  detached, waits for the health endpoint, and then opens the dashboard.

  Installed as a Start Menu entry by scripts/install-aegis.ps1, so typing
  "aegis" into the Windows search box runs it.
#>

[CmdletBinding()]
param(
    [int]    $Port      = 8080,
    [switch] $NoBrowser,
    [switch] $Stop
)

$ErrorActionPreference = 'Stop'

$Root      = Split-Path -Parent $PSScriptRoot
$VenvPy    = Join-Path $Root '.venv\Scripts\python.exe'
$Pythonw   = Join-Path $Root '.venv\Scripts\pythonw.exe'
$RunLab    = Join-Path $Root 'scripts\run_lab.py'
$Dashboard = "http://127.0.0.1:$Port/_aegis/dashboard"

function Test-Aegis {
    try {
        $null = Invoke-RestMethod "http://127.0.0.1:$Port/_aegis/health" -TimeoutSec 2
        return $true
    } catch { return $false }
}

function Stop-Aegis {
    $procs = Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'" |
             Where-Object { $_.CommandLine -like '*run_lab*' -or $_.CommandLine -like '*app.main:app*' -or $_.CommandLine -like '*upstream:app*' }
    if (-not $procs) { Write-Host 'AEGIS is not running.'; return }
    foreach ($p in $procs) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
    Write-Host "Stopped AEGIS ($($procs.Count) process(es))."
}

if ($Stop) { Stop-Aegis; return }

if (-not (Test-Path $VenvPy)) {
    Write-Host 'AEGIS is not set up yet. Run this once:' -ForegroundColor Yellow
    Write-Host "  cd `"$Root`""
    Write-Host '  python -m venv .venv'
    Write-Host '  .venv\Scripts\python.exe -m pip install -r proxy\requirements.txt'
    Write-Host '  .venv\Scripts\python.exe scripts\seed_identities.py'
    Read-Host 'Press Enter to close'
    exit 1
}

if (Test-Aegis) {
    Write-Host "AEGIS already running on port $Port."
} else {
    Write-Host 'Starting AEGIS...'
    # pythonw keeps the console hidden; fall back to python if it is missing.
    $exe = if (Test-Path $Pythonw) { $Pythonw } else { $VenvPy }
    # The argument must be quoted explicitly: Start-Process does not quote
    # ArgumentList entries, so a path containing spaces would be split.
    Start-Process -FilePath $exe -ArgumentList "`"$RunLab`"" -WorkingDirectory $Root -WindowStyle Hidden

    $deadline = (Get-Date).AddSeconds(45)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 600
        if (Test-Aegis) { break }
    }

    if (-not (Test-Aegis)) {
        Write-Host 'AEGIS did not come up within 45s.' -ForegroundColor Red
        Write-Host 'Run it in the foreground to see the error:' -ForegroundColor Yellow
        Write-Host "  cd `"$Root`"; .venv\Scripts\python.exe scripts\run_lab.py"
        Read-Host 'Press Enter to close'
        exit 1
    }
    Write-Host "AEGIS is up on http://127.0.0.1:$Port"
}

if (-not $NoBrowser) { Start-Process $Dashboard }
