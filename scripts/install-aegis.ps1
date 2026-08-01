<#
.SYNOPSIS
  Register AEGIS with the Windows Start Menu so typing "aegis" launches it.

.DESCRIPTION
  Creates two shortcuts under the *current user* only:

    %APPDATA%\Microsoft\Windows\Start Menu\Programs\AEGIS.lnk
    Desktop\AEGIS.lnk                                      (with -Desktop)

  Windows search indexes the Start Menu, so "aegis" in the taskbar box finds
  it. Nothing else on the system is touched: no PATH edits, no registry keys,
  no machine-wide state. Uninstall with -Remove.
#>

[CmdletBinding()]
param(
    [switch] $Desktop,
    [switch] $Remove
)

$ErrorActionPreference = 'Stop'

$Root      = Split-Path -Parent $PSScriptRoot
$Launcher  = Join-Path $Root 'scripts\aegis.ps1'
$StartMenu = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'
$Targets   = @(Join-Path $StartMenu 'AEGIS.lnk')
if ($Desktop) { $Targets += Join-Path ([Environment]::GetFolderPath('Desktop')) 'AEGIS.lnk' }

if ($Remove) {
    foreach ($t in $Targets + @(Join-Path ([Environment]::GetFolderPath('Desktop')) 'AEGIS.lnk')) {
        if (Test-Path $t) { Remove-Item $t -Force; Write-Host "Removed $t" }
    }
    Write-Host 'AEGIS shortcuts removed.'
    return
}

if (-not (Test-Path $Launcher)) { throw "Launcher not found at $Launcher" }

$shell = New-Object -ComObject WScript.Shell
foreach ($path in $Targets) {
    $lnk = $shell.CreateShortcut($path)
    $lnk.TargetPath       = (Get-Command powershell.exe).Source
    $lnk.Arguments        = "-NoLogo -ExecutionPolicy Bypass -File `"$Launcher`""
    $lnk.WorkingDirectory = $Root
    $lnk.Description      = 'AEGIS - Access Enforcement Gateway for Identity & Segmentation'
    # Shield icon from the Windows shell resources.
    $lnk.IconLocation     = "$env:SystemRoot\System32\imageres.dll,78"
    $lnk.WindowStyle      = 7   # start minimised; the launcher opens the browser
    $lnk.Save()
    Write-Host "Created $path"
}

Write-Host ''
Write-Host 'Done. Press the Windows key, type "aegis", hit Enter.' -ForegroundColor Green
Write-Host 'The lab starts in the background and the dashboard opens automatically.'
Write-Host ''
Write-Host 'To stop it:      powershell -File "' -NoNewline; Write-Host "$Launcher`" -Stop"
Write-Host 'To uninstall:    powershell -File "' -NoNewline; Write-Host "$PSCommandPath`" -Remove"
