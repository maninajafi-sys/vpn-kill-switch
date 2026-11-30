#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Uninstalls V2rayN Kill Switch.
.DESCRIPTION
    Removing the product requires removing its WFP filters first (otherwise direct internet would stay
    blocked with no tool left to unblock it). This script therefore:
      1. asks for explicit confirmation,
      2. runs KillSwitch.Recovery purge (intent OFF, stop service, remove ONLY this product's filters, verify),
      3. aborts (keeping every file, including the recovery tool) if removal is not verified,
      4. deletes the service, shortcuts and program files.
    Windows Defender Firewall rules, other software's filters and v2rayN are never touched.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'V2rayN Kill Switch'),
    [switch]$Yes,
    [switch]$RemoveData
)
$ErrorActionPreference = 'Stop'
$ServiceName = 'V2rayNKillSwitch'
$recovery = Join-Path $InstallDir 'KillSwitch.Recovery.exe'

if (-not $Yes) {
    Write-Host 'Uninstalling removes all kill switch filters and restores direct internet access.' -ForegroundColor Yellow
    Write-Host 'If your VPN drops afterwards, your real IP will no longer be protected.' -ForegroundColor Yellow
    if ((Read-Host 'Type YES to continue') -ne 'YES') { Write-Host 'Cancelled.'; exit 1 }
}

# 1-3. Verified removal of our filters (Recovery also stops the service and records intent OFF).
if (Test-Path $recovery) {
    & $recovery purge --yes
    $code = $LASTEXITCODE
    if ($code -ne 0) {
        Write-Host ''
        Write-Host "Filter removal was NOT verified (exit code $code). Uninstall aborted; nothing was deleted." -ForegroundColor Red
        Write-Host 'Reboot, then run this script again. KillSwitch.Recovery.exe remains available in:' -ForegroundColor Red
        Write-Host "  $InstallDir"
        exit 2
    }
} else {
    Write-Host "KillSwitch.Recovery.exe not found in $InstallDir; cannot verify filter removal. Uninstall aborted." -ForegroundColor Red
    exit 3
}

# 4. Remove service, shortcuts, files.
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    & sc.exe delete $ServiceName | Out-Null
}

$menu = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\V2rayN Kill Switch'
if (Test-Path $menu) { Remove-Item $menu -Recurse -Force }

# Dashboard autostart for the current user only (other users' HKCU entries point to a missing file and are harmless).
Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'V2rayNKillSwitch' -ErrorAction SilentlyContinue

Get-Process -Name 'KillSwitch.App' -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Milliseconds 500
Remove-Item $InstallDir -Recurse -Force

$data = Join-Path $env:ProgramData 'V2rayNKillSwitch'
if ($RemoveData -and (Test-Path $data)) {
    Remove-Item $data -Recurse -Force
    Write-Host 'Settings, DNS cache and security logs removed.'
} elseif (Test-Path $data) {
    Write-Host "Settings and security logs kept in $data (use -RemoveData to delete)."
}

Write-Host 'V2rayN Kill Switch was uninstalled. Direct connectivity is restored.' -ForegroundColor Green
