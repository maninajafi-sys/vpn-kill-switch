<#
.SYNOPSIS
    Emergency: remove ONLY V2rayN Kill Switch filters and restore direct connectivity.
.DESCRIPTION
    Thin wrapper around KillSwitch.Recovery.exe (looked up next to this script, then in Program Files).
    Asks for elevation if needed. Never touches Windows Defender Firewall or other software.
#>
[CmdletBinding()]
param([switch]$StatusOnly)

$candidates = @(
    (Join-Path $PSScriptRoot 'KillSwitch.Recovery.exe'),
    (Join-Path $env:ProgramFiles 'V2rayN Kill Switch\KillSwitch.Recovery.exe')
)
$exe = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $exe) {
    Write-Host 'KillSwitch.Recovery.exe was not found next to this script or in Program Files.' -ForegroundColor Red
    exit 4
}

$verb = if ($StatusOnly) { 'status' } else { 'purge' }
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

if ($isAdmin) {
    & $exe $verb
    exit $LASTEXITCODE
}

# The tool's manifest requires elevation; run it in its own console so the result stays visible.
Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -ArgumentList "/k `"`"$exe`" $verb`"" -Verb RunAs
