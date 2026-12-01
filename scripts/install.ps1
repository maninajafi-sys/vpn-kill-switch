#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs (or upgrades) VPN Kill Switch.
.DESCRIPTION
    - Copies the published files to the install directory (writable only by SYSTEM/Administrators).
    - Registers the Windows service (automatic start, depends on BFE, restart on failure).
    - Creates Start menu shortcuts for the dashboard and for emergency recovery.
    It does NOT turn the kill switch on, does NOT modify v2rayN, and does NOT touch Windows Defender
    Firewall rules or any other software's WFP filters.

    Upgrade note: the running service is stopped while files are replaced. If the kill switch is ON,
    persistent blocks stay in place during the upgrade, so internet access (including the VPN) pauses
    until the new service starts and re-verifies the tunnel. This is intentional (fail-closed).
#>
[CmdletBinding()]
param(
    [string]$SourceDir = $PSScriptRoot,
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'VPN Kill Switch'),
    [switch]$NoStart
)
$ErrorActionPreference = 'Stop'
$ServiceName = 'VPNKillSwitch'
$DisplayName = 'VPN Kill Switch'
$Files = 'KillSwitch.Service.exe', 'KillSwitch.App.exe', 'KillSwitch.Recovery.exe'

foreach ($f in $Files) {
    if (-not (Test-Path (Join-Path $SourceDir $f))) { throw "Missing $f in $SourceDir. Run scripts\publish.ps1 first." }
}

# 0. Migrate from the previous product name ("V2rayN Kill Switch"). The WFP provider/sublayer GUIDs are
#    unchanged, so any persistent blocks stay owned by the new service. Never remove filters here.
$legacyService = 'V2rayNKillSwitch'
$legacyName = 'V2rayN Kill Switch'
if (Get-Service -Name $legacyService -ErrorAction SilentlyContinue) {
    Write-Host 'Migrating the previous installation (persistent blocks stay in place)...' -ForegroundColor Yellow
    Stop-Service -Name $legacyService -Force -ErrorAction SilentlyContinue
    $deadline = (Get-Date).AddSeconds(20)
    while ((Get-Process -Name 'KillSwitch.Service' -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 250 }
    & sc.exe delete $legacyService | Out-Null
}
$legacyData = Join-Path $env:ProgramData $legacyService
$newData = Join-Path $env:ProgramData $ServiceName
if ((Test-Path $legacyData) -and -not (Test-Path $newData)) {
    # Keeps intent (ON/OFF), settings, logs and the Ghost mode backup so Ghost mode can still be reverted.
    Copy-Item $legacyData $newData -Recurse
}
$legacyDir = Join-Path $env:ProgramFiles $legacyName
if ((Test-Path $legacyDir) -and ($legacyDir -ne $InstallDir)) {
    Get-Process -Name 'KillSwitch.App' -ErrorAction SilentlyContinue | Stop-Process -Force
    Remove-Item $legacyDir -Recurse -Force -ErrorAction SilentlyContinue
}
Remove-Item (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\$legacyName") -Recurse -Force -ErrorAction SilentlyContinue
# Per-user auto-start entry of the old dashboard (the new one registers itself under the new name).
Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | ForEach-Object {
    Remove-ItemProperty -Path "Registry::$($_.Name)\Software\Microsoft\Windows\CurrentVersion\Run" -Name $legacyService -ErrorAction SilentlyContinue
}

# 1. Stop an existing service (upgrade). Never remove filters here.
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing -and $existing.Status -ne 'Stopped') {
    Write-Host 'Stopping existing service (persistent blocks stay in place)...' -ForegroundColor Yellow
    Stop-Service -Name $ServiceName -Force
    (Get-Service $ServiceName).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
}
# SCM reports Stopped slightly before the process exits and releases its executable.
$deadline = (Get-Date).AddSeconds(20)
while ((Get-Process -Name 'KillSwitch.Service' -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 250 }
# The dashboard holds no protection state; close it so its executable can be replaced.
Get-Process -Name 'KillSwitch.App' -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Milliseconds 300

# 2. Copy files into a directory only SYSTEM and Administrators can write.
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$acl = New-Object System.Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true, $false)
$inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
$none = [System.Security.AccessControl.PropagationFlags]::None
foreach ($rule in @(
        @('S-1-5-18', 'FullControl'),        # SYSTEM
        @('S-1-5-32-544', 'FullControl'),    # Administrators
        @('S-1-5-32-545', 'ReadAndExecute')  # Users
    )) {
    $sid = New-Object System.Security.Principal.SecurityIdentifier($rule[0])
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, $rule[1], $inherit, $none, 'Allow')))
}
Set-Acl -Path $InstallDir -AclObject $acl

Get-ChildItem $SourceDir -File | Where-Object { $_.Extension -in '.exe', '.json', '.md', '.ps1' } |
    Copy-Item -Destination $InstallDir -Force
if (Test-Path (Join-Path $SourceDir 'docs')) { Copy-Item (Join-Path $SourceDir 'docs') -Destination $InstallDir -Recurse -Force }

# 3. Register or update the service.
$bin = '"' + (Join-Path $InstallDir 'KillSwitch.Service.exe') + '"'
if (-not $existing) {
    New-Service -Name $ServiceName -BinaryPathName $bin -DisplayName $DisplayName -StartupType Automatic `
        -Description 'Fail-closed system-wide VPN kill switch (Windows Filtering Platform).' | Out-Null
} else {
    & sc.exe config $ServiceName binPath= $bin start= auto | Out-Null
}
& sc.exe config $ServiceName depend= BFE | Out-Null                      # start after the Base Filtering Engine
& sc.exe sidtype $ServiceName unrestricted | Out-Null
& sc.exe failure $ServiceName reset= 86400 actions= restart/0/restart/5000/restart/30000 | Out-Null
& sc.exe failureflag $ServiceName 1 | Out-Null                            # also restart on non-crash failures

if (-not [System.Diagnostics.EventLog]::SourceExists($DisplayName)) {
    [System.Diagnostics.EventLog]::CreateEventSource($DisplayName, 'Application')
}

# 4. Start menu shortcuts (all users). Recovery is only ever launched manually.
$menu = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\VPN Kill Switch'
New-Item -ItemType Directory -Force -Path $menu | Out-Null
$shell = New-Object -ComObject WScript.Shell
$s = $shell.CreateShortcut((Join-Path $menu 'VPN Kill Switch.lnk'))
$s.TargetPath = Join-Path $InstallDir 'KillSwitch.App.exe'
$s.WorkingDirectory = $InstallDir
$s.Save()
Remove-Item (Join-Path $menu 'Emergency Recovery (remove kill switch filters).lnk') -ErrorAction SilentlyContinue
$s = $shell.CreateShortcut((Join-Path $menu 'VPN Kill Switch - Emergency Recovery.lnk'))
$s.TargetPath = "$env:SystemRoot\System32\cmd.exe"
$s.Arguments = '/k "' + (Join-Path $InstallDir 'KillSwitch.Recovery.exe') + '" purge'
$s.WorkingDirectory = $InstallDir
$s.Description = 'Removes only VPN Kill Switch filters and restores direct connectivity (asks for confirmation).'
$s.Save()

# 5. Start.
if (-not $NoStart) {
    Start-Service -Name $ServiceName
    Write-Host 'Service started.' -ForegroundColor Green
}

Write-Host ''
Write-Host "Installed to $InstallDir" -ForegroundColor Green
Write-Host 'The kill switch is NOT turned on automatically. Open "VPN Kill Switch" from the Start menu and use the switch.'
Write-Host "Emergency: Start menu > VPN Kill Switch > Emergency Recovery, or run `"$InstallDir\KillSwitch.Recovery.exe`" purge as administrator."
