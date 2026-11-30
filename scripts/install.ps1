#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs (or upgrades) V2rayN Kill Switch.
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
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'V2rayN Kill Switch'),
    [switch]$NoStart
)
$ErrorActionPreference = 'Stop'
$ServiceName = 'V2rayNKillSwitch'
$DisplayName = 'V2rayN Kill Switch'
$Files = 'KillSwitch.Service.exe', 'KillSwitch.App.exe', 'KillSwitch.Recovery.exe'

foreach ($f in $Files) {
    if (-not (Test-Path (Join-Path $SourceDir $f))) { throw "Missing $f in $SourceDir. Run scripts\publish.ps1 first." }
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
        -Description 'Fail-closed system-wide kill switch for v2rayN (Windows Filtering Platform).' | Out-Null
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
$menu = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\V2rayN Kill Switch'
New-Item -ItemType Directory -Force -Path $menu | Out-Null
$shell = New-Object -ComObject WScript.Shell
$s = $shell.CreateShortcut((Join-Path $menu 'V2rayN Kill Switch.lnk'))
$s.TargetPath = Join-Path $InstallDir 'KillSwitch.App.exe'
$s.WorkingDirectory = $InstallDir
$s.Save()
$s = $shell.CreateShortcut((Join-Path $menu 'Emergency Recovery (remove kill switch filters).lnk'))
$s.TargetPath = "$env:SystemRoot\System32\cmd.exe"
$s.Arguments = '/k "' + (Join-Path $InstallDir 'KillSwitch.Recovery.exe') + '" purge'
$s.WorkingDirectory = $InstallDir
$s.Description = 'Removes only V2rayN Kill Switch filters and restores direct connectivity (asks for confirmation).'
$s.Save()

# 5. Start.
if (-not $NoStart) {
    Start-Service -Name $ServiceName
    Write-Host 'Service started.' -ForegroundColor Green
}

Write-Host ''
Write-Host "Installed to $InstallDir" -ForegroundColor Green
Write-Host 'The kill switch is NOT turned on automatically. Open "V2rayN Kill Switch" from the Start menu and use the switch.'
Write-Host "Emergency: Start menu > V2rayN Kill Switch > Emergency Recovery, or run `"$InstallDir\KillSwitch.Recovery.exe`" purge as administrator."
