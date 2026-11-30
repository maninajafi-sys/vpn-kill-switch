<#
.SYNOPSIS
    Builds, tests and publishes V2rayN Kill Switch into one self-contained folder.
.DESCRIPTION
    Output (default artifacts\publish):
      KillSwitch.Service.exe   Windows service (self-contained, single file)
      KillSwitch.App.exe       Dashboard (self-contained, single file, runs unelevated)
      KillSwitch.Recovery.exe  Standalone emergency tool (self-contained, single file)
      install.ps1, uninstall.ps1, emergency-unblock.ps1, verify-leaks.ps1, README.md, docs\
    No .NET runtime is required on the target machine.
#>
[CmdletBinding()]
param(
    [string]$Output = (Join-Path $PSScriptRoot '..\artifacts\publish'),
    [string]$Configuration = 'Release',
    [switch]$SkipTests
)
$ErrorActionPreference = 'Stop'
$root = Resolve-Path (Join-Path $PSScriptRoot '..')
$Output = [IO.Path]::GetFullPath($Output)

if (-not $SkipTests) {
    Write-Host 'Running tests...' -ForegroundColor Cyan
    dotnet test (Join-Path $root 'KillSwitch.slnx') -c $Configuration
    if ($LASTEXITCODE -ne 0) { throw 'Tests failed; nothing was published.' }
}

if (Test-Path $Output) { Remove-Item $Output -Recurse -Force }
New-Item -ItemType Directory -Path $Output | Out-Null

$common = @('-c', $Configuration, '-r', 'win-x64', '--self-contained', 'true',
            '-p:PublishSingleFile=true', '-p:IncludeNativeLibrariesForSelfExtract=true', '-p:DebugType=embedded',
            '-o', $Output)

foreach ($proj in 'src\KillSwitch.Service', 'src\KillSwitch.App', 'src\KillSwitch.Recovery') {
    Write-Host "Publishing $proj..." -ForegroundColor Cyan
    dotnet publish (Join-Path $root $proj) @common
    if ($LASTEXITCODE -ne 0) { throw "Publish failed for $proj." }
}

Copy-Item (Join-Path $root 'scripts\install.ps1'), (Join-Path $root 'scripts\uninstall.ps1'),
          (Join-Path $root 'scripts\emergency-unblock.ps1'), (Join-Path $root 'scripts\verify-leaks.ps1') -Destination $Output
Copy-Item (Join-Path $root 'README.md') -Destination $Output
Copy-Item (Join-Path $root 'docs') -Destination (Join-Path $Output 'docs') -Recurse

Get-ChildItem $Output -Filter *.pdb | Remove-Item -ErrorAction SilentlyContinue
Write-Host "Published to $Output" -ForegroundColor Green
Get-ChildItem $Output -File | Select-Object Name, @{ n = 'MB'; e = { [math]::Round($_.Length / 1MB, 1) } } | Format-Table -AutoSize
