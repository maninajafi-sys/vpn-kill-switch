<#
.SYNOPSIS
    Builds the one-click installer: artifacts\installer\VPN-Kill-Switch-Setup-<version>.exe
    (a single elevated exe that carries the published files). Run scripts\publish.ps1 first.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$pub = Join-Path $root 'artifacts\publish'
if (-not (Test-Path (Join-Path $pub 'KillSwitch.Service.exe'))) { throw 'Run scripts\publish.ps1 first.' }
$version = (Get-Item (Join-Path $pub 'KillSwitch.App.exe')).VersionInfo.ProductVersion.Split('+')[0]

$outDir = Join-Path $root 'artifacts\installer'
New-Item -ItemType Directory -Force $outDir | Out-Null
$zip = Join-Path $outDir "VPN-Kill-Switch-$version.zip"
Remove-Item $zip -ErrorAction SilentlyContinue
$files = 'KillSwitch.Service.exe','KillSwitch.App.exe','KillSwitch.Recovery.exe','appsettings.json',
         'install.ps1','uninstall.ps1','emergency-unblock.ps1','verify-leaks.ps1','README.md'
Compress-Archive -Path ($files | ForEach-Object { Join-Path $pub $_ }) -DestinationPath $zip -CompressionLevel Optimal

$proj = Join-Path $root 'installer\KillSwitch.Setup\KillSwitch.Setup.csproj'
$tmp = Join-Path $outDir 'build'
dotnet publish $proj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:DebugType=none `
    "-p:PayloadZip=$zip" -o $tmp | Out-Host
if ($LASTEXITCODE -ne 0) { throw 'Installer build failed.' }
$final = Join-Path $outDir "VPN-Kill-Switch-Setup-$version.exe"
Move-Item (Join-Path $tmp 'VPN-Kill-Switch-Setup.exe') $final -Force
Remove-Item $tmp -Recurse -Force
Write-Host "Installer: $final"
