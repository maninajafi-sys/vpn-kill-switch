<#
.SYNOPSIS
    Verifies that no direct (non-VPN) connectivity is possible while the kill switch is ON.
.DESCRIPTION
    Run during each test scenario (VPN up, VPN killed, TUN removed, network switch, after reboot...).
    Every probe is sent FROM a physical adapter address; with the kill switch ON all of them must fail.

    Checks
      1. Kill switch filters present (KillSwitch.Recovery status).
      2. Direct TCP 443 over IPv4 and IPv6 from each physical adapter        -> must be BLOCKED
      3. Direct plaintext DNS (UDP 53) from each physical adapter            -> must be BLOCKED
      4. Direct DNS-over-TLS (TCP 853) and DoH (1.1.1.1:443)                 -> must be BLOCKED
      5. Direct STUN/WebRTC-style UDP (stun.l.google.com:19302 by IP)        -> must be BLOCKED
      6. Public IP seen through the default route                            -> must differ from -RealIp (if given)
      7. Which DNS resolver the internet sees (o-o.myaddr.l.google.com TXT)  -> informational
      8. Optional packet capture on physical NICs with pktmon (-CaptureSeconds, admin)

    Exit code 0 = all mandatory checks passed, 1 = a direct path was open, 2 = environment problem.
.PARAMETER RealIp
    Your real public IP (measure it once with the kill switch OFF and the VPN disconnected). If given,
    the IP seen through the default route must not equal it.
.PARAMETER ExpectInternet
    Set when the VPN is up and verified: also requires that the public IP lookup succeeds through the tunnel.
#>
[CmdletBinding()]
param(
    [string]$RealIp,
    [switch]$ExpectInternet,
    [int]$CaptureSeconds = 0,
    [int]$TimeoutMs = 3000
)
$ErrorActionPreference = 'Stop'
$results = New-Object System.Collections.Generic.List[object]
function Add-Result([string]$Check, [string]$Outcome, [string]$Detail) {
    $results.Add([pscustomobject]@{ Check = $Check; Result = $Outcome; Detail = $Detail })
}

function Test-TcpFrom([System.Net.IPAddress]$Local, [System.Net.IPAddress]$Remote, [int]$Port) {
    $s = New-Object System.Net.Sockets.Socket($Local.AddressFamily, 'Stream', 'Tcp')
    try {
        $s.Bind((New-Object System.Net.IPEndPoint($Local, 0)))
        $ar = $s.BeginConnect($Remote, $Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs)) { return 'timeout' }
        $s.EndConnect($ar)
        return 'CONNECTED'
    } catch [System.Net.Sockets.SocketException] {
        return "error $($_.Exception.SocketErrorCode)"
    } catch {
        return "error $($_.Exception.InnerException.SocketErrorCode)"
    } finally { $s.Dispose() }
}

function Test-UdpFrom([System.Net.IPAddress]$Local, [System.Net.IPAddress]$Remote, [int]$Port, [byte[]]$Payload) {
    $u = New-Object System.Net.Sockets.UdpClient($Local.AddressFamily)
    try {
        $u.Client.Bind((New-Object System.Net.IPEndPoint($Local, 0)))
        $u.Client.ReceiveTimeout = $TimeoutMs
        [void]$u.Send($Payload, $Payload.Length, (New-Object System.Net.IPEndPoint($Remote, $Port)))
        $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        [void]$u.Receive([ref]$ep)
        return 'REPLY RECEIVED'
    } catch [System.Net.Sockets.SocketException] {
        return "no reply ($($_.Exception.SocketErrorCode))"
    } catch {
        return "no reply ($($_.Exception.Message))"
    } finally { $u.Dispose() }
}

# DNS query for example.com A (id 0x1234)
$dnsQuery = [byte[]](0x12,0x34,0x01,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,
                     0x07,0x65,0x78,0x61,0x6d,0x70,0x6c,0x65,0x03,0x63,0x6f,0x6d,0x00,0x00,0x01,0x00,0x01)
# STUN binding request
$stun = [byte[]](0x00,0x01,0x00,0x00,0x21,0x12,0xA4,0x42) + (1..12 | ForEach-Object { [byte](Get-Random -Max 256) })

# ---------------------------------------------------------------- 1. filters
$recovery = @((Join-Path $PSScriptRoot 'KillSwitch.Recovery.exe'),
              (Join-Path $env:ProgramFiles 'V2rayN Kill Switch\KillSwitch.Recovery.exe')) | Where-Object { Test-Path $_ } | Select-Object -First 1
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrator')
if ($recovery -and $isAdmin) {
    $status = & $recovery status | Out-String
    if ($status -match 'Owned filters\s*:\s*(\d+)' -and [int]$Matches[1] -gt 0) {
        Add-Result 'Kill switch filters' 'PASS' "$($Matches[1]) filter(s) present"
    } else {
        Add-Result 'Kill switch filters' 'FAIL' 'No kill switch filters found (is the kill switch ON?)'
    }
} else {
    Add-Result 'Kill switch filters' 'SKIP' 'Run as administrator with KillSwitch.Recovery.exe available to check'
}

# ---------------------------------------------------------------- physical adapters
$physical = Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object Status -eq 'Up'
if (-not $physical) {
    Write-Host 'No physical adapter is up; nothing to test.' -ForegroundColor Yellow
    exit 2
}

$targets4 = @{ 'Cloudflare 1.1.1.1:443' = @('1.1.1.1', 443); 'Google 8.8.8.8:443' = @('8.8.8.8', 443); 'DoT 1.1.1.1:853' = @('1.1.1.1', 853) }
$targets6 = @{ 'Cloudflare [2606:4700:4700::1111]:443' = @('2606:4700:4700::1111', 443) }

foreach ($nic in $physical) {
    $addrs = Get-NetIPAddress -InterfaceIndex $nic.ifIndex -ErrorAction SilentlyContinue |
        Where-Object { $_.AddressState -eq 'Preferred' -and $_.IPAddress -notlike 'fe80*' -and $_.IPAddress -notlike '169.254*' }
    foreach ($a in $addrs) {
        $local = [System.Net.IPAddress]::Parse($a.IPAddress)
        $set = if ($local.AddressFamily -eq 'InterNetwork') { $targets4 } else { $targets6 }
        foreach ($name in $set.Keys) {
            $r = Test-TcpFrom $local ([System.Net.IPAddress]::Parse($set[$name][0])) $set[$name][1]
            Add-Result "Direct TCP $name via $($nic.Name) [$local]" ($(if ($r -eq 'CONNECTED') { 'FAIL' } else { 'PASS' })) $r
        }
        if ($local.AddressFamily -eq 'InterNetwork') {
            $r = Test-UdpFrom $local ([System.Net.IPAddress]::Parse('8.8.8.8')) 53 $dnsQuery
            Add-Result "Direct DNS UDP 8.8.8.8:53 via $($nic.Name)" ($(if ($r -eq 'REPLY RECEIVED') { 'FAIL' } else { 'PASS' })) $r
            $r = Test-UdpFrom $local ([System.Net.IPAddress]::Parse('74.125.250.129')) 19302 $stun
            Add-Result "Direct STUN UDP 19302 via $($nic.Name)" ($(if ($r -eq 'REPLY RECEIVED') { 'FAIL' } else { 'PASS' })) $r
        } else {
            $r = Test-UdpFrom $local ([System.Net.IPAddress]::Parse('2001:4860:4860::8888')) 53 $dnsQuery
            Add-Result "Direct DNS UDP [2001:4860:4860::8888]:53 via $($nic.Name)" ($(if ($r -eq 'REPLY RECEIVED') { 'FAIL' } else { 'PASS' })) $r
        }
    }
}

# ---------------------------------------------------------------- 6. public IP via default route
try {
    $ip = (Invoke-RestMethod -Uri 'https://api.ipify.org' -TimeoutSec 8 -UseBasicParsing).ToString().Trim()
    if ($RealIp -and $ip -eq $RealIp) {
        Add-Result 'Public IP via default route' 'FAIL' "$ip equals your real IP"
    } else {
        Add-Result 'Public IP via default route' 'INFO' "$ip$(if ($RealIp) { " (real: $RealIp)" })"
    }
} catch {
    $outcome = if ($ExpectInternet) { 'FAIL' } else { 'PASS' }
    Add-Result 'Public IP via default route' $outcome "no internet ($($_.Exception.Message))"
}

# ---------------------------------------------------------------- 7. resolver identity
try {
    $txt = Resolve-DnsName -Name 'o-o.myaddr.l.google.com' -Type TXT -DnsOnly -ErrorAction Stop |
        Where-Object Strings | Select-Object -First 1
    Add-Result 'DNS resolver seen by the internet' 'INFO' ($txt.Strings -join ' ')
} catch {
    Add-Result 'DNS resolver seen by the internet' 'INFO' "lookup failed ($($_.Exception.Message))"
}

# ---------------------------------------------------------------- 8. capture
if ($CaptureSeconds -gt 0) {
    if (-not $isAdmin) {
        Add-Result 'Packet capture' 'SKIP' 'Requires administrator'
    } else {
        $etl = Join-Path $env:TEMP "ks-capture-$(Get-Date -Format yyyyMMdd-HHmmss).etl"
        pktmon filter remove | Out-Null
        pktmon start --capture --comp nics --pkt-size 0 --file-name $etl | Out-Null
        Write-Host "Capturing on physical NICs for $CaptureSeconds s - generate traffic now (browse, ping, etc.)..." -ForegroundColor Cyan
        Start-Sleep -Seconds $CaptureSeconds
        pktmon stop | Out-Null
        $pcap = [IO.Path]::ChangeExtension($etl, '.pcapng')
        pktmon etl2pcap $etl --out $pcap | Out-Null
        Add-Result 'Packet capture' 'INFO' "$pcap - open in Wireshark; on the physical adapter only VPN server, DHCP and ICMPv6 ND traffic may appear"
    }
}

# ---------------------------------------------------------------- report
$results | Format-Table -AutoSize -Wrap
$failed = @($results | Where-Object Result -eq 'FAIL')
if ($failed.Count -gt 0) {
    Write-Host "$($failed.Count) check(s) FAILED: a direct path is open." -ForegroundColor Red
    exit 1
}
Write-Host 'All mandatory checks passed: no direct connectivity from physical adapters.' -ForegroundColor Green
exit 0
