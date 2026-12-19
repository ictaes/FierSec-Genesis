<#
  FierSec VPN auto-connect. Runs as SYSTEM on every network change.
  Turns the FierSec WireGuard tunnel on when this PC is on a Wi-Fi network
  that isn't in the trusted list, and off when it's back on a trusted one.
  While the NordVPN app is connected, FierSec's tunnel stays off, so the two
  VPNs (and their kill switches) don't fight. Turning FierSec's VPN on by
  hand still wins.
#>
$ErrorActionPreference = "Continue"
$Dir      = Split-Path -Parent $MyInvocation.MyCommand.Path
$Settings = Get-Content (Join-Path $Dir "vpn-settings.json") -Raw | ConvertFrom-Json
$WgExe    = Join-Path $env:ProgramFiles "WireGuard\wireguard.exe"
$Log      = Join-Path $Dir "vpn.log"
$Tunnel   = "FierSec"

function Log($msg) {
    if ((Test-Path $Log) -and (Get-Item $Log).Length -gt 512KB) { Remove-Item $Log -Force }
    Add-Content $Log "$(Get-Date -Format s) $msg"
}

# NordVPN's tunnel adapter (NordLynx or OpenVPN); same rule as nordvpn-ui.ps1.
function Test-NordAlias($alias) { return "$alias" -match "NordLynx|NordVPN" }
function Test-NordConnected {
    foreach ($nic in Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Up" }) {
        if ("$($nic.Name) $($nic.InterfaceDescription)" -match "NordLynx|NordVPN") { return $true }
    }
    return $false
}

function Test-Trusted($name) {
    foreach ($t in @($Settings.TrustedWifi)) {
        # Windows adds " 2", " 3" to repeated network names.
        if ($name -match "^$([regex]::Escape($t))( \d+)?$") { return $true }
    }
    return $false
}

# Liminary Attack Mode has this PC cut off and the VPN off on purpose.
if (Test-Path (Join-Path (Split-Path $Dir) "AttackMode\active.json")) { return }

$needVpn = [bool]$Settings.AlwaysOn
$online = $false
foreach ($p in Get-NetConnectionProfile -ErrorAction SilentlyContinue) {
    if ($p.InterfaceAlias -eq $Tunnel -or (Test-NordAlias $p.InterfaceAlias)) { continue }
    $nic = Get-NetAdapter -InterfaceIndex $p.InterfaceIndex -ErrorAction SilentlyContinue
    if (-not $nic) { continue }
    $online = $true
    if ($nic.PhysicalMediaType -eq "Native 802.11" -and -not (Test-Trusted $p.Name)) { $needVpn = $true }
}
if (-not $online) { return }   # no network: leave things as they are

# The FierSec tray app can turn the VPN on or off by hand. That choice
# holds until this PC joins a different network.
$Manual = Join-Path $Dir "manual.json"
$manualOn = $false
if (Test-Path $Manual) {
    $names = foreach ($p in Get-NetConnectionProfile -ErrorAction SilentlyContinue) {
        if ($p.InterfaceAlias -ne $Tunnel -and -not (Test-NordAlias $p.InterfaceAlias)) { $p.Name }
    }
    $key = (@($names) | Sort-Object) -join "|"
    $m = Get-Content $Manual -Raw | ConvertFrom-Json
    if ($m.Network -eq $key) {
        $needVpn = ($m.Mode -eq "on")
        $manualOn = $needVpn
        # Turned on by hand under another tunnel name: leave it alone.
        if ($needVpn -and -not (Get-Service "WireGuardTunnel`$$Tunnel" -ErrorAction SilentlyContinue)) { return }
    } else {
        Remove-Item $Manual -Force
        Log "Network changed, VPN back to automatic (was turned $($m.Mode) by hand)"
    }
}

$running = Get-Service "WireGuardTunnel`$$Tunnel" -ErrorAction SilentlyContinue
if ($needVpn -and -not $manualOn -and (Test-NordConnected)) {
    if ($running) { Log "NordVPN is connected, turning FierSec's VPN off so the two don't fight" }
    $needVpn = $false
} elseif ($needVpn -and -not $running) { Log "Untrusted network, turning VPN on" }
elseif (-not $needVpn -and $running) { Log "Trusted network, turning VPN off" }

# Turns the tunnel on or off, and with split tunneling on, keeps the list of
# what skips the VPN up to date (see vpn-split.ps1).
. (Join-Path $Dir "vpn-split.ps1")
[void](Sync-FierSecVpn $Dir $Tunnel $WgExe $needVpn)
