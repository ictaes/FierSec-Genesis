<#
.SYNOPSIS
  Sets up the FierSec VPN on this PC: turns it on automatically on any Wi-Fi
  network that isn't one of yours, with WireGuard's kill switch, so nothing
  leaks outside the tunnel on public Wi-Fi.

.PARAMETER ConfigFile
  The client config made by the FierSec VPN server (windows-pc.conf).
.PARAMETER TrustedWifi
  Names of your own Wi-Fi networks, where the VPN stays off.
.PARAMETER AlwaysOn
  Keep the VPN on everywhere, including at home.

.EXAMPLE
  # In PowerShell as Administrator, after install.ps1:
  powershell -ExecutionPolicy Bypass -File .\setup-vpn.ps1 -ConfigFile .\windows-pc.conf -TrustedWifi "MyHomeWifi"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$ConfigFile,
    [string[]]$TrustedWifi = @(),
    [switch]$AlwaysOn
)
$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Assert-Admin

$WgExe = Join-Path $env:ProgramFiles "WireGuard\wireguard.exe"
if (-not (Test-Path $WgExe)) { throw "Install WireGuard for Windows first: https://www.wireguard.com/install/" }
if (-not (Test-Path (Join-Path $FierSecDir "watchdog.ps1"))) { throw "Run install.ps1 first." }
if (-not $AlwaysOn -and $TrustedWifi.Count -eq 0) {
    throw "Give your home Wi-Fi name with -TrustedWifi, or use -AlwaysOn."
}

$VpnDir = Join-Path $FierSecDir "VPN"
New-Item -ItemType Directory -Path $VpnDir -Force | Out-Null
Protect-Folder $FierSecDir

# Use this PC's own FierSec filter for DNS while on the VPN, so safe browsing
# and the bypass protection stay on. Lookups still travel through the tunnel.
$conf = Get-Content $ConfigFile -Raw
if ($conf -notmatch "(?m)^\s*AllowedIPs\s*=.*0\.0\.0\.0/0") {
    throw "The config must route all traffic (AllowedIPs = 0.0.0.0/0) for the kill switch to work."
}
$conf = $conf -replace "(?m)^\s*DNS\s*=.*$", "DNS = 127.0.0.1, ::1"
Set-Content (Join-Path $VpnDir "FierSec.conf") $conf -NoNewline

@{ TrustedWifi = $TrustedWifi; AlwaysOn = [bool]$AlwaysOn } | ConvertTo-Json |
    Set-Content (Join-Path $VpnDir "vpn-settings.json")
Copy-Item (Join-Path $PSScriptRoot "vpn-auto.ps1"), (Join-Path $PSScriptRoot "vpn-split.ps1") $VpnDir -Force

$auto = Join-Path $VpnDir "vpn-auto.ps1"
Register-FierSecTask "VPN auto-connect" $auto 5
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $auto

Say "VPN set up. It turns on by itself on Wi-Fi other than: $($TrustedWifi -join ', ')"
Say "While it's on, the kill switch blocks anything that tries to go around it."
Say "Log: $(Join-Path $VpnDir 'vpn.log')"
