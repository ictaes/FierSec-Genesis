<#
.SYNOPSIS
  FierSec Genesis for Windows: installs AdGuard Home as a background service
  on this PC and points Windows DNS at it. Blocks ads, trackers, malware and
  phishing sites for every app on the PC, VPN or not.

.EXAMPLE
  # In PowerShell as Administrator:
  powershell -ExecutionPolicy Bypass -File .\install.ps1
#>
[CmdletBinding()]
param(
    [string]$AdminUser = "admin",
    [string]$AdminPassword = "",
    [string]$Version = "v1.0.2",
    [int]$PanelPort = 3080,
    [string[]]$UpstreamDns = @("https://dns.quad9.net/dns-query", "https://cloudflare-dns.com/dns-query"),
    [string[]]$BootstrapDns = @("9.9.9.9", "1.1.1.1")
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"   # makes Invoke-WebRequest much faster
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$InstallDir = Join-Path $env:ProgramFiles "FierSec\AdGuardHome"
$Exe        = Join-Path $InstallDir "AdGuardHome.exe"
$Config     = Join-Path $InstallDir "AdGuardHome.yaml"
$DnsBackup  = Join-Path $InstallDir "dns-backup.json"
$Panel      = "http://127.0.0.1:$PanelPort"

$Blocklists = [ordered]@{
    "OISD Big"   = "https://big.oisd.nl"
    "HaGeZi Pro" = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt"
    "HaGeZi Threat Intelligence" = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.txt"
}

function Say($msg) { Write-Host "[FierSec] $msg" -ForegroundColor Cyan }

# ---------- Checks ----------
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script in PowerShell as Administrator."
}
if (Test-Path $Config) {
    throw "FierSec is already installed. Run uninstall.ps1 first to reinstall."
}
$busy = Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue |
    Where-Object { $_.LocalAddress -in @("0.0.0.0", "127.0.0.1", "::", "::1") }
if ($busy) {
    $owner = (Get-Process -Id $busy[0].OwningProcess -ErrorAction SilentlyContinue).ProcessName
    throw "Port 53 is already used by '$owner'. Stop it before installing."
}

$arch = switch ($env:PROCESSOR_ARCHITECTURE) { "AMD64" { "amd64" } "ARM64" { "arm64" } default { "386" } }

# ---------- Download and verify ----------
$file = "AdGuardHome_windows_$arch.zip"
$base = "https://github.com/AdguardTeam/AdGuardHome/releases/download/$Version"
$tmp  = Join-Path $env:TEMP "fiersec-$([guid]::NewGuid())"
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    Say "Downloading AdGuard Home $Version ($arch)"
    Invoke-WebRequest "$base/$file" -OutFile "$tmp\$file" -UseBasicParsing
    $sums = (Invoke-WebRequest "$base/checksums.txt" -UseBasicParsing).Content
    $line = ($sums -split "`n") | Where-Object { $_ -match "\./$([regex]::Escape($file))\s*$" } | Select-Object -First 1
    if (-not $line) { throw "No checksum published for $file" }
    $expected = ($line -split "\s+")[0].ToLower()
    $actual = (Get-FileHash "$tmp\$file" -Algorithm SHA256).Hash.ToLower()
    if ($expected -ne $actual) { throw "Checksum mismatch for $file. Not installing." }
    Say "Checksum OK"

    Expand-Archive "$tmp\$file" -DestinationPath $tmp
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    Copy-Item "$tmp\AdGuardHome\*" $InstallDir -Recurse -Force
} finally {
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

# Only Administrators and SYSTEM may change the install folder.
icacls $InstallDir /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" | Out-Null

# ---------- Service and first-time setup ----------
Say "Installing the AdGuard Home service"
& $Exe -s install | Out-Null

function Wait-Http($url) {
    for ($i = 0; $i -lt 60; $i++) {
        try { Invoke-WebRequest $url -UseBasicParsing -TimeoutSec 2 | Out-Null; return } catch { Start-Sleep 1 }
    }
    throw "AdGuard Home did not answer at $url"
}
Wait-Http "http://127.0.0.1:3000/control/install/get_addresses"

$generated = $false
if (-not $AdminPassword) {
    $bytes = New-Object byte[] 18
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $AdminPassword = [Convert]::ToBase64String($bytes)
    $generated = $true
}

Say "Configuring AdGuard Home"
$setup = @{
    web = @{ ip = "127.0.0.1"; port = $PanelPort }
    dns = @{ ip = "127.0.0.1"; port = 53 }
    username = $AdminUser
    password = $AdminPassword
} | ConvertTo-Json
Invoke-RestMethod "http://127.0.0.1:3000/control/install/configure" -Method Post -Body $setup -ContentType "application/json" | Out-Null

# Also listen on ::1 so IPv6 DNS lookups are filtered too.
& $Exe -s stop | Out-Null
Start-Sleep 2
$yaml = Get-Content $Config -Raw
$yaml = $yaml -replace "(?m)^(  bind_hosts:\r?\n    - 127\.0\.0\.1)(\r?\n)", "`$1`$2    - ::1`$2"
Set-Content -Path $Config -Value $yaml -NoNewline
& $Exe -s start | Out-Null
Wait-Http "$Panel/"

$auth = @{ Authorization = "Basic " + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("${AdminUser}:${AdminPassword}")) }
function Api($method, $path, $body) {
    Invoke-RestMethod "$Panel/control/$path" -Method $method -Headers $auth -ContentType "application/json" -Body ($body | ConvertTo-Json -Depth 5) | Out-Null
}

Api Post "dns_config" @{ upstream_dns = $UpstreamDns; bootstrap_dns = $BootstrapDns }
Api Put  "safebrowsing" @{ enabled = $true }   # malware and phishing protection
foreach ($name in $Blocklists.Keys) {
    try { Api Post "filtering/add_url" @{ name = $name; url = $Blocklists[$name]; whitelist = $false } }
    catch { Write-Warning "Could not add blocklist '$name'. Add it later in the panel." }
}

# ---------- Point Windows DNS at AdGuard Home ----------
Say "Pointing Windows DNS at AdGuard Home"
$backup = @()
foreach ($nic in Get-NetAdapter | Where-Object { $_.Status -eq "Up" -and $_.InterfaceDescription -notmatch "WireGuard|Wintun" }) {
    $v4 = (Get-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4).ServerAddresses
    $v6 = (Get-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv6).ServerAddresses
    $backup += [pscustomobject]@{ Name = $nic.Name; IPv4 = @($v4); IPv6 = @($v6) }
    Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses @("127.0.0.1", "::1")
    Say "  $($nic.Name): DNS set to this PC"
}
$backup | ConvertTo-Json -Depth 3 | Set-Content $DnsBackup
Clear-DnsClientCache

Write-Host ""
Say "Done. Ad, tracker, malware and phishing blocking is on."
Say "Panel: $Panel  (user: $AdminUser)"
if ($generated) {
    Write-Host "[FierSec] Generated admin password: $AdminPassword" -ForegroundColor Yellow
    Write-Host "[FierSec] Save it now. It won't be shown again." -ForegroundColor Yellow
}
