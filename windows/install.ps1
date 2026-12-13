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
    # Upstreams are given by IP so AdGuard Home never needs plain DNS,
    # which lets the firewall block all plain DNS leaving this PC.
    [string[]]$UpstreamDns = @("https://9.9.9.9/dns-query", "https://1.1.1.1/dns-query"),
    [string[]]$BootstrapDns = @("9.9.9.9", "1.1.1.1"),
    # Folder with AdGuardHome_windows_<arch>.zip and checksums.txt, as the
    # installer bundles them. Empty = download from GitHub.
    [string]$PackageDir = ""
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"   # makes Invoke-WebRequest much faster
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
. (Join-Path $PSScriptRoot "common.ps1")

$InstallDir = Join-Path $FierSecDir "AdGuardHome"
$Exe        = Join-Path $InstallDir "AdGuardHome.exe"
$Config     = Join-Path $InstallDir "AdGuardHome.yaml"
$Panel      = "http://127.0.0.1:$PanelPort"

$Blocklists = [ordered]@{
    "OISD Big"                   = "https://big.oisd.nl"
    "HaGeZi Pro"                 = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt"
    "HaGeZi Threat Intelligence" = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.txt"
    # Blocks other encrypted DNS servers, so apps can't skip FierSec.
    "HaGeZi Encrypted DNS"       = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/doh.txt"
}

# Turns off each browser's own secure DNS, which would skip FierSec.
$BrowserPolicies = @(
    @{ Key = "HKLM:\SOFTWARE\Policies\Google\Chrome";          Name = "DnsOverHttpsMode"; Value = "off"; Type = "String" }
    @{ Key = "HKLM:\SOFTWARE\Policies\Microsoft\Edge";         Name = "DnsOverHttpsMode"; Value = "off"; Type = "String" }
    @{ Key = "HKLM:\SOFTWARE\Policies\BraveSoftware\Brave";    Name = "DnsOverHttpsMode"; Value = "off"; Type = "String" }
    @{ Key = "HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS"; Name = "Enabled"; Value = 0; Type = "DWord" }
    @{ Key = "HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS"; Name = "Locked";  Value = 1; Type = "DWord" }
)

# ---------- Checks ----------
Assert-Admin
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
# A few tries, since a lookup or download can fail once on a flaky network.
function Get-WithRetry([string]$url, [string]$outFile) {
    for ($i = 1; ; $i++) {
        try { Invoke-WebRequest $url -OutFile $outFile -UseBasicParsing; return }
        catch {
            if ($i -ge 3) { throw "Couldn't download $url ($($_.Exception.Message)). Check the internet connection and try again." }
            Start-Sleep -Seconds (3 * $i)
        }
    }
}
try {
    if ($PackageDir -and (Test-Path (Join-Path $PackageDir $file))) {
        Say "Using the AdGuard Home $Version ($arch) bundled with the installer"
        Copy-Item (Join-Path $PackageDir $file) "$tmp\$file"
        $sums = Get-Content (Join-Path $PackageDir "checksums.txt") -Raw
    } else {
        Say "Downloading AdGuard Home $Version ($arch)"
        Get-WithRetry "$base/$file" "$tmp\$file"
        Get-WithRetry "$base/checksums.txt" "$tmp\checksums.txt"
        $sums = Get-Content "$tmp\checksums.txt" -Raw
    }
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
Copy-Item (Join-Path $PSScriptRoot "watchdog.ps1") $FierSecDir -Force
Protect-Folder $FierSecDir

# ---------- Service and first-time setup ----------
Say "Installing the AdGuard Home service"
& $Exe -s install | Out-Null
# Restart it automatically if it ever crashes.
sc.exe failure AdGuardHome reset= 86400 actions= restart/5000/restart/5000/restart/30000 | Out-Null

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

# ---------- Stop apps skipping the filter ----------
Say "Turning off browsers' own secure DNS"
$policyBackup = @()
foreach ($p in $BrowserPolicies) {
    $old = (Get-ItemProperty -Path $p.Key -Name $p.Name -ErrorAction SilentlyContinue).($p.Name)
    $policyBackup += [pscustomobject]@{ Key = $p.Key; Name = $p.Name; Old = $old }
    New-Item -Path $p.Key -Force | Out-Null
    New-ItemProperty -Path $p.Key -Name $p.Name -Value $p.Value -PropertyType $p.Type -Force | Out-Null
}
$policyBackup | ConvertTo-Json | Set-Content (Join-Path $FierSecDir "policy-backup.json")

Say "Blocking plain and DNS-over-TLS lookups that skip FierSec"
foreach ($proto in "UDP", "TCP") {
    New-NetFirewallRule -DisplayName "FierSec: block outside DNS ($proto)" -Group "FierSec" `
        -Direction Outbound -Action Block -Protocol $proto -RemotePort 53, 853 | Out-Null
}

# ---------- Point Windows DNS at AdGuard Home and keep it healthy ----------
Say "Pointing Windows DNS at FierSec"
$watchdog = Join-Path $FierSecDir "watchdog.ps1"
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $watchdog
Register-FierSecTask "Watchdog" $watchdog 2

Write-Host ""
Say "Done. Ad, tracker, malware and phishing blocking is on."
Say "Panel: $Panel  (user: $AdminUser)"
Say "Restart your browsers so they pick up the new DNS settings."
if ($generated) {
    Write-Host "[FierSec] Generated admin password: $AdminPassword" -ForegroundColor Yellow
    Write-Host "[FierSec] Save it now. It won't be shown again." -ForegroundColor Yellow
}
