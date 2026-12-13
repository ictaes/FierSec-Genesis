<#
  FierSec watchdog. Runs as SYSTEM every 2 minutes and on network changes.
  - Restarts AdGuard Home if it stops answering.
  - If it stays down, switches DNS back to normal (failsafe) so the PC
    keeps working, and switches back to FierSec once it's healthy.
  - Points any newly connected network adapter at FierSec.
#>
$ErrorActionPreference = "Continue"
$Dir       = Split-Path -Parent $MyInvocation.MyCommand.Path
$DnsBackup = Join-Path $Dir "dns-backup.json"
$Failsafe  = Join-Path $Dir "failsafe.flag"
$PauseFile = Join-Path $Dir "paused-until.txt"   # written by pause.ps1
$Log       = Join-Path $Dir "watchdog.log"
$Service   = "AdGuardHome"
$Local     = @("127.0.0.1", "::1")

function Log($msg) {
    if ((Test-Path $Log) -and (Get-Item $Log).Length -gt 512KB) { Remove-Item $Log -Force }
    Add-Content $Log "$(Get-Date -Format s) $msg"
}

# Healthy = service running and accepting DNS connections on this PC.
# Doesn't need the internet, so being offline never triggers the failsafe.
function Test-Healthy {
    $svc = Get-Service $Service -ErrorAction SilentlyContinue
    if (-not $svc -or $svc.Status -ne "Running") { return $false }
    $tcp = New-Object Net.Sockets.TcpClient
    try { return $tcp.ConnectAsync("127.0.0.1", 53).Wait(3000) } catch { return $false } finally { $tcp.Dispose() }
}

function Get-Adapters {
    Get-NetAdapter | Where-Object { $_.Status -eq "Up" -and $_.InterfaceDescription -notmatch "WireGuard|Wintun" }
}

function Read-Backup {
    $map = @{}
    if (Test-Path $DnsBackup) {
        foreach ($b in @(Get-Content $DnsBackup -Raw | ConvertFrom-Json)) { $map[$b.Name] = $b }
    }
    return $map
}

function Use-FierSec {
    $backup = Read-Backup
    $changed = $false
    $pointed = $false
    foreach ($nic in Get-Adapters) {
        $current = @((Get-DnsClientServerAddress -InterfaceIndex $nic.ifIndex).ServerAddresses)
        if ($current -contains "127.0.0.1") { continue }
        if (-not $backup.ContainsKey($nic.Name)) {
            $v4 = @((Get-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4).ServerAddresses)
            $v6 = @((Get-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv6).ServerAddresses)
            $backup[$nic.Name] = [pscustomobject]@{ Name = $nic.Name; IPv4 = $v4; IPv6 = $v6 }
            $changed = $true
        }
        Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses $Local
        Log "DNS for '$($nic.Name)' pointed at FierSec"
        $pointed = $true
    }
    if ($changed) { @($backup.Values) | ConvertTo-Json -Depth 3 | Set-Content $DnsBackup }
    Enable-NetFirewallRule -Group "FierSec" -ErrorAction SilentlyContinue
    if ($pointed) { Clear-DnsClientCache }
}

function Use-Normal {
    Disable-NetFirewallRule -Group "FierSec" -ErrorAction SilentlyContinue
    $backup = Read-Backup
    foreach ($nic in Get-NetAdapter) {
        $current = @((Get-DnsClientServerAddress -InterfaceIndex $nic.ifIndex).ServerAddresses)
        if ($current -notcontains "127.0.0.1" -and $current -notcontains "::1") { continue }
        $servers = @()
        $b = $backup[$nic.Name]
        if ($b) { $servers = @(@($b.IPv4) + @($b.IPv6) | Where-Object { $_ -and $Local -notcontains $_ }) }
        if ($servers.Count -gt 0) {
            Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses $servers
        } else {
            Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ResetServerAddresses
        }
    }
    Clear-DnsClientCache
}

# Paused (for example to log in to hotel Wi-Fi): use normal DNS until then.
if (Test-Path $PauseFile) {
    $until = [datetime]::Parse((Get-Content $PauseFile -Raw).Trim(), [Globalization.CultureInfo]::InvariantCulture)
    if ((Get-Date) -lt $until) { Use-Normal; return }
    Remove-Item $PauseFile -Force
    Log "Pause ended, filtering back on"
}

if (-not (Test-Healthy)) {
    Log "AdGuard Home not answering, restarting it"
    Restart-Service $Service -Force -ErrorAction SilentlyContinue
    Start-Sleep 10
}

if (Test-Healthy) {
    if (Test-Path $Failsafe) { Remove-Item $Failsafe -Force; Log "AdGuard Home healthy again, leaving failsafe" }
    Use-FierSec
} elseif (-not (Test-Path $Failsafe)) {
    Log "AdGuard Home still down, entering failsafe (normal DNS, no filtering)"
    New-Item $Failsafe -ItemType File -Force | Out-Null
    Use-Normal
}
