<#
.SYNOPSIS
  Removes FierSec Genesis from this PC and puts your DNS settings back.

.EXAMPLE
  # In PowerShell as Administrator:
  powershell -ExecutionPolicy Bypass -File .\uninstall.ps1
#>
$ErrorActionPreference = "Stop"

$InstallDir = Join-Path $env:ProgramFiles "FierSec\AdGuardHome"
$Exe        = Join-Path $InstallDir "AdGuardHome.exe"
$DnsBackup  = Join-Path $InstallDir "dns-backup.json"

function Say($msg) { Write-Host "[FierSec] $msg" -ForegroundColor Cyan }

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script in PowerShell as Administrator."
}

# Restore DNS first, so the PC keeps working even if the rest fails.
Say "Restoring DNS settings"
$saved = @{}
if (Test-Path $DnsBackup) {
    foreach ($b in (Get-Content $DnsBackup -Raw | ConvertFrom-Json)) { $saved[$b.Name] = $b }
}
foreach ($nic in Get-NetAdapter) {
    $current = (Get-DnsClientServerAddress -InterfaceIndex $nic.ifIndex).ServerAddresses
    if ($current -notcontains "127.0.0.1" -and $current -notcontains "::1") { continue }
    $b = $saved[$nic.Name]
    $servers = @()
    if ($b) { $servers = @($b.IPv4) + @($b.IPv6) | Where-Object { $_ -and $_ -ne "127.0.0.1" -and $_ -ne "::1" } }
    if ($servers.Count -gt 0) {
        Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses $servers
    } else {
        Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ResetServerAddresses   # back to automatic
    }
    Say "  $($nic.Name): restored"
}
Clear-DnsClientCache

if (Test-Path $Exe) {
    Say "Removing the AdGuard Home service"
    & $Exe -s stop 2>$null | Out-Null
    & $Exe -s uninstall 2>$null | Out-Null
}
Remove-Item (Split-Path $InstallDir) -Recurse -Force -ErrorAction SilentlyContinue
Say "FierSec removed."
