<#
.SYNOPSIS
  Removes FierSec Genesis from this PC and puts your settings back.

.EXAMPLE
  # In PowerShell as Administrator:
  powershell -ExecutionPolicy Bypass -File .\uninstall.ps1
#>
$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Assert-Admin

$Exe       = Join-Path $FierSecDir "AdGuardHome\AdGuardHome.exe"
$DnsBackup = Join-Path $FierSecDir "dns-backup.json"
$Policies  = Join-Path $FierSecDir "policy-backup.json"

# Stop the scheduled tasks first so they don't undo anything below.
Get-ScheduledTask -TaskPath "\FierSec\" -ErrorAction SilentlyContinue |
    Unregister-ScheduledTask -Confirm:$false

# Tray app
Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" |
    Where-Object { $_.CommandLine -like "*FierSec\Gui\FierSec.ps1*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
foreach ($folder in "Programs", "Programs\StartUp") {
    Remove-Item (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\$folder\FierSec Genesis.lnk") -ErrorAction SilentlyContinue
}

# Ask FierSec add-on (optional), which lives inside the FierSec folder.
Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe' OR Name = 'llama-server.exe'" |
    Where-Object { $_.CommandLine -like "*FierSec\Assistant\*" -or $_.ExecutablePath -like "*FierSec\Assistant\*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Remove-Item (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\Ask FierSec.lnk") -ErrorAction SilentlyContinue
Remove-Item "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\AskFierSec" -Recurse -ErrorAction SilentlyContinue
Remove-Item (Join-Path $env:LOCALAPPDATA "FierSec\Assistant") -Recurse -Force -ErrorAction SilentlyContinue

# "Check with FierSec" in Explorer's right-click menu
try { [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKeyTree('SOFTWARE\Classes\*\shell\FierSecCheck', $false) } catch { }
try { [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKeyTree('SOFTWARE\Classes\*\shell\FierSecSandbox', $false) } catch { }

# Browser extension bridge (the extension itself is removed in the browser).
foreach ($browserKey in 'SOFTWARE\Google\Chrome\NativeMessagingHosts\com.fiersec.genesis',
                        'SOFTWARE\Microsoft\Edge\NativeMessagingHosts\com.fiersec.genesis') {
    try { [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKeyTree($browserKey, $false) } catch { }
}

# Liminary Attack Mode: bring the network back first.
if (Test-Path (Join-Path $FierSecDir "AttackMode\active.json")) {
    Say "Ending Liminary Attack Mode"
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $FierSecDir "Gui\fiersec-admin.ps1") -Action attack-off -Value on
}
Remove-NetFirewallRule -Group "FierSec Attack Mode" -ErrorAction SilentlyContinue
Remove-Item (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\End Liminary Attack Mode.lnk") -ErrorAction SilentlyContinue

# VPN
$WgExe = Join-Path $env:ProgramFiles "WireGuard\wireguard.exe"
if ((Get-Service "WireGuardTunnel`$FierSec" -ErrorAction SilentlyContinue) -and (Test-Path $WgExe)) {
    Say "Turning off the FierSec VPN"
    & $WgExe /uninstalltunnelservice FierSec
}
# Split tunneling's kill switch (vpn-split.ps1), now that the tunnel is off.
Remove-NetFirewallRule -Group "FierSec VPN" -ErrorAction SilentlyContinue

# DNS, so the PC keeps working even if the rest fails.
Say "Restoring DNS settings"
Remove-NetFirewallRule -Group "FierSec" -ErrorAction SilentlyContinue
# Per-app blocks made in the FierSec app.
Remove-NetFirewallRule -Group "FierSec Apps" -ErrorAction SilentlyContinue
$saved = @{}
if (Test-Path $DnsBackup) {
    foreach ($b in @(Get-Content $DnsBackup -Raw | ConvertFrom-Json)) { $saved[$b.Name] = $b }
}
foreach ($nic in Get-NetAdapter) {
    $current = @((Get-DnsClientServerAddress -InterfaceIndex $nic.ifIndex).ServerAddresses)
    if ($current -notcontains "127.0.0.1" -and $current -notcontains "::1") { continue }
    $b = $saved[$nic.Name]
    $servers = @()
    if ($b) { $servers = @(@($b.IPv4) + @($b.IPv6) | Where-Object { $_ -and $_ -ne "127.0.0.1" -and $_ -ne "::1" }) }
    if ($servers.Count -gt 0) {
        Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses $servers
    } else {
        Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ResetServerAddresses   # back to automatic
    }
    Say "  $($nic.Name): restored"
}
Clear-DnsClientCache

# Browser policies
if (Test-Path $Policies) {
    Say "Restoring browser settings"
    foreach ($p in @(Get-Content $Policies -Raw | ConvertFrom-Json)) {
        if ($null -ne $p.Old) {
            Set-ItemProperty -Path $p.Key -Name $p.Name -Value $p.Old
        } else {
            Remove-ItemProperty -Path $p.Key -Name $p.Name -ErrorAction SilentlyContinue
        }
    }
}

if (Test-Path $Exe) {
    Say "Removing the AdGuard Home service"
    & $Exe -s stop 2>$null | Out-Null
    & $Exe -s uninstall 2>$null | Out-Null
}
Remove-Item $FierSecDir -Recurse -Force -ErrorAction SilentlyContinue
Say "FierSec removed."
