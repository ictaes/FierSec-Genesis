<#
.SYNOPSIS
  The few FierSec actions that need Administrator rights. The FierSec tray
  app runs this through a UAC prompt, one action at a time, so the app
  itself never runs as Administrator.

  Actions:
    vpn-up / vpn-down  Connect or disconnect the VPN. If setup-vpn.ps1 is
                       set up, this is a manual override: auto-connect
                       leaves it alone until this PC joins another network.
    pause-dns          Use normal DNS for a few minutes, for Wi-Fi login
                       pages (same as pause.ps1).
    start-adguard      Start the blocking service.
    defender-set       Turn a Defender protection on or off:
                       -Setting cfa | pua | network  -Value on | off
    split-set          Save which sites skip the VPN (split tunneling) and,
                       if the VPN is on, reconnect it with them:
                       -Data <base64 of {"Enabled":..,"LocalNetwork":..,"Sites":[..]}>
    app-block          Block a program from the network with Windows
                       Firewall rules (group "FierSec Apps"): -Program <path>
    app-unblock        Remove FierSec's block rules for -Program <path>.
    app-unblock-all    Remove every FierSec app block.
    firewall-on        Turn Windows Firewall on for all network types.
    oisd-set           Turn the optional "OISD Big (extras only)" blocklist
                       on or off: -Value on | off. "on" builds its file
                       right away (blocklists.ps1 -Force); exit 5 if that
                       fails. The tray app then adds it to AdGuard Home.
    nord-dns           Point the NordVPN app's tunnel adapter (NordLynx or
                       OpenVPN) at FierSec's DNS, so ads stay blocked while
                       Nord is connected. The watchdog does the same every
                       few minutes. Exit 6 Nord isn't connected, 7 the
                       blocking service isn't running (DNS left alone).

  Liminary Attack Mode (attack-admin.ps1 has the details):
    attack-on          Cut this PC off the network (except Defender), turn
                       off the VPN and turn on ransomware protection.
    attack-off         Undo all of that. -Value on keeps ransomware
                       protection on. -Data <base64 JSON list of firewall
                       rule names> leaves those rules off.
    attack-fix         Put a setting back to FierSec's own: -Data <base64
                       of {"Kind":"dns|hosts|winhttp|firewall","Name":..}>
    attack-reapply     Put the isolation back if something changed it.
    attack-offline-scan  Microsoft Defender Offline scan (restarts the PC).
    attack-kill        Stop a process: -ProcessId <n>
    attack-quarantine  Stop a program and move its file to quarantine:
                       -Program <path>
    attack-unquarantine / attack-qdelete   -Program <quarantine id>
    attack-startup-off Turn off a startup entry: -Data <base64 JSON>
    attack-startup-on  Turn it back on: -Program <id>

  Exit codes: 0 done, 2 WireGuard not installed, 3 tunnel not found,
  4 bad input, 5 anything else, 6 split tunneling needs setup-vpn.ps1,
  7 split tunneling saved but not in use (Windows Firewall is off, or the
  VPN server couldn't be looked up), so the full VPN is used,
  8 program Windows or FierSec needs (app-block, attack-*), 9 to 13 see
  attack-admin.ps1.

  If the FierSec app won't open while Attack Mode is on, end it from the
  Start menu ("End Liminary Attack Mode"), or in PowerShell as
  Administrator:
    powershell -ExecutionPolicy Bypass -File "C:\Program Files\FierSec\Gui\fiersec-admin.ps1" -Action attack-off
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet("vpn-up", "vpn-down", "pause-dns", "start-adguard", "defender-set", "split-set", "app-block", "app-unblock", "app-unblock-all", "firewall-on", "oisd-set", "nord-dns",
        "attack-on", "attack-off", "attack-reapply", "attack-offline-scan", "attack-kill", "attack-quarantine",
        "attack-unquarantine", "attack-qdelete", "attack-startup-off", "attack-startup-on", "attack-fix")][string]$Action,
    [string]$Tunnel = "FierSec",
    [ValidateRange(1, 60)][int]$Minutes = 5,
    [ValidateSet("", "cfa", "pua", "network")][string]$Setting = "",
    [ValidateSet("", "on", "off")][string]$Value = "",
    [ValidatePattern('^[A-Za-z0-9+/=]{0,20000}$')][string]$Data = "",
    [string]$Program = "",
    [int]$ProcessId = 0
)

$ErrorActionPreference = "Stop"

$FierSecDir = Join-Path $env:ProgramFiles "FierSec"
$VpnDir     = Join-Path $FierSecDir "VPN"
$WireGuard  = Join-Path $env:ProgramFiles "WireGuard\wireguard.exe"
$WgConfigs  = Join-Path $env:ProgramFiles "WireGuard\Data\Configurations"
$SplitLib   = Join-Path $VpnDir "vpn-split.ps1"

# With setup-vpn.ps1's config, vpn-split.ps1 turns the tunnel on and off,
# so split tunneling (if it's on) and its kill switch come along.
function Test-SplitCapable($name) {
    return (Test-Path $SplitLib) -and (Test-Path -LiteralPath (Join-Path $VpnDir "$name.conf"))
}

function Test-TunnelName($name) {
    # Same characters WireGuard for Windows accepts in a tunnel name.
    return $name -match '^[A-Za-z0-9_=+.-]{1,32}$' -and -not $name.StartsWith(".") -and -not $name.EndsWith(".")
}

# The networks this PC is on right now. vpn-auto.ps1 uses the same rule to
# tell when the network changed.
function Get-NetworkKey {
    $names = foreach ($p in Get-NetConnectionProfile -ErrorAction SilentlyContinue) {
        # NordVPN's tunnel isn't a network you join, so it doesn't count.
        if ($p.InterfaceAlias -ne "FierSec" -and $p.InterfaceAlias -notmatch "NordLynx|NordVPN") { $p.Name }
    }
    return (@($names) | Sort-Object) -join "|"
}

# wireguard.exe is a windowed program, so wait for it explicitly.
function Invoke-WireGuard([string[]]$arguments) {
    $p = Start-Process -FilePath $WireGuard -ArgumentList $arguments -Wait -PassThru -WindowStyle Hidden
    return $p.ExitCode
}

function Set-ManualVpn([string]$mode) {
    if (-not (Test-Path (Join-Path $VpnDir "vpn-auto.ps1"))) { return }
    @{ Mode = $mode; Network = (Get-NetworkKey); At = (Get-Date).ToString("o") } |
        ConvertTo-Json | Set-Content (Join-Path $VpnDir "manual.json")
}

# ---------- Per-app firewall ----------
$AppGroup = "FierSec Apps"
# Never block these: Windows, Defender or FierSec stop working.
$ProtectedApps = @("svchost.exe", "lsass.exe", "services.exe", "wininit.exe", "winlogon.exe", "csrss.exe", "smss.exe",
                   "msmpeng.exe", "nissrv.exe", "mpdefendercoreservice.exe", "adguardhome.exe", "wireguard.exe")

# A full local path to an .exe, with nothing that could break out of the
# rule. Exits 4 otherwise.
function Get-ProgramPath([string]$path) {
    $path = $path.Trim().Trim('"')
    if ($path -notmatch '^[A-Za-z]:\\[^"<>|?*\r\n]+\.exe$' -or $path -match '\\\.\.\\') { exit 4 }
    return $path
}

# Rule names from the path, so block and unblock find the same rules.
function Get-RuleNames([string]$path) {
    $bytes = [Text.Encoding]::UTF8.GetBytes($path.ToLowerInvariant())
    $hash = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($bytes)).Replace("-", "").Substring(0, 20)
    return @("FierSec-App-Out-$hash", "FierSec-App-In-$hash")
}

function Add-AppBlock([string]$path) {
    $names = Get-RuleNames $path
    Remove-NetFirewallRule -Name $names -ErrorAction SilentlyContinue
    $leaf = Split-Path $path -Leaf
    New-NetFirewallRule -Name $names[0] -DisplayName "FierSec: block $leaf (out)" -Description $path -Group $AppGroup `
        -Direction Outbound -Action Block -Program $path -Profile Any -Enabled True | Out-Null
    New-NetFirewallRule -Name $names[1] -DisplayName "FierSec: block $leaf (in)" -Description $path -Group $AppGroup `
        -Direction Inbound -Action Block -Program $path -Profile Any -Enabled True | Out-Null
}

function Remove-AppBlock([string]$path) {
    Remove-NetFirewallRule -Name (Get-RuleNames $path) -ErrorAction SilentlyContinue
    # Also any rule in the group for this path, whatever its name.
    Get-NetFirewallRule -Group $AppGroup -ErrorAction SilentlyContinue |
        Where-Object { $_.Description -eq $path } | Remove-NetFirewallRule -ErrorAction SilentlyContinue
}

# ---------- VPN on or off; returns an exit code ----------
function Set-FierSecVpn([bool]$up, [string]$name) {
    if (-not (Test-TunnelName $name)) { return 4 }
    if (-not (Test-Path $WireGuard)) { return 2 }
    if (Test-SplitCapable $name) {
        . $SplitLib
        $code = Sync-FierSecVpn $VpnDir $name $WireGuard $up
        if ($up -and $code -notin 0, 7) { return 5 }
        if (-not $up -and $code -ne 0) { return 5 }
        Set-ManualVpn $(if ($up) { "on" } else { "off" })
        return $code
    }
    $svc = Get-Service -Name "WireGuardTunnel`$$name" -ErrorAction SilentlyContinue
    if ($up) {
        if (-not ($svc -and $svc.Status -eq "Running")) {
            # Prefer the config setup-vpn.ps1 made; otherwise the encrypted
            # copy the WireGuard app keeps. Both are in admin-only folders.
            $conf = Join-Path $VpnDir "$name.conf"
            if (-not (Test-Path -LiteralPath $conf)) { $conf = Join-Path $WgConfigs "$name.conf.dpapi" }
            if (-not (Test-Path -LiteralPath $conf)) { return 3 }
            if ((Invoke-WireGuard @("/installtunnelservice", "`"$conf`"")) -ne 0) { return 5 }
        }
    } elseif ($svc) {
        if ((Invoke-WireGuard @("/uninstalltunnelservice", $name)) -ne 0) { return 5 }
    }
    Set-ManualVpn $(if ($up) { "on" } else { "off" })
    return 0
}

# ---------- Liminary Attack Mode ----------
. (Join-Path $PSScriptRoot "attack-common.ps1")
. (Join-Path $PSScriptRoot "attack-admin.ps1")

try {
    if ($Action -like "attack-*") {
        # The last value is the exit code, whatever else a cmdlet let slip out.
        $result = @(Invoke-AttackAction $Action)
        exit ([int]$result[-1])
    }
    switch ($Action) {
        "app-block" {
            $path = Get-ProgramPath $Program
            if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { exit 4 }
            if ((Split-Path $path -Leaf).ToLowerInvariant() -in $ProtectedApps) { exit 8 }
            Add-AppBlock $path
        }
        "app-unblock" {
            # The file may be gone already, so only the path's shape is checked.
            Remove-AppBlock (Get-ProgramPath $Program)
        }
        "app-unblock-all" {
            Remove-NetFirewallRule -Group $AppGroup -ErrorAction SilentlyContinue
        }
        "firewall-on" {
            Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True
        }
        "defender-set" {
            if (-not $Setting -or -not $Value) { exit 4 }
            $v = if ($Value -eq "on") { 1 } else { 0 }
            switch ($Setting) {
                "cfa"     { Set-MpPreference -EnableControlledFolderAccess $(if ($v) { "Enabled" } else { "Disabled" }) }
                "pua"     { Set-MpPreference -PUAProtection $(if ($v) { "Enabled" } else { "Disabled" }) }
                "network" { Set-MpPreference -EnableNetworkProtection $(if ($v) { "Enabled" } else { "Disabled" }) }
            }
            # Tamper Protection or a policy can silently refuse; check it took.
            $p = Get-MpPreference
            $now = switch ($Setting) { "cfa" { $p.EnableControlledFolderAccess } "pua" { $p.PUAProtection } "network" { $p.EnableNetworkProtection } }
            if ([int]$now -ne $v) { exit 5 }
        }
        "oisd-set" {
            if (-not $Value) { exit 4 }
            $flag = Join-Path $FierSecDir "oisd-extras.on"
            $checker = Join-Path $FierSecDir "blocklists.ps1"
            if (-not (Test-Path $checker)) { exit 5 }
            if ($Value -eq "on") {
                New-Item -ItemType File -Path $flag -Force | Out-Null
            } else {
                Remove-Item $flag -Force -ErrorAction SilentlyContinue
            }
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $checker -Force
            $st = Get-Content (Join-Path $FierSecDir "Status\blocklists.json") -Raw | ConvertFrom-Json
            if ($Value -eq "on") {
                if ($st.oisd.error -or -not (Test-Path -LiteralPath $st.oisd.path)) { exit 5 }
            } elseif ($st.oisd.path -and -not $st.oisd.listed) {
                # Only once AdGuard Home no longer uses it.
                Remove-Item -LiteralPath $st.oisd.path -Force -ErrorAction SilentlyContinue
            }
        }
        "nord-dns" {
            $nics = @(Get-NetAdapter | Where-Object { $_.Status -eq "Up" -and "$($_.Name) $($_.InterfaceDescription)" -match "NordLynx|NordVPN" })
            if (-not $nics.Count) { exit 6 }
            $svc = Get-Service -Name "AdGuardHome" -ErrorAction SilentlyContinue
            if (-not $svc -or $svc.Status -ne "Running") { exit 7 }
            foreach ($nic in $nics) { Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses @("127.0.0.1", "::1") }
            Clear-DnsClientCache
        }
        "start-adguard" {
            Start-Service -Name "AdGuardHome"
        }
        "pause-dns" {
            $watchdog = Join-Path $FierSecDir "watchdog.ps1"
            if (-not (Test-Path $watchdog)) { exit 5 }
            $until = (Get-Date).AddMinutes($Minutes)
            Set-Content (Join-Path $FierSecDir "paused-until.txt") $until.ToString("o", [Globalization.CultureInfo]::InvariantCulture)
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $watchdog
        }
        "split-set" {
            if (-not $Data) { exit 4 }
            if (-not (Test-SplitCapable "FierSec")) { exit 6 }
            . $SplitLib
            $j = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Data)) | ConvertFrom-Json
            $sites = @(@($j.Sites) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique)
            if ($sites.Count -gt $SplitMaxSites) { exit 4 }
            foreach ($site in $sites) { if (-not (Test-SplitEntry $site)) { exit 4 } }
            [ordered]@{ Enabled = [bool]$j.Enabled; LocalNetwork = [bool]$j.LocalNetwork; Sites = $sites } |
                ConvertTo-Json | Set-Content (Join-Path $VpnDir "split.json")
            if (-not (Test-Path $WireGuard)) { exit 0 }
            if (Get-Service -Name "WireGuardTunnel`$FierSec" -ErrorAction SilentlyContinue) {
                $code = Sync-FierSecVpn $VpnDir "FierSec" $WireGuard $true -Force
                if ($code -eq 7) { exit 7 }
                if ($code -ne 0) { exit 5 }
            } elseif ([bool]$j.Enabled -and -not (Test-FirewallOn)) {
                exit 7
            }
        }
        "vpn-up" {
            exit (Set-FierSecVpn $true $Tunnel)
        }
        "vpn-down" {
            exit (Set-FierSecVpn $false $Tunnel)
        }
    }
    exit 0
} catch {
    exit 5
}
