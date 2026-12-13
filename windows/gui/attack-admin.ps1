<#
.SYNOPSIS
  The Administrator side of Liminary Attack Mode. Dot-sourced by
  fiersec-admin.ps1 (which runs through a UAC prompt), after
  attack-common.ps1. Invoke-AttackAction does one action and returns an
  exit code.

  Isolation, and how it's undone:
  - Before changing anything, it saves (in AttackMode\active.json) each
    firewall profile's settings, the names of every outbound "allow" rule
    that's on, whether the VPN was connected and whether ransomware
    protection was on. It also exports the whole firewall policy to
    AttackMode\firewall-before.wfw as a last-resort backup.
  - It turns Windows Firewall on for every network type, blocks all
    incoming connections (even ones normally allowed), makes "block" the
    default for outgoing, and turns off those allow rules. Then it adds a
    few rules of its own (group "FierSec Attack Mode") so that only
    Defender, FierSec's DNS, and DHCP (to keep the network address) can go
    out. It disconnects the VPN first, and restarts the network adapters
    so connections that were already open are cut.
  - Ending it turns those exact rules back on, removes its own rules and
    puts the profile settings back. If anything fails, it imports the
    exported policy instead. Everything else you did in the meantime
    (like blocking an app) is kept.

  Exit codes (besides fiersec-admin.ps1's own): 9 isolation is on but a
  test connection still got out, 11 Attack Mode isn't on, 12 the file is in
  use, 13 a file is already back at that path, 8 refused (Windows, Defender
  or FierSec needs it).
#>

function Write-AttackLog([string]$text, [string]$cat = "mode", $data = $null) {
    try {
        New-Item -ItemType Directory -Path $AttackDir -Force | Out-Null
        if ((Test-Path $AttackAdminLog) -and (Get-Item $AttackAdminLog).Length -gt 1MB) { Move-Item $AttackAdminLog "$AttackAdminLog.old" -Force }
        Add-Content -Path $AttackAdminLog -Value "$(Get-Date -Format s) $text"
    } catch { }
    # The timeline: in this admins-only folder, each event chained to the
    # one before by its hash, so a change or a deleted line shows up.
    if (-not $script:AttackSession) { $st = Read-AttackJson $AttackState; if ($st) { $script:AttackSession = [string]$st.Since } }
    Add-AttackEvent $AttackEventsAdmin "admin" $cat $text $data ([string]$script:AttackSession)
}

# Admins change this folder; your account may read it, so the app can show
# what's going on. The quarantine folder stays admins-only.
function Initialize-AttackDir {
    New-Item -ItemType Directory -Path $AttackDir -Force | Out-Null
    icacls $AttackDir /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" | Out-Null
}

function Read-AttackJson([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    try { return Get-Content -LiteralPath $path -Raw | ConvertFrom-Json } catch { return $null }
}

function Save-AttackJson([string]$path, $value) {
    ConvertTo-Json -InputObject $value -Depth 6 | Set-Content -LiteralPath $path -Encoding UTF8
}

function Read-AttackList([string]$path) {
    $v = Read-AttackJson $path
    return @($v | Where-Object { $_ })
}

# ---------- Isolation ----------

function Get-AttackDefenderPrograms {
    $dirs = @(Get-ChildItem (Join-Path $env:ProgramData "Microsoft\Windows Defender\Platform") -Directory -ErrorAction SilentlyContinue |
        ForEach-Object { $_.FullName })
    $dirs += Join-Path $env:ProgramFiles "Windows Defender"
    $list = foreach ($dir in $dirs) {
        foreach ($exe in "MsMpEng.exe", "MpCmdRun.exe", "NisSrv.exe", "MpDefenderCoreService.exe") {
            $p = Join-Path $dir $exe
            if (Test-Path -LiteralPath $p) { $p }
        }
    }
    return @($list | Select-Object -Unique)
}

# The only things allowed out while isolated.
function Add-AttackAllowRules {
    Remove-NetFirewallRule -Group $AttackGroup -ErrorAction SilentlyContinue
    $common = @{ Group = $AttackGroup; Direction = "Outbound"; Action = "Allow"; Profile = "Any"; Enabled = "True"; ErrorAction = "Stop" }
    $i = 0
    foreach ($exe in Get-AttackDefenderPrograms) {
        $i++
        New-NetFirewallRule @common -Name "FierSecAttack-defender-$i" -DisplayName "FierSec Attack Mode: Defender ($(Split-Path $exe -Leaf))" `
            -Program $exe -Protocol TCP -RemotePort 80, 443 | Out-Null
    }
    # Also by service, in case Defender updates its engine (a new folder) while isolated.
    try {
        New-NetFirewallRule @common -Name "FierSecAttack-defender-svc" -DisplayName "FierSec Attack Mode: Defender (service)" `
            -Service "WinDefend" -Protocol TCP -RemotePort 80, 443 | Out-Null
    } catch { }
    # FierSec's DNS (AdGuard Home), so Defender can look up its update servers.
    $agh = Join-Path $AttackRoot "AdGuardHome\AdGuardHome.exe"
    if (Test-Path -LiteralPath $agh) {
        foreach ($proto in "TCP", "UDP") {
            New-NetFirewallRule @common -Name "FierSecAttack-dns-$proto" -DisplayName "FierSec Attack Mode: FierSec DNS ($proto)" `
                -Program $agh -Protocol $proto -RemotePort 53, 443, 853 | Out-Null
        }
    }
    $svchost = Join-Path $env:SystemRoot "System32\svchost.exe"
    # Windows' DNS client, for when blocking is paused.
    foreach ($proto in "TCP", "UDP") {
        New-NetFirewallRule @common -Name "FierSecAttack-dnsclient-$proto" -DisplayName "FierSec Attack Mode: Windows DNS client ($proto)" `
            -Program $svchost -Service "Dnscache" -Protocol $proto -RemotePort 53 | Out-Null
    }
    # DHCP keeps this PC's network address; IPv6 needs neighbour discovery on the local link.
    New-NetFirewallRule @common -Name "FierSecAttack-dhcp" -DisplayName "FierSec Attack Mode: DHCP" `
        -Program $svchost -Service "Dhcp" -Protocol UDP -LocalPort 68 -RemotePort 67 | Out-Null
    New-NetFirewallRule @common -Name "FierSecAttack-dhcp6" -DisplayName "FierSec Attack Mode: DHCPv6" `
        -Program $svchost -Service "Dhcp" -Protocol UDP -LocalPort 546 -RemotePort 547 | Out-Null
    New-NetFirewallRule @common -Name "FierSecAttack-ndp" -DisplayName "FierSec Attack Mode: IPv6 local link" `
        -Protocol ICMPv6 -RemoteAddress "fe80::/10", "ff02::/16" | Out-Null
}

function Set-AttackFirewall {
    Add-AttackAllowRules
    $open = Get-AttackOpenRules
    if ($open.Count) { $open | Disable-NetFirewallRule -ErrorAction Stop }
    Set-NetFirewallProfile -PolicyStore PersistentStore -Profile Domain, Private, Public -Enabled True `
        -DefaultInboundAction Block -DefaultOutboundAction Block -AllowInboundRules False -ErrorAction Stop
}

# A real test: this PowerShell has no allow rule, so it must not get out.
function Test-AttackLeak {
    foreach ($target in "1.1.1.1", "8.8.8.8", "9.9.9.9") {
        $c = New-Object Net.Sockets.TcpClient
        try {
            $t = $c.ConnectAsync($target, 443)
            if ($t.Wait(3000) -and $c.Connected) { return $target }
        } catch { } finally { $c.Close() }
    }
    return ""
}

# Cuts connections that were already open when isolation started. Wi-Fi
# and Ethernet reconnect by themselves a few seconds later.
function Restart-AttackAdapters {
    try {
        Get-NetAdapter -Physical -ErrorAction Stop | Where-Object { $_.Status -eq "Up" } |
            Restart-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue
    } catch { }
}

function Restore-AttackFirewall($state, [string[]]$keepOff = @()) {
    $failed = $false
    try {
        $want = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($n in @($state.Rules)) { if ($n) { [void]$want.Add([string]$n) } }
        # Rules you chose to keep off (the app flagged them as suspicious).
        foreach ($n in @($keepOff)) { if ($n -and $want.Remove([string]$n)) { Write-AttackLog "Left firewall rule off, as asked: $n" "restore" @{ rule = $n } } }
        $back = @(Get-NetFirewallRule -PolicyStore PersistentStore -Direction Outbound -Action Allow -Enabled False -ErrorAction Stop |
            Where-Object { $want.Contains($_.Name) })
        if ($back.Count) { $back | Enable-NetFirewallRule -ErrorAction Stop }
    } catch { $failed = $true; Write-AttackLog "Couldn't turn firewall rules back on: $($_.Exception.Message)" "restore" }
    try { Remove-NetFirewallRule -Group $AttackGroup -ErrorAction SilentlyContinue } catch { }
    foreach ($prop in @($state.Profiles.PSObject.Properties)) {
        $s = $prop.Value
        # The saved settings may already be the malware's, so the firewall
        # always ends up on, and blocking incoming connections by default.
        $inbound = if ($s.In -eq "Allow") { "Block" } else { $s.In }
        if ($s.Enabled -ne "True" -or $s.In -eq "Allow") { Write-AttackLog "The $($prop.Name) firewall profile was off or open before Attack Mode; turned it on instead of putting that back" "restore" @{ profile = $prop.Name; enabledBefore = $s.Enabled; inboundBefore = $s.In } }
        try {
            Set-NetFirewallProfile -PolicyStore PersistentStore -Profile $prop.Name -Enabled True `
                -DefaultInboundAction $inbound -DefaultOutboundAction $s.Out -AllowInboundRules $s.AllowIn -ErrorAction Stop
        } catch { $failed = $true; Write-AttackLog "Couldn't restore the $($prop.Name) firewall profile: $($_.Exception.Message)" "restore" }
    }
    if ($failed) {
        # Last resort: the whole policy as it was before Attack Mode.
        $wfw = Join-Path $AttackDir "firewall-before.wfw"
        if (Test-Path -LiteralPath $wfw) {
            & netsh.exe advfirewall import "$wfw" | Out-Null
            if ($LASTEXITCODE -eq 0) {
                Write-AttackLog "Restored the firewall from the backup taken when Attack Mode started" "restore"
                # The backup is the old settings as they were, so make the same corrections.
                try { Set-NetFirewallProfile -PolicyStore PersistentStore -Profile Domain, Private, Public -Enabled True -ErrorAction Stop } catch { }
                foreach ($n in @($keepOff)) {
                    Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $n } |
                        Disable-NetFirewallRule -ErrorAction SilentlyContinue
                }
                return $true
            }
            Write-AttackLog "Importing the firewall backup failed too (netsh exit $LASTEXITCODE)" "restore"
        }
        return $false
    }
    return $true
}

# Sets NoDriveTypeAutoRun ($null removes it, back to Windows' default) and
# returns what it was before ($null if it wasn't set).
function Set-AttackAutoRun($value) {
    $key = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"
    $before = $null
    try { $before = (Get-ItemProperty -LiteralPath $key -Name NoDriveTypeAutoRun -ErrorAction Stop).NoDriveTypeAutoRun } catch { }
    try {
        if ($null -eq $value) { Remove-ItemProperty -LiteralPath $key -Name NoDriveTypeAutoRun -ErrorAction SilentlyContinue }
        else {
            New-Item -Path $key -Force -ErrorAction SilentlyContinue | Out-Null
            New-ItemProperty -LiteralPath $key -Name NoDriveTypeAutoRun -Value ([int]$value) -PropertyType DWord -Force | Out-Null
        }
    } catch { }
    return $before
}

function Get-AttackCfa {
    try { return [int](Get-MpPreference -ErrorAction Stop).EnableControlledFolderAccess } catch { return -1 }
}

function Set-AttackCfa([int]$value) {
    $v = switch ($value) { 1 { "Enabled" } 2 { "AuditMode" } default { "Disabled" } }
    try { Set-MpPreference -EnableControlledFolderAccess $v -ErrorAction Stop } catch { }
    return (Get-AttackCfa) -eq $value
}

# A Start menu entry that ends Attack Mode even if the FierSec app won't open.
function Set-AttackExitShortcut([bool]$on) {
    if (-not $on) { Remove-Item -LiteralPath $AttackExitLnk -ErrorAction SilentlyContinue; return }
    try {
        $shell = New-Object -ComObject WScript.Shell
        $lnk = $shell.CreateShortcut($AttackExitLnk)
        $lnk.TargetPath = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
        $lnk.Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$(Join-Path $PSScriptRoot 'attack-exit.ps1')`""
        $lnk.IconLocation = "$(Join-Path $PSScriptRoot 'fiersec.ico'),0"
        $lnk.Description = "Ends FierSec's Liminary Attack Mode and brings the network back"
        $lnk.WindowStyle = 7
        $lnk.Save()
    } catch { }
}

function Start-AttackMode([string]$tunnel) {
    Initialize-AttackDir
    $existing = Read-AttackJson $AttackState
    if ($existing -and $existing.Phase -eq "on") {
        # Already on: put the isolation back in case something undid it.
        return (Repair-AttackMode)
    }
    if ($existing) {
        # A start that never finished (power cut, crash): undo it first, so
        # the half-isolated firewall isn't saved as "how it was before".
        Write-AttackLog "Undoing an Attack Mode start that didn't finish" "restore"
        [void](Restore-AttackFirewall $existing)
        Remove-Item -LiteralPath $AttackState -Force
    }

    # 1. Write down how things are, before changing anything.
    $profiles = [ordered]@{}
    foreach ($p in Get-NetFirewallProfile -PolicyStore PersistentStore -ErrorAction Stop) {
        $profiles[$p.Name] = [ordered]@{ Enabled = "$($p.Enabled)"; In = "$($p.DefaultInboundAction)"; Out = "$($p.DefaultOutboundAction)"; AllowIn = "$($p.AllowInboundRules)" }
    }
    $vpnOn = $false
    if (Test-TunnelName $tunnel) {
        $svc = Get-Service -Name "WireGuardTunnel`$$tunnel" -ErrorAction SilentlyContinue
        $vpnOn = [bool]($svc -and $svc.Status -eq "Running")
    }
    $state = [ordered]@{
        Phase = "starting"; Since = (Get-Date).ToString("o"); Tunnel = $tunnel; VpnWasOn = $vpnOn
        CfaBefore = (Get-AttackCfa); CfaOn = $false; AutoRunBefore = $null; Verified = $false; Leak = ""
        Profiles = $profiles; Rules = @((Get-AttackOpenRules) | ForEach-Object { $_.Name }); Disabled = @()
    }
    Save-AttackJson $AttackState $state
    $wfw = Join-Path $AttackDir "firewall-before.wfw"
    Remove-Item -LiteralPath $wfw -ErrorAction SilentlyContinue
    & netsh.exe advfirewall export "$wfw" | Out-Null
    $script:AttackSession = $state.Since
    Write-AttackLog "Starting Attack Mode. $($state.Rules.Count) outgoing allow rules will be turned off. VPN was $(if ($vpnOn) { 'on' } else { 'off' })." "mode" @{ rulesTurnedOff = @($state.Rules); profiles = $profiles; vpnWasOn = $vpnOn; cfaBefore = $state.CfaBefore }

    # 2. VPN off, so nothing goes around the firewall through the tunnel.
    if ($vpnOn) {
        $code = Set-FierSecVpn $false $tunnel
        Write-AttackLog "Disconnected the VPN (code $code)" "firewall"
    }

    # 3. Isolate. If any of it fails, put everything back.
    try {
        Set-AttackFirewall
    } catch {
        Write-AttackLog "Isolation failed, undoing: $($_.Exception.Message)" "firewall"
        [void](Restore-AttackFirewall (Read-AttackJson $AttackState))
        if ($vpnOn) { [void](Set-FierSecVpn $true $tunnel) }
        Remove-Item -LiteralPath $AttackState -ErrorAction SilentlyContinue
        return 5
    }
    $state.Phase = "on"
    Save-AttackJson $AttackState $state
    Set-AttackExitShortcut $true

    # 4. Check it works, then cut connections that were already open.
    $leak = Test-AttackLeak
    $state.Verified = -not $leak
    $state.Leak = $leak
    Restart-AttackAdapters

    # 5. Ransomware protection on, and AutoRun off for every drive type, so a
    # USB drive plugged in now can't start anything (or carry malware away).
    $state.CfaOn = Set-AttackCfa 1
    $state.AutoRunBefore = Set-AttackAutoRun 255
    Write-AttackLog "Turned off AutoRun for all drives" "settings" @{ before = $state.AutoRunBefore }
    Save-AttackJson $AttackState $state
    Write-AttackLog -cat "firewall" -data @{ verified = (-not $leak); leak = $leak; cfaOn = $state.CfaOn } -text "Attack Mode is on. Test connection $(if ($leak) { "got through to $leak" } else { 'was blocked' }). Ransomware protection $(if ($state.CfaOn) { 'on' } else { 'could not be turned on' })."
    if ($leak) { return 9 }
    return 0
}

# Puts the isolation back after something changed it. Rules that were
# turned on during Attack Mode are turned off again and noted, but not
# turned back on when it ends (they may be the malware's).
function Repair-AttackMode {
    $state = Read-AttackJson $AttackState
    if (-not $state -or $state.Phase -ne "on") { return 11 }
    $known = @($state.Rules)
    $new = @((Get-AttackOpenRules) | Where-Object { $_.Name -notin $known })
    foreach ($r in $new) { Write-AttackLog "Turned off a firewall rule that appeared during Attack Mode: $($r.DisplayName)" "firewall" @{ rule = $r.Name; name = $r.DisplayName } }
    try { Set-AttackFirewall } catch { Write-AttackLog "Re-applying isolation failed: $($_.Exception.Message)" "firewall"; return 5 }
    $state.Disabled = @(@($state.Disabled) + @($new | ForEach-Object { $_.Name }) | Where-Object { $_ } | Select-Object -Unique)
    $leak = Test-AttackLeak
    $state.Verified = -not $leak
    $state.Leak = $leak
    Save-AttackJson $AttackState $state
    Write-AttackLog -cat "firewall" -text "Re-applied isolation. Test connection $(if ($leak) { "got through to $leak" } else { 'was blocked' })."
    if ($leak) { return 9 }
    return 0
}

function Stop-AttackMode([bool]$keepCfa, [string[]]$keepOff) {
    $state = Read-AttackJson $AttackState
    if (-not $state) {
        # Nothing recorded, but make sure no Attack Mode rules are left behind.
        Remove-NetFirewallRule -Group $AttackGroup -ErrorAction SilentlyContinue
        Set-AttackExitShortcut $false
        return 11
    }
    $ok = Restore-AttackFirewall $state $keepOff
    if (-not $keepCfa -and [int]$state.CfaBefore -in 0, 2 -and $state.CfaOn) { [void](Set-AttackCfa ([int]$state.CfaBefore)) }
    if ($state.PSObject.Properties["AutoRunBefore"]) {
        # Put back what was there, so AutoRun stays off if it was off before.
        $before = $state.AutoRunBefore
        [void](Set-AttackAutoRun $before)
        Write-AttackLog "Put AutoRun back as it was ($(if ($null -eq $before) { 'Windows default' } else { $before }))" "restore" @{ value = $before }
    }
    if ($state.VpnWasOn) {
        $code = Set-FierSecVpn $true ([string]$state.Tunnel)
        Write-AttackLog "Reconnected the VPN (code $code)" "restore"
    }
    Set-AttackExitShortcut $false
    $ended = Join-Path $AttackDir "last-session.json"
    $state | Add-Member NoteProperty Ended (Get-Date).ToString("o") -Force
    $state.Phase = "ended"
    Save-AttackJson $ended $state
    Remove-Item -LiteralPath $AttackState -Force
    Write-AttackLog "Attack Mode ended. Firewall $(if ($ok) { 'restored' } else { 'NOT fully restored, see above' })." "mode" @{ restored = $ok; keptOff = @($keepOff); cfaKept = $keepCfa }
    if (-not $ok) { return 5 }
    return 0
}

# ---------- Stop, quarantine, startup ----------

function Stop-AttackProcess([int]$procId) {
    $why = Get-AttackProtectedReason $procId -Strict
    if ($why) { Write-AttackLog "Refused to stop process $procId ($why)" "process" @{ pid = $procId }; return 8 }
    $p = Get-Process -Id $procId -ErrorAction SilentlyContinue
    if (-not $p) { return 0 }
    $path = Get-AttackImagePath $procId
    Stop-Process -Id $procId -Force -ErrorAction Stop
    Write-AttackLog "Stopped $($p.ProcessName) (process $procId)" "process" @{ pid = $procId; path = $path }
    return 0
}

# Any local file path, with nothing that could break out of a rule or command.
function Get-AttackFilePath([string]$path) {
    $path = $path.Trim().Trim('"')
    if ($path -notmatch '^[A-Za-z]:\\[^"<>|?*\r\n]+$' -or $path -match '\\\.\.\\') { return $null }
    return $path
}

function Invoke-AttackQuarantine([string]$program) {
    $path = Get-AttackFilePath $program
    if (-not $path) { return 4 }
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return 4 }
    if (Test-AttackProtectedFile $path) { Write-AttackLog "Refused to quarantine $path" "quarantine" @{ path = $path }; return 8 }

    # Stop every copy of it that's running.
    foreach ($proc in Get-Process) {
        $ip = Get-AttackImagePath $proc.Id
        if ($ip -and $ip -ieq $path -and -not (Get-AttackProtectedReason $proc.Id -Strict)) {
            Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
            Write-AttackLog "Stopped $($proc.ProcessName) (process $($proc.Id)) before quarantine" "process" @{ pid = $proc.Id; path = $path }
        }
    }
    Start-Sleep -Milliseconds 700

    $hash = ""
    try { $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash } catch { }
    New-Item -ItemType Directory -Path $AttackQDir -Force | Out-Null
    # Nobody, not even an Administrator, can run anything from here.
    icacls $AttackQDir /deny "*S-1-1-0:(OI)(CI)(X)" | Out-Null
    $id = [guid]::NewGuid().ToString("N")
    $dest = Join-Path $AttackQDir "$id.quarantine"
    try {
        Move-Item -LiteralPath $path -Destination $dest -Force -ErrorAction Stop
    } catch {
        Write-AttackLog "Couldn't quarantine $path, it's in use" "quarantine" @{ path = $path; sha256 = $hash }
        return 12
    }
    # Take the folder's lock instead of the permissions it had before.
    icacls $dest /reset | Out-Null
    if ($path -match '\.exe$') { try { Add-AppBlock $path } catch { } }

    $list = @(Read-AttackList $AttackQIndex)
    $list += [pscustomobject]@{ Id = $id; Path = $path; Sha256 = $hash; At = (Get-Date).ToString("o") }
    Initialize-AttackDir
    Save-AttackJson $AttackQIndex @($list)
    Write-AttackLog "Quarantined $path" "quarantine" @{ path = $path; sha256 = $hash; id = $id }
    return 0
}

function Restore-AttackQuarantine([string]$id, [bool]$delete) {
    if ($id -notmatch '^[0-9a-f]{32}$') { return 4 }
    $list = @(Read-AttackList $AttackQIndex)
    $item = $list | Where-Object { $_.Id -eq $id } | Select-Object -First 1
    if (-not $item) { return 4 }
    $file = Join-Path $AttackQDir "$id.quarantine"
    if ($delete) {
        Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
        Write-AttackLog "Deleted quarantined file (was $($item.Path))" "quarantine" @{ path = $item.Path; sha256 = $item.Sha256 }
    } else {
        if (Test-Path -LiteralPath $item.Path) { return 13 }
        New-Item -ItemType Directory -Path (Split-Path $item.Path) -Force | Out-Null
        Move-Item -LiteralPath $file -Destination $item.Path -ErrorAction Stop
        icacls $item.Path /reset | Out-Null   # its new folder's permissions, without the quarantine lock
        if ($item.Path -match '\.exe$') { try { Remove-AppBlock $item.Path } catch { } }
        Write-AttackLog "Restored $($item.Path) from quarantine" "restore" @{ path = $item.Path; sha256 = $item.Sha256 }
    }
    Save-AttackJson $AttackQIndex @($list | Where-Object { $_.Id -ne $id })
    return 0
}

$AttackRunKeys = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"
)
$AttackKeepServices = @("WinDefend", "WdNisSvc", "Sense", "MDCoreSvc", "SecurityHealthService", "mpssvc", "BFE", "Dnscache", "Dhcp", "AdGuardHome")

# Turns off one startup entry for all users (the app handles your own
# ones without a prompt). $j: Kind run|folder|task|service, Location, Name.
function Disable-AttackStartup($j) {
    $rec = [ordered]@{ Id = [guid]::NewGuid().ToString("N"); Kind = [string]$j.Kind; Location = [string]$j.Location; Name = [string]$j.Name; Value = ""; At = (Get-Date).ToString("o") }
    switch ($rec.Kind) {
        "run" {
            if ($rec.Location -notin $AttackRunKeys) { return 4 }
            $v = (Get-ItemProperty -LiteralPath $rec.Location -Name $rec.Name -ErrorAction Stop).($rec.Name)
            $rec.Value = [string]$v
            Remove-ItemProperty -LiteralPath $rec.Location -Name $rec.Name -ErrorAction Stop
        }
        "folder" {
            $dir = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\StartUp"
            $path = Get-AttackFilePath $rec.Location
            if (-not $path -or (Split-Path $path) -ine $dir) { return 4 }
            $backup = Join-Path $AttackDir "startup-backup"
            New-Item -ItemType Directory -Path $backup -Force | Out-Null
            Move-Item -LiteralPath $path -Destination (Join-Path $backup "$($rec.Id).bak") -ErrorAction Stop
        }
        "task" {
            if ($rec.Location -like "\Microsoft\*") { return 8 }
            Disable-ScheduledTask -TaskPath $rec.Location -TaskName $rec.Name -ErrorAction Stop | Out-Null
        }
        "service" {
            if ($rec.Name -notmatch '^[A-Za-z0-9_.$ -]{1,256}$' -or $rec.Name -in $AttackKeepServices -or $rec.Name -like "WireGuard*") { return 8 }
            $svc = Get-CimInstance Win32_Service -Filter "Name = '$($rec.Name -replace "'", "''")'" -ErrorAction Stop
            if (-not $svc) { return 4 }
            $bin = Get-AttackCommandPath $svc.PathName
            if (-not $bin -or (Test-AttackProtectedFile $bin)) { return 8 }
            $rec.Value = [string]$svc.StartMode
            Set-Service -Name $rec.Name -StartupType Disabled -ErrorAction Stop
            Stop-Service -Name $rec.Name -Force -ErrorAction SilentlyContinue
        }
        default { return 4 }
    }
    Initialize-AttackDir
    $list = @(Read-AttackList $AttackStartupOff) + [pscustomobject]$rec
    Save-AttackJson $AttackStartupOff @($list)
    Write-AttackLog "Turned off startup entry $($rec.Name)" "startup" @{ kind = $rec.Kind; location = $rec.Location; name = $rec.Name; value = $rec.Value }
    return 0
}

function Enable-AttackStartup([string]$id) {
    if ($id -notmatch '^[0-9a-f]{32}$') { return 4 }
    $list = @(Read-AttackList $AttackStartupOff)
    $rec = $list | Where-Object { $_.Id -eq $id } | Select-Object -First 1
    if (-not $rec) { return 4 }
    switch ($rec.Kind) {
        "run"     { New-ItemProperty -LiteralPath $rec.Location -Name $rec.Name -Value $rec.Value -PropertyType String -Force -ErrorAction Stop | Out-Null }
        "folder"  { Move-Item -LiteralPath (Join-Path $AttackDir "startup-backup\$($rec.Id).bak") -Destination $rec.Location -ErrorAction Stop }
        "task"    { Enable-ScheduledTask -TaskPath $rec.Location -TaskName $rec.Name -ErrorAction Stop | Out-Null }
        "service" {
            $type = switch ($rec.Value) { "Auto" { "Automatic" } "Manual" { "Manual" } default { "Automatic" } }
            Set-Service -Name $rec.Name -StartupType $type -ErrorAction Stop
        }
    }
    Save-AttackJson $AttackStartupOff @($list | Where-Object { $_.Id -ne $id })
    Write-AttackLog "Turned startup entry $($rec.Name) back on" "restore" @{ kind = $rec.Kind; location = $rec.Location; name = $rec.Name }
    return 0
}

# Puts one setting back to what FierSec sets up. $j: Kind dns|hosts|winhttp|firewall, Name.
function Repair-AttackSetting($j) {
    switch ([string]$j.Kind) {
        "dns" {
            $watchdog = Join-Path $AttackRoot "watchdog.ps1"
            if (-not (Test-Path $watchdog)) { return 5 }
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $watchdog | Out-Null
            Write-AttackLog "Pointed DNS back at FierSec" "settings"
        }
        "hosts" {
            $hosts = Join-Path $env:SystemRoot "System32\drivers\etc\hosts"
            Initialize-AttackDir
            Copy-Item -LiteralPath $hosts -Destination (Join-Path $AttackDir "hosts-$(Get-Date -Format yyyyMMdd-HHmmss).bak") -Force
            $clean = "# Copyright (c) 1993-2009 Microsoft Corp.`r`n#`r`n# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.`r`n# (Reset by FierSec Liminary Attack Mode. The old file is in $AttackDir.)`r`n#`r`n# localhost name resolution is handled within DNS itself.`r`n#`t127.0.0.1       localhost`r`n#`t::1             localhost`r`n"
            (Get-Item -LiteralPath $hosts).Attributes = "Normal"   # malware sometimes makes it read-only
            [IO.File]::WriteAllText($hosts, $clean, [Text.Encoding]::ASCII)
            Clear-DnsClientCache
            Write-AttackLog "Reset the hosts file (old copy kept in $AttackDir)" "settings"
        }
        "winhttp" {
            $old = (& netsh.exe winhttp show proxy) -join " "
            & netsh.exe winhttp reset proxy | Out-Null
            Write-AttackLog "Removed the WinHTTP proxy" "settings" @{ was = $old }
        }
        "firewall" {
            $name = [string]$j.Name
            $rule = Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $name } | Select-Object -First 1
            if (-not $rule) { return 4 }
            if ($rule.Group -eq $AttackGroup) { return 8 }
            $rule | Disable-NetFirewallRule -ErrorAction Stop
            # And don't turn it back on when Attack Mode ends.
            $state = Read-AttackJson $AttackState
            if ($state) {
                $state.Rules = @(@($state.Rules) | Where-Object { $_ -ne $name })
                $state.Disabled = @(@($state.Disabled) + $name | Where-Object { $_ } | Select-Object -Unique)
                Save-AttackJson $AttackState $state
            }
            Write-AttackLog "Turned off firewall rule $($rule.DisplayName)" "firewall" @{ rule = $name; name = $rule.DisplayName }
        }
        default { return 4 }
    }
    return 0
}

function Invoke-AttackAction([string]$action) {
    switch ($action) {
        "attack-on"           { return (Start-AttackMode $Tunnel) }
        "attack-off"          {
            $keepOff = @()
            if ($Data) {
                $v = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Data)) | ConvertFrom-Json
                $keepOff = @($v | ForEach-Object { [string]$_ })
            }
            return (Stop-AttackMode ($Value -eq "on") $keepOff)
        }
        "attack-fix"          {
            if (-not $Data) { return 4 }
            return (Repair-AttackSetting ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Data)) | ConvertFrom-Json))
        }
        "attack-reapply"      { return (Repair-AttackMode) }
        "attack-offline-scan" {
            Write-AttackLog "Started Microsoft Defender Offline scan (the PC restarts)" "defender"
            Start-MpWDOScan -ErrorAction Stop | Out-Null
            return 0
        }
        "attack-kill"         { return (Stop-AttackProcess $ProcessId) }
        "attack-quarantine"   { return (Invoke-AttackQuarantine $Program) }
        "attack-unquarantine" { return (Restore-AttackQuarantine $Program $false) }
        "attack-qdelete"      { return (Restore-AttackQuarantine $Program $true) }
        "attack-startup-off"  {
            if (-not $Data) { return 4 }
            $j = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Data)) | ConvertFrom-Json
            return (Disable-AttackStartup $j)
        }
        "attack-startup-on"   { return (Enable-AttackStartup $Program) }
    }
    return 4
}
