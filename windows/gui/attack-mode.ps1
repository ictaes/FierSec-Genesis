<#
.SYNOPSIS
  Liminary Attack Mode, the app side: for when malware is already on this
  PC. Dot-sourced by FierSec.ps1 after attack-common.ps1. Its window is in
  attack-ui.ps1. Anything that needs Administrator rights goes through
  fiersec-admin.ps1 (attack-admin.ps1), with a UAC prompt.

  What it does while on:
  - The PC is cut off the network, except Defender (updates and cloud
    checks), FierSec's DNS and DHCP. The VPN is disconnected.
  - Ransomware protection (controlled folder access) is on.
  - A Defender full scan starts, then a quick scan every 2 hours.
  - Every minute, in the background: lists running programs and startup
    entries, flags the suspicious ones, and checks the isolation is still
    in place. Anything new is shown as a notice and logged.

  FierSec.ps1 calls:
    Update-AttackMode   on every timer tick (cheap; the scan runs in a background runspace)
    Get-AttackLook      from Update-Ui, to show Attack Mode in the status banner and tray
    Start-AttackMonitor / Stop-AttackMonitor   at start and exit
#>

$AttackUserLog        = Join-Path $env:LOCALAPPDATA "FierSec\attack-mode.log"
$AttackUserStartupOff = Join-Path $env:LOCALAPPDATA "FierSec\attack-startup-off.json"
$AttackBaselineFile   = Join-Path $env:LOCALAPPDATA "FierSec\attack-baseline.json"
$AttackScanEverySecs  = 60
$AttackQuickScanHours = 2

$script:AttackStateCache = $null
$script:AttackStateStamp = $null
$script:AttackLastSeen   = $null      # last background result handled
$script:AttackKnownProcs = @{}        # flagged program paths already reported
$script:AttackBaseline   = $null      # startup entries when Attack Mode started
$script:AttackDefSeen    = $null      # Defender detection IDs already on the timeline
$script:AttackLastQuick  = $null
$script:AttackIsoWarned  = $false
$script:AttackWasActive  = $false
$script:AttackLastSettings = $null
$script:AttackFindings   = @()        # settings that differ from FierSec's own
$script:AttackFindingsSeen = @{}
$AttackKeepFile          = Join-Path $env:LOCALAPPDATA "FierSec\attack-keep.json"
$AttackDefaultUpstream   = @("https://9.9.9.9/dns-query", "https://1.1.1.1/dns-query")   # same as install.ps1
$AttackDefaultBootstrap  = @("9.9.9.9", "1.1.1.1")

function Write-AttackUserLog([string]$text, [string]$cat = "check", $data = $null, [string]$session = "") {
    try {
        New-Item -ItemType Directory -Path (Split-Path $AttackUserLog) -Force | Out-Null
        if ((Test-Path $AttackUserLog) -and (Get-Item $AttackUserLog).Length -gt 1MB) { Move-Item $AttackUserLog "$AttackUserLog.old" -Force }
        Add-Content -Path $AttackUserLog -Value "$(Get-Date -Format s) $text"
    } catch { }
    if (-not $session -and (Get-AttackSince)) { $session = [string](Get-AttackState).Since }
    Add-AttackEvent $AttackEventsUser "app" $cat $text $data $session
}

# AutoPlay for your account (the admin side turns off AutoRun for the
# whole PC). The value from before is saved once, and put back when
# Attack Mode ends, so it stays off if it was off before.
$AttackAutoplayFile = Join-Path $env:LOCALAPPDATA "FierSec\attack-autoplay.json"
function Set-AttackUserAutoplay([bool]$off) {
    $key = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers"
    try {
        if ($off) {
            if (-not (Test-Path $AttackAutoplayFile)) {
                $before = $null
                try { $before = (Get-ItemProperty -LiteralPath $key -Name DisableAutoplay -ErrorAction Stop).DisableAutoplay } catch { }
                ConvertTo-Json -InputObject @{ Before = $before } | Set-Content $AttackAutoplayFile
                New-Item -Path $key -Force -ErrorAction SilentlyContinue | Out-Null
                New-ItemProperty -LiteralPath $key -Name DisableAutoplay -Value 1 -PropertyType DWord -Force | Out-Null
                Write-AttackUserLog "Turned off AutoPlay for USB drives and discs" "settings" @{ before = $before }
            }
        } elseif (Test-Path $AttackAutoplayFile) {
            $before = (Get-Content $AttackAutoplayFile -Raw | ConvertFrom-Json).Before
            if ($null -eq $before) { Remove-ItemProperty -LiteralPath $key -Name DisableAutoplay -ErrorAction SilentlyContinue }
            else { New-ItemProperty -LiteralPath $key -Name DisableAutoplay -Value ([int]$before) -PropertyType DWord -Force | Out-Null }
            Remove-Item $AttackAutoplayFile -Force
            Write-AttackUserLog "Put AutoPlay back as it was" "restore" @{ value = $before } $script:AttackLastSession
        }
    } catch { }
}

# active.json, re-read only when it changes.
function Get-AttackState {
    if (-not (Test-Path -LiteralPath $AttackState)) { $script:AttackStateCache = $null; $script:AttackStateStamp = $null; return $null }
    try {
        $stamp = (Get-Item -LiteralPath $AttackState).LastWriteTimeUtc
        if ($stamp -ne $script:AttackStateStamp) {
            $script:AttackStateCache = Get-Content -LiteralPath $AttackState -Raw | ConvertFrom-Json
            $script:AttackStateStamp = $stamp
        }
    } catch { }
    return $script:AttackStateCache
}

function Test-AttackActive {
    $s = Get-AttackState
    return [bool]($s -and $s.Phase -in "on", "starting")
}

function Get-AttackSince {
    $s = Get-AttackState
    if ($s -and $s.Since) { try { return [datetime]$s.Since } catch { } }
    return $null
}

function Read-AttackFileList([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return @() }
    # Windows PowerShell hands a JSON array on as one object; a variable unrolls it.
    try { $v = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json; return @($v | Where-Object { $_ }) } catch { return @() }
}

# ---------- Background scan (own runspace, never touches the UI) ----------
$AttackScanScript = {
    param($shared)
    . $shared.Common

    function Get-Flags([string]$path, $since) {
        $flags = @()
        if (-not $path) { return $flags }
        if (Test-AttackImpostor $path) { $flags += "Pretends to be Windows" }
        $sig = Get-AttackSigner $path
        if (-not $sig.Signed -and (Test-Path -LiteralPath $path)) { $flags += "Not signed" }
        if (Test-AttackRiskyPath $path) { $flags += "Runs from a temporary or shared folder" }
        try {
            $created = (Get-Item -LiteralPath $path -ErrorAction Stop).CreationTime
            if ($created -gt (Get-Date).AddDays(-7)) { $flags += "File is less than a week old" }
        } catch { }
        return $flags
    }

    function Get-Processes($since) {
        $conns = @{}
        foreach ($c in Get-NetTCPConnection -State Established, SynSent -ErrorAction SilentlyContinue) {
            if ($c.RemoteAddress -match '^(127\.|::1$|0\.0\.0\.0$|::$)') { continue }
            $conns[[int]$c.OwningProcess] = 1 + [int]$conns[[int]$c.OwningProcess]
        }
        $rows = foreach ($p in Get-CimInstance Win32_Process -ErrorAction SilentlyContinue) {
            $procId = [int]$p.ProcessId
            if ($procId -le 4) { continue }
            $path = $p.ExecutablePath
            if (-not $path) { $path = Get-AttackImagePath $procId }
            $sig = Get-AttackSigner $path
            $flags = @(Get-Flags $path $since)
            if ($since -and $p.CreationDate -and $p.CreationDate -gt $since -and ($flags.Count -or -not $sig.Signed)) { $flags += "Started during Attack Mode" }
            $name = $p.Name
            try { if ($path) { $d = [Diagnostics.FileVersionInfo]::GetVersionInfo($path).FileDescription; if ($d -and $d.Trim()) { $name = "$($d.Trim()) ($($p.Name))" } } } catch { }
            [pscustomobject]@{
                Pid = $procId; Name = $name; Exe = $p.Name; Path = $path; Publisher = $sig.Publisher; Microsoft = $sig.Microsoft
                Flags = $flags; Started = $p.CreationDate; Connections = [int]$conns[$procId]
            }
        }
        return @($rows)
    }

    function New-Entry($kind, $scope, $location, $name, $command, $since) {
        $path = Get-AttackCommandPath $command
        $sig = Get-AttackSigner $path
        [pscustomobject]@{
            Key = "$kind|$location|$name".ToLowerInvariant(); Kind = $kind; Scope = $scope; Location = $location; Name = $name
            Command = $command; Path = $path; Publisher = $sig.Publisher; Microsoft = $sig.Microsoft; Flags = @(Get-Flags $path $since)
        }
    }

    function Get-Startup($since) {
        $list = New-Object System.Collections.ArrayList
        $keys = @(
            @("user", "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"),
            @("user", "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            @("all", "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
            @("all", "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
            @("all", "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
            @("all", "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"))
        foreach ($k in $keys) {
            $item = Get-Item -LiteralPath $k[1] -ErrorAction SilentlyContinue
            if (-not $item) { continue }
            foreach ($v in $item.GetValueNames()) {
                if (-not $v) { continue }
                [void]$list.Add((New-Entry "run" $k[0] $k[1] $v ([string]$item.GetValue($v)) $since))
            }
        }
        $shell = $null
        try { $shell = New-Object -ComObject WScript.Shell } catch { }
        foreach ($f in @(@("user", [Environment]::GetFolderPath("Startup")), @("all", (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\StartUp")))) {
            foreach ($file in Get-ChildItem -LiteralPath $f[1] -File -Force -ErrorAction SilentlyContinue) {
                if ($file.Name -ieq "desktop.ini") { continue }
                $cmd = $file.FullName
                if ($file.Extension -ieq ".lnk" -and $shell) { try { $t = $shell.CreateShortcut($file.FullName).TargetPath; if ($t) { $cmd = "`"$t`"" } } catch { } }
                $e = New-Entry "folder" $f[0] $file.FullName $file.Name $cmd $since
                [void]$list.Add($e)
            }
        }
        foreach ($t in Get-ScheduledTask -ErrorAction SilentlyContinue) {
            if ($t.TaskPath -like "\Microsoft\*" -or $t.State -eq "Disabled") { continue }
            $exec = @($t.Actions | Where-Object { $_.Execute } | Select-Object -First 1)
            if (-not $exec.Count) { continue }
            $cmd = "`"$($exec[0].Execute.Trim('"'))`" $($exec[0].Arguments)"
            [void]$list.Add((New-Entry "task" "all" $t.TaskPath $t.TaskName $cmd $since))
        }
        foreach ($s in Get-CimInstance Win32_Service -Filter "StartMode = 'Auto'" -ErrorAction SilentlyContinue) {
            $e = New-Entry "service" "all" "" $s.Name $s.PathName $since
            if ($e.Microsoft -or ($e.Path -and (Test-AttackProtectedFile $e.Path))) { continue }   # Windows' own services
            $e.Name = $s.Name
            [void]$list.Add($e)
        }
        return @($list)
    }

    while (-not $shared.Stop) {
        if ($shared.Want -or ($shared.Active -and ((Get-Date) - $shared.At).TotalSeconds -ge $shared.Interval)) {
            $shared.Want = $false
            try {
                $since = $shared.Since
                $procs = Get-Processes $since
                $startup = Get-Startup $since
                $problems = @()
                if ($shared.Active) { $problems = @(Get-AttackIsolationProblems) }
                $shared.Result = [pscustomobject]@{ Processes = $procs; Startup = $startup; Problems = $problems; At = (Get-Date) }
                $shared.Error = $null
            } catch { $shared.Error = $_.Exception.Message }
            $shared.At = Get-Date
        }
        # Settings malware likes to change: when asked, and every 10 minutes while on.
        if ($shared.WantSettings -or ($shared.Active -and ((Get-Date) - $shared.SettingsAt).TotalMinutes -ge 10)) {
            $shared.WantSettings = $false
            try { $shared.Settings = [pscustomobject]@{ Items = @(Get-AttackSettingFindings $shared.Before); At = (Get-Date) } } catch { }
            $shared.SettingsAt = Get-Date
        }
        for ($i = 0; $i -lt 10 -and -not $shared.Stop -and -not $shared.Want -and -not $shared.WantSettings; $i++) { Start-Sleep -Milliseconds 200 }
    }
}

$script:AttackScan = [hashtable]::Synchronized(@{
    Stop = $false; Want = $false; Active = $false; Since = $null; Interval = $AttackScanEverySecs
    At = [datetime]::MinValue; Result = $null; Error = $null; Common = (Join-Path $PSScriptRoot "attack-common.ps1")
    WantSettings = $false; SettingsAt = [datetime]::MinValue; Settings = $null; Before = $null
})
$script:AttackPs = $null

function Start-AttackMonitor {
    try {
        $rs = [runspacefactory]::CreateRunspace()
        $rs.ApartmentState = "STA"   # for reading shortcut targets
        $rs.Open()
        $script:AttackPs = [powershell]::Create()
        $script:AttackPs.Runspace = $rs
        [void]$script:AttackPs.AddScript($AttackScanScript.ToString()).AddArgument($script:AttackScan)
        [void]$script:AttackPs.BeginInvoke()
    } catch { $script:AttackScan.Error = $_.Exception.Message }
}

function Stop-AttackMonitor {
    $script:AttackScan.Stop = $true
    if ($script:AttackPs) { try { $script:AttackPs.Stop(); $script:AttackPs.Runspace.Close(); $script:AttackPs.Dispose() } catch { } }
}

function Request-AttackScan { $script:AttackScan.Want = $true }
function Request-AttackSettingsCheck { $script:AttackScan.WantSettings = $true }

# ---------- Constant checks: on every timer tick ----------
function Update-AttackMode {
    $active = Test-AttackActive
    $script:AttackScan.Active = $active
    $script:AttackScan.Since = Get-AttackSince
    $script:AttackScan.Before = Get-AttackState

    if ($active -and -not $script:AttackWasActive) {
        # Just started, or the app started while Attack Mode was on.
        Read-AttackBaseline
        # Detections from before Attack Mode started go on the timeline too, once.
        $script:AttackDefSeen = @{}
        [void](Write-AttackDefenderFindings)
        if (-not $script:AttackLastQuick) { $script:AttackLastQuick = Get-Date }
        Request-AttackScan
        Request-AttackSettingsCheck
        Set-AttackUserAutoplay $true
    }
    if (-not $active -and $script:AttackWasActive) {
        Set-AttackUserAutoplay $false
        Write-AttackUserLog "The app saw Attack Mode end" "mode" $null $script:AttackLastSession
        $script:AttackKnownProcs = @{}; $script:AttackIsoWarned = $false
    }
    $script:AttackWasActive = $active
    if ($active) { $script:AttackLastSession = [string](Get-AttackState).Since }

    $r = $script:AttackScan.Result
    if ($r -and $r -ne $script:AttackLastSeen) {
        $script:AttackLastSeen = $r
        if ($active) { Test-AttackFindings $r }
        if ($script:AttackUi.Form -and -not $script:AttackUi.Form.IsDisposed) { Update-AttackWindow -Lists }
    }
    if ($script:Tick % 5 -eq 0 -and $script:AttackUi.Form -and -not $script:AttackUi.Form.IsDisposed) { Update-AttackWindow }
    $sr = $script:AttackScan.Settings
    if ($sr -and $sr -ne $script:AttackLastSettings) {
        $script:AttackLastSettings = $sr
        $script:AttackFindings = @(@($sr.Items) + @(Get-AttackAghFindings))
        if ($active) {
            $open = @(Get-AttackOpenFindings | Where-Object { -not $script:AttackFindingsSeen.ContainsKey($_.Key) })
            foreach ($x in $open) { $script:AttackFindingsSeen[$x.Key] = $true; Write-AttackUserLog "Setting differs from FierSec's own: $($x.Title)" "settings" @{ detail = $x.Detail; key = $x.Key } }
            if ($open.Count) { Notify "Liminary Attack Mode: $($open.Count) setting(s) differ from FierSec's own (DNS, proxy, hosts or firewall). Open Attack Mode > Settings check." }
        }
        if ($script:AttackUi.Form -and -not $script:AttackUi.Form.IsDisposed) { Fill-AttackSettings }
    }
    if (-not $active) { return }

    # Defender found something since the last look.
    if ($script:Tick % 10 -eq 0) {
        $new = Write-AttackDefenderFindings
        if ($new -gt 0) { Notify "Liminary Attack Mode: Defender found $new more threat(s). Open Windows Security to see them." }
    }
    # A quick scan every couple of hours, when nothing else is scanning.
    if ($script:AttackLastQuick -and ((Get-Date) - $script:AttackLastQuick).TotalHours -ge $AttackQuickScanHours -and
        -not ($script:ScanProc -and -not $script:ScanProc.HasExited)) {
        $script:AttackLastQuick = Get-Date
        Write-AttackUserLog "Started the regular quick scan" "defender"
        Start-DefenderJob "quick" -NoAsk
    }
}

function Read-AttackBaseline {
    $script:AttackBaseline = $null
    try {
        if (Test-Path $AttackBaselineFile) {
            $b = Get-Content $AttackBaselineFile -Raw | ConvertFrom-Json
            $since = Get-AttackSince
            if ($since -and $b.Since -and ([datetime]$b.Since) -eq $since) {
                $script:AttackBaseline = @{}
                foreach ($k in @($b.Keys)) { $script:AttackBaseline[[string]$k] = $true }
            }
        }
    } catch { }
}

function Save-AttackBaseline($startup) {
    $script:AttackBaseline = @{}
    foreach ($e in $startup) { $script:AttackBaseline[$e.Key] = $true }
    try {
        $since = Get-AttackSince
        @{ Since = $(if ($since) { $since.ToString("o") } else { "" }); Keys = @($script:AttackBaseline.Keys) } |
            ConvertTo-Json | Set-Content $AttackBaselineFile
    } catch { }
}

function Test-AttackFindings($r) {
    # The isolation was changed by something other than FierSec.
    $problems = @($r.Problems)
    if ($problems.Count -and -not $script:AttackIsoWarned) {
        $script:AttackIsoWarned = $true
        Notify "Liminary Attack Mode: something changed the isolation. Open Attack Mode and click Re-apply isolation, or unplug the network."
        Write-AttackUserLog "Something changed the isolation" "firewall" @{ problems = @($problems) }
        Add-ReportEvent "problem" "Something changed Attack Mode's isolation"
    } elseif (-not $problems.Count) { $script:AttackIsoWarned = $false }

    # Startup entries that appeared after Attack Mode started.
    if ($null -eq $script:AttackBaseline) {
        Save-AttackBaseline $r.Startup
    } else {
        $new = @($r.Startup | Where-Object { -not $script:AttackBaseline.ContainsKey($_.Key) })
        foreach ($e in $new) {
            $script:AttackBaseline[$e.Key] = $true
            $e.Flags = @(@($e.Flags) + "Added during Attack Mode")
            Write-AttackUserLog "New startup entry: $($e.Name)" "startup" @{ kind = $e.Kind; location = $e.Location; command = $e.Command; path = $e.Path; flags = @($e.Flags) }
        }
        if ($new.Count) {
            Notify "Liminary Attack Mode: $($new.Count) new program(s) set to start with Windows. Open Attack Mode > Startup to check."
            Save-AttackBaseline $r.Startup
        }
    }

    # Flagged programs we haven't reported yet.
    $fresh = @($r.Processes | Where-Object { @($_.Flags).Count -and $_.Path -and -not $script:AttackKnownProcs.ContainsKey($_.Path.ToLowerInvariant()) })
    foreach ($p in $fresh) {
        $script:AttackKnownProcs[$p.Path.ToLowerInvariant()] = $true
        Write-AttackUserLog "Flagged program: $($p.Exe) ($(@($p.Flags) -join ', '))" "process" @{ pid = $p.Pid; path = $p.Path; publisher = $p.Publisher; flags = @($p.Flags); sha256 = (Get-AttackFileHash $p.Path) }
    }
    $startedDuring = @($fresh | Where-Object { "Started during Attack Mode" -in @($_.Flags) })
    if ($startedDuring.Count) {
        Notify "Liminary Attack Mode: a suspicious program started: $($startedDuring[0].Exe). Open Attack Mode > Programs."
    }
}

# ---------- Settings check (malware may have changed them before Attack Mode) ----------
# AdGuard Home's own settings, through its API: upstream DNS servers that
# aren't FierSec's, and "allow" rules that let a domain past the blocklists.
function Get-AttackAghFindings {
    $out = @()
    try {
        $info = Invoke-Agh GET "dns_info"
        $up = @($info.upstream_dns | Where-Object { $_ -and -not "$_".StartsWith("#") })
        $odd = @($up | Where-Object { $_ -notin $AttackDefaultUpstream })
        if ($odd.Count) {
            $out += [pscustomobject]@{ Key = "agh-upstream|$($up -join '|')"; Title = "FierSec's DNS asks servers FierSec didn't set up"; Detail = ($odd -join ", "); Fix = "agh-upstream"; Name = "" }
        }
    } catch { }
    try {
        $fs = Invoke-Agh GET "filtering/status"
        $allow = @($fs.user_rules | Where-Object { "$_".Trim().StartsWith("@@") })
        if ($allow.Count) {
            $out += [pscustomobject]@{ Key = "agh-allow|$($allow -join '|')"; Title = "$($allow.Count) custom rule(s) let domains past the blocklists"; Detail = (($allow | Select-Object -First 4) -join "  "); Fix = "agh-allow"; Name = "" }
        }
    } catch { }
    return $out
}

function Read-AttackKeep {
    $k = @{}
    foreach ($x in @(Read-AttackFileList $AttackKeepFile)) { $k[[string]$x] = $true }
    return $k
}

# Findings you haven't said to keep.
function Get-AttackOpenFindings {
    $keep = Read-AttackKeep
    return @($script:AttackFindings | Where-Object { -not $keep.ContainsKey($_.Key) })
}

function Set-AttackKeep($finding) {
    $keep = Read-AttackKeep
    $keep[$finding.Key] = $true
    try { ConvertTo-Json @($keep.Keys) | Set-Content $AttackKeepFile } catch { }
    Write-AttackUserLog "Kept as is: $($finding.Title)" "settings" @{ detail = $finding.Detail }
    $script:AttackFindings = @($script:AttackFindings)   # refresh the list
}

function Repair-AttackSettingUi($x) {
    $ok = $false
    switch ($x.Fix) {
        "exit" {
            [void][System.Windows.Forms.MessageBox]::Show("This is fixed by itself when Attack Mode ends.", $AppName, "OK", "Information"); return
        }
        "proxy" {
            try {
                $key = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
                Set-ItemProperty $key -Name ProxyEnable -Value 0
                Remove-ItemProperty $key -Name AutoConfigURL -ErrorAction SilentlyContinue
                $ok = $true
            } catch { }
        }
        "agh-upstream" {
            try { Invoke-Agh POST "dns_config" @{ upstream_dns = $AttackDefaultUpstream; bootstrap_dns = $AttackDefaultBootstrap } | Out-Null; $ok = $true } catch { }
        }
        "agh-allow" {
            try {
                $fs = Invoke-Agh GET "filtering/status"
                $rules = @($fs.user_rules | Where-Object { -not "$_".Trim().StartsWith("@@") })
                Invoke-Agh POST "filtering/set_rules" @{ rules = $rules } | Out-Null
                $ok = $true
            } catch { }
        }
        default {
            $json = @{ Kind = $x.Fix; Name = $x.Name } | ConvertTo-Json -Compress
            $code = Invoke-Admin "attack-fix" "" @("-Data", [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json)))
            if ($code -eq -1) { return }
            $ok = $code -eq 0
        }
    }
    if ($ok) {
        Write-AttackUserLog "Put back to FierSec's own: $($x.Title)" "restore" @{ was = $x.Detail }
        Add-ReportEvent "attack" "Fixed: $($x.Title)"
    } else {
        [void][System.Windows.Forms.MessageBox]::Show("That didn't work. You can change it by hand in Windows Settings or the AdGuard Home panel.", $AppName, "OK", "Warning")
    }
    Request-AttackSettingsCheck
}

# Firewall rules flagged and not kept: left off when Attack Mode ends.
function Get-AttackKeepOffRules {
    return @(Get-AttackOpenFindings | Where-Object { $_.Fix -eq "firewall" -and $_.Name } | ForEach-Object { $_.Name })
}

# Puts Defender's detections on the timeline, each once, with the threat's
# name, the files involved and what Defender did. Returns how many were new.
$AttackDefStatus = @{ 0 = "unknown"; 1 = "detected"; 2 = "cleaned"; 3 = "quarantined"; 4 = "removed"; 5 = "allowed"; 6 = "blocked"
                      102 = "quarantine failed"; 103 = "removal failed"; 104 = "allow failed"; 105 = "abandoned"; 107 = "block failed" }
function Write-AttackDefenderFindings {
    if ($null -eq $script:AttackDefSeen) { $script:AttackDefSeen = @{} }
    try { $all = @(Get-MpThreatDetection -ErrorAction Stop) } catch { return 0 }
    $names = @{}
    try { foreach ($t in Get-MpThreat -ErrorAction Stop) { $names["$($t.ThreatID)"] = $t.ThreatName } } catch { }
    $since = Get-AttackSince
    $new = 0
    foreach ($d in $all) {
        $id = "$($d.DetectionID)"
        if (-not $id -or $script:AttackDefSeen.ContainsKey($id)) { continue }
        $script:AttackDefSeen[$id] = $true
        $name = $names["$($d.ThreatID)"]; if (-not $name) { $name = "threat $($d.ThreatID)" }
        $status = $AttackDefStatus[[int]$d.ThreatStatusID]; if (-not $status) { $status = "status $($d.ThreatStatusID)" }
        $before = $since -and $d.InitialDetectionTime -and $d.InitialDetectionTime -lt $since
        if ($before -and $d.InitialDetectionTime -lt $since.AddDays(-7)) { continue }   # old history: leave it out
        Write-AttackUserLog "Defender: $name ($status)$(if ($before) { ', found before Attack Mode' } else { '' })" "defender" @{
            threat = $name; threatId = "$($d.ThreatID)"; status = $status; detected = "$($d.InitialDetectionTime)"
            files = @($d.Resources | ForEach-Object { "$_" -replace '^\w+:_', '' }); process = "$($d.ProcessName)"; user = "$($d.DomainUser)"
        }
        if (-not $before) { $new++ }
    }
    return $new
}

# SHA-256 of a file, cached by path and change time (hashing is slow).
$script:AttackHashCache = @{}
function Get-AttackFileHash([string]$path) {
    if (-not $path -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { return "" }
    try {
        $key = "$($path.ToLowerInvariant())|$((Get-Item -LiteralPath $path).LastWriteTimeUtc.Ticks)"
        if (-not $script:AttackHashCache.ContainsKey($key)) { $script:AttackHashCache[$key] = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash }
        return $script:AttackHashCache[$key]
    } catch { return "" }
}

# For the status banner and tray: $null when Attack Mode is off.
function Get-AttackLook {
    if (-not (Test-AttackActive)) { return $null }
    $s = Get-AttackState
    $detail = if ($s.Phase -eq "starting") { "Starting, or a start didn't finish. Open Attack Mode to end it." }
              elseif (-not $s.Verified) { "Isolation may not be complete. Unplug the network to be sure." }
              else { "This PC is cut off from the network. Open Attack Mode to review." }
    return @{ Title = "Liminary Attack Mode"; Detail = $detail; Tip = "FierSec: LIMINARY ATTACK MODE"; Short = "Liminary Attack Mode is on" }
}

# ---------- Actions ----------
function Start-AttackModeUi {
    $r = [System.Windows.Forms.MessageBox]::Show(
        "Start Liminary Attack Mode?`n`n" +
        "  $([char]0x2022) This PC is cut off from the internet and your network. Only Defender's updates get through.`n" +
        "  $([char]0x2022) The VPN disconnects. Ransomware protection turns on.`n" +
        "  $([char]0x2022) Defender starts a full scan, and FierSec keeps checking what's running.`n`n" +
        "Save anything you're doing online first. Windows asks for permission once. You can end it at any time, and everything goes back as it was.",
        $AppName, "YesNo", "Warning")
    if ($r -ne "Yes") { return }
    $code = Invoke-Admin "attack-on" $script:Settings.Tunnel
    if ($code -eq -1) { return }
    switch ($code) {
        { $_ -in 0, 9 } {
            Add-ReportEvent "problem" "Started Liminary Attack Mode"
            Remove-Item $AttackBaselineFile -ErrorAction SilentlyContinue
            $script:AttackBaseline = $null
            $script:AttackLastQuick = Get-Date
            $script:VpnActionAt = Get-Date
            Start-DefenderJob "full" -NoAsk
            if ($code -eq 9) {
                [void][System.Windows.Forms.MessageBox]::Show("Attack Mode is on, but a test connection still got out. Another firewall or a policy may be in charge.`n`nTo be sure, unplug the network cable or turn on airplane mode now.", $AppName, "OK", "Warning")
            }
        }
        default {
            [void][System.Windows.Forms.MessageBox]::Show("Attack Mode couldn't start (code $code), so nothing was changed.`n`nTo cut the PC off by hand, unplug the network cable or turn on airplane mode.", $AppName, "OK", "Error")
        }
    }
    Refresh-All
    Update-AttackWindow
}

function Stop-AttackModeUi {
    $s = Get-AttackState
    $r = [System.Windows.Forms.MessageBox]::Show(
        "End Liminary Attack Mode?`n`nThe network, the VPN and your firewall go back to how they were. Only end it once Defender's scans come back clean, or after you've reset Windows.",
        $AppName, "YesNo", "Question")
    if ($r -ne "Yes") { return }
    $keep = "on"
    if ($s -and $s.CfaOn -and [int]$s.CfaBefore -in 0, 2) {
        $k = [System.Windows.Forms.MessageBox]::Show("Keep ransomware protection on? It was off before. It's a good idea to keep it, and you can allow any app it blocks in Windows Security.", $AppName, "YesNo", "Question")
        if ($k -ne "Yes") { $keep = "off" }
    }
    # Suspicious firewall rules you haven't kept stay off.
    $off = @(Get-AttackKeepOffRules)
    $extra = @("-Value", $keep)
    if ($off.Count) {
        $names = (@(Get-AttackOpenFindings | Where-Object { $_.Fix -eq "firewall" }) | Select-Object -First 6 | ForEach-Object { "  $([char]0x2022) $($_.Title)" }) -join "`n"
        $k = [System.Windows.Forms.MessageBox]::Show("These firewall rules looked suspicious, so they'll stay off:`n`n$names`n`nIf you recognise one, click Cancel and choose Keep in the Settings check tab.", $AppName, "OKCancel", "Information")
        if ($k -ne "OK") { return }
        $extra += @("-Data", [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json @($off) -Compress))))
    }
    $code = Invoke-Admin "attack-off" "" $extra
    if ($code -eq -1) { return }
    if ($code -in 0, 11) {
        Add-ReportEvent "fixed" "Ended Liminary Attack Mode"
        $script:VpnActionAt = Get-Date
        Notify "Liminary Attack Mode is off. The network is back." "Info"
    } else {
        [void][System.Windows.Forms.MessageBox]::Show("FierSec couldn't put everything back (code $code). Details are in $AttackAdminLog.`n`nIf you have no internet: Windows Security > Firewall & network protection > Restore firewalls to default.", $AppName, "OK", "Error")
    }
    Refresh-All
    Update-AttackWindow
}

function Repair-AttackModeUi {
    $code = Invoke-Admin "attack-reapply"
    if ($code -eq -1) { return }
    $msg = switch ($code) {
        0 { "Isolation is back in place, and a test connection was blocked." }
        9 { "Isolation was re-applied, but a test connection still got out. Unplug the network cable or turn on airplane mode." }
        default { "Couldn't re-apply the isolation (code $code). Unplug the network cable or turn on airplane mode." }
    }
    $script:AttackIsoWarned = $false
    [void][System.Windows.Forms.MessageBox]::Show($msg, $AppName, "OK", $(if ($code -eq 0) { "Information" } else { "Warning" }))
    Request-AttackScan
}

function Start-AttackOfflineScan {
    $r = [System.Windows.Forms.MessageBox]::Show(
        "Run Microsoft Defender Offline scan?`n`nYour PC RESTARTS in about a minute and scans before Windows loads, which finds malware that hides while Windows is running. It takes about 15 minutes, then Windows starts as normal.`n`nSave your work and close your apps first. Attack Mode stays on through the restart.",
        $AppName, "YesNo", "Warning")
    if ($r -ne "Yes") { return }
    $code = Invoke-Admin "attack-offline-scan"
    if ($code -eq -1) { return }
    if ($code -eq 0) { Add-ReportEvent "scan" "Defender Offline scan" }
    else { [void][System.Windows.Forms.MessageBox]::Show("Defender didn't start the offline scan (code $code). Try Windows Security > Virus & threat protection > Scan options > Microsoft Defender Offline scan.", $AppName, "OK", "Error") }
}

function Invoke-AttackShutdown {
    $r = [System.Windows.Forms.MessageBox]::Show(
        "Shut down this PC NOW?`n`nUse this if files are being encrypted or renamed right now. Apps close without saving.`n`nWhen you turn it back on, Attack Mode is still on. Then run the Offline scan before anything else.",
        $AppName, "YesNo", "Warning", "Button2")
    if ($r -ne "Yes") { return }
    Write-AttackUserLog "Emergency shutdown" "mode"
    Start-Process -FilePath (Join-Path $env:SystemRoot "System32\shutdown.exe") -ArgumentList "/s", "/f", "/t", "0" -WindowStyle Hidden
}

function Stop-AttackProgram($row) {
    $why = Get-AttackProtectedReason $row.Pid
    if ($why) {
        [void][System.Windows.Forms.MessageBox]::Show("FierSec won't stop $($row.Exe): $why.", $AppName, "OK", "Information"); return $false
    }
    $r = [System.Windows.Forms.MessageBox]::Show("Stop $($row.Exe) (process $($row.Pid))?`n`nAnything unsaved in it is lost. If it starts again, use Quarantine instead.", $AppName, "YesNo", "Question")
    if ($r -ne "Yes") { return $false }
    try {
        Stop-Process -Id $row.Pid -Force -ErrorAction Stop
        $code = 0
        Write-AttackUserLog "Stopped $($row.Exe) (process $($row.Pid))" "process" @{ pid = $row.Pid; path = $row.Path }
    } catch {
        # Not yours (an elevated or system process): ask Windows.
        $code = Invoke-Admin "attack-kill" "" @("-ProcessId", "$($row.Pid)")
        if ($code -eq -1) { return $false }
    }
    if ($code -eq 0) {
        Add-ReportEvent "attack" "Stopped $($row.Exe)"
        return $true
    }
    $msg = if ($code -eq 8) { "Windows, Defender or FierSec needs it, so it wasn't stopped." } else { "Windows didn't let FierSec stop it (code $code)." }
    [void][System.Windows.Forms.MessageBox]::Show($msg, $AppName, "OK", "Warning")
    return $false
}

function Invoke-AttackQuarantineUi([string]$path, [string]$name) {
    if (-not $path -or -not (Test-Path -LiteralPath $path)) { [void][System.Windows.Forms.MessageBox]::Show("FierSec can't find this program's file.", $AppName, "OK", "Information"); return $false }
    if (Test-AttackProtectedFile $path) {
        [void][System.Windows.Forms.MessageBox]::Show("$name is part of Windows, Defender or FierSec, so FierSec won't quarantine it. If Defender flags it, let Defender deal with it.", $AppName, "OK", "Information"); return $false
    }
    $r = [System.Windows.Forms.MessageBox]::Show(
        "Quarantine $($name)?`n`n$path`n`nFierSec stops it, blocks it from the network and moves the file to a locked folder where it can't run. You can restore it later from the Quarantine tab.",
        $AppName, "YesNo", "Warning")
    if ($r -ne "Yes") { return $false }
    $code = Invoke-Admin "attack-quarantine" "" @("-Program", "`"$path`"")
    if ($code -eq -1) { return $false }
    if ($code -eq 0) {
        Add-ReportEvent "attack" "Quarantined $([IO.Path]::GetFileName($path))"
        return $true
    }
    $msg = switch ($code) {
        8  { "Windows, Defender or FierSec needs this file, so it wasn't touched." }
        12 { "The file is in use, so it couldn't be moved. Stop the program first, or run the Offline scan." }
        default { "Couldn't quarantine it (code $code)." }
    }
    [void][System.Windows.Forms.MessageBox]::Show($msg, $AppName, "OK", "Warning")
    return $false
}

function Restore-AttackQuarantineUi($item, [bool]$delete) {
    $verb = if ($delete) { "Delete $([IO.Path]::GetFileName($item.Path)) for good? This can't be undone." } else { "Put $($item.Path) back? Only do this if you're sure it's safe." }
    $r = [System.Windows.Forms.MessageBox]::Show($verb, $AppName, "YesNo", "Question")
    if ($r -ne "Yes") { return }
    $code = Invoke-Admin $(if ($delete) { "attack-qdelete" } else { "attack-unquarantine" }) "" @("-Program", $item.Id)
    if ($code -eq -1) { return }
    if ($code -eq 13) { [void][System.Windows.Forms.MessageBox]::Show("There's already a file at $($item.Path).", $AppName, "OK", "Warning") }
    elseif ($code -ne 0) { [void][System.Windows.Forms.MessageBox]::Show("That didn't work (code $code).", $AppName, "OK", "Warning") }

}

# Your own startup entries are changed without a prompt; ones for all
# users need Windows' permission.
function Disable-AttackStartupUi($e) {
    $r = [System.Windows.Forms.MessageBox]::Show("Stop $($e.Name) from starting with Windows?`n`n$($e.Command)`n`nYou can turn it back on from this tab.", $AppName, "YesNo", "Question")
    if ($r -ne "Yes") { return }
    $ok = $false
    if ($e.Scope -eq "user") {
        try {
            $rec = [ordered]@{ Id = [guid]::NewGuid().ToString("N"); Kind = $e.Kind; Location = $e.Location; Name = $e.Name; Value = ""; At = (Get-Date).ToString("o"); Scope = "user" }
            if ($e.Kind -eq "run") {
                $rec.Value = [string](Get-Item -LiteralPath $e.Location).GetValue($e.Name, "", "DoNotExpandEnvironmentNames")
                Remove-ItemProperty -LiteralPath $e.Location -Name $e.Name -ErrorAction Stop
            } elseif ($e.Kind -eq "folder") {
                $backup = Join-Path $env:LOCALAPPDATA "FierSec\startup-backup"
                New-Item -ItemType Directory -Path $backup -Force | Out-Null
                Move-Item -LiteralPath $e.Location -Destination (Join-Path $backup "$($rec.Id).bak") -ErrorAction Stop
            }
            $list = @(Read-AttackFileList $AttackUserStartupOff) + [pscustomobject]$rec
            ConvertTo-Json -InputObject @($list) -Depth 4 | Set-Content $AttackUserStartupOff
            $ok = $true
        } catch {
            [void][System.Windows.Forms.MessageBox]::Show("Couldn't change it: $($_.Exception.Message)", $AppName, "OK", "Warning")
        }
    } else {
        $json = @{ Kind = $e.Kind; Location = $e.Location; Name = $e.Name } | ConvertTo-Json -Compress
        $code = Invoke-Admin "attack-startup-off" "" @("-Data", [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json)))
        if ($code -eq -1) { return }
        if ($code -eq 0) { $ok = $true }
        else {
            $msg = if ($code -eq 8) { "Windows or Defender needs this, so it wasn't changed." } else { "Windows didn't accept the change (code $code)." }
            [void][System.Windows.Forms.MessageBox]::Show($msg, $AppName, "OK", "Warning")
        }
    }
    if ($ok) {
        if ($e.Scope -eq "user") { Write-AttackUserLog "Turned off startup entry $($e.Name)" "startup" @{ kind = $e.Kind; location = $e.Location; command = $e.Command } }
        Add-ReportEvent "attack" "Stopped $($e.Name) starting with Windows"
    }
    Request-AttackScan
}

function Enable-AttackStartupUi($rec) {
    if ($rec.Scope -eq "user") {
        try {
            if ($rec.Kind -eq "run") {
                New-ItemProperty -LiteralPath $rec.Location -Name $rec.Name -Value $rec.Value -PropertyType ExpandString -Force -ErrorAction Stop | Out-Null
            } else {
                Move-Item -LiteralPath (Join-Path $env:LOCALAPPDATA "FierSec\startup-backup\$($rec.Id).bak") -Destination $rec.Location -ErrorAction Stop
            }
            $list = @(Read-AttackFileList $AttackUserStartupOff | Where-Object { $_.Id -ne $rec.Id })
            ConvertTo-Json @($list) -Depth 4 | Set-Content $AttackUserStartupOff
        } catch {
            [void][System.Windows.Forms.MessageBox]::Show("Couldn't turn it back on: $($_.Exception.Message)", $AppName, "OK", "Warning"); return
        }
    } else {
        $code = Invoke-Admin "attack-startup-on" "" @("-Program", $rec.Id)
        if ($code -eq -1) { return }
        if ($code -ne 0) { [void][System.Windows.Forms.MessageBox]::Show("That didn't work (code $code).", $AppName, "OK", "Warning"); return }
    }
    if ($rec.Scope -eq "user") { Write-AttackUserLog "Turned startup entry $($rec.Name) back on" "restore" @{ kind = $rec.Kind; location = $rec.Location } }
    Request-AttackScan
}

# Everything turned off, yours and all users', newest first.
function Get-AttackStartupOff {
    $all = @(Read-AttackFileList $AttackUserStartupOff) + @(Read-AttackFileList $AttackStartupOff | ForEach-Object { $_ | Add-Member NoteProperty Scope "all" -Force -PassThru })
    return @($all | Sort-Object { $_.At } -Descending)
}

# ---------- Weekly report ----------
Register-ReportSection {
    param($from, $to)
    $d = Get-ReportData
    $events = @($d.events | Where-Object { ($_.kind -eq "attack" -or $_.text -like "*Liminary Attack Mode*") -and [datetime]$_.at -ge $from -and [datetime]$_.at -le $to })
    if (-not $events.Count) { return $null }
    $rows = New-Object System.Collections.ArrayList
    foreach ($e in @($events | Select-Object -Last 10)) { [void]$rows.Add((New-ReportRow $e.text ([datetime]$e.at).ToString("ddd d MMM") "")) }
    $note = if (Test-AttackActive) { "Attack Mode is still on." } else { "" }
    return @{ Title = "Liminary Attack Mode"; Rows = $rows; Note = $note }
}
