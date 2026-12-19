<#
.SYNOPSIS
  FierSec weekly report. Dot-sourced by FierSec.ps1, so it uses the app's
  helpers (Invoke-Agh, Add-Card, Notify, Format-Count and so on).

  Everything stays on this PC, in %LOCALAPPDATA%\FierSec\report:
    data.json        hourly blocking counts from AdGuard Home, time the VPN
                     was on and blocking was off, daily top blocked domains,
                     and a short log of things that happened (fixed,
                     problems, VPN connections). Kept for 35 days.
    weekly\*.json    each finished weekly report, last 12 kept.

  AdGuard Home only keeps 24 hours of stats here, so the app saves its
  hourly numbers every 10 minutes and adds them up for the week.

  For other parts of the app (security checkup, firewall and so on):
    Add-ReportEvent "fixed" "Turned on BitLocker"      # shows under "Fixed and alerts"
    Add-ReportEvent "problem" "Windows Update is off"
    Register-ReportSection { param($from, $to)          # adds a section of its own
        @{ Title = "Firewall"; Rows = @(@{ Text = "Apps blocked"; Value = "3"; Tone = "" }); Note = "" }
    }
  Tone is "good", "warn", "bad" or "" (plain).
#>

$ReportDir      = Join-Path $env:LOCALAPPDATA "FierSec\report"
$ReportStore    = Join-Path $ReportDir "data.json"
$ReportSavedDir = Join-Path $ReportDir "weekly"
$ReportKeepDays = 35
$ReportKeepWeeks = 12
$ReportEveryDays = 7

$script:ReportData     = $null
$script:ReportPending  = @{}     # hour -> seconds counted since the last save
$script:ReportLastTick = $null
$script:ReportSections = New-Object System.Collections.ArrayList
$script:ReportForm     = $null

# ---------- Storage ----------
function ConvertTo-ReportHash($o) {
    if ($null -eq $o) { return $null }
    if ($o -is [System.Collections.IDictionary]) { return $o }
    if ($o -is [System.Management.Automation.PSCustomObject]) {
        $h = @{}
        foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = ConvertTo-ReportHash $p.Value }
        return $h
    }
    if ($o -is [System.Collections.IEnumerable] -and $o -isnot [string]) {
        $list = New-Object System.Collections.ArrayList
        foreach ($x in $o) { [void]$list.Add((ConvertTo-ReportHash $x)) }
        return ,$list
    }
    return $o
}

function New-ReportList($items) {
    $list = New-Object System.Collections.ArrayList
    foreach ($x in @($items)) { if ($null -ne $x) { [void]$list.Add($x) } }
    return ,$list
}

function Get-ReportData {
    if ($script:ReportData) { return $script:ReportData }
    $d = $null
    if (Test-Path $ReportStore) {
        try { $d = ConvertTo-ReportHash (Get-Content $ReportStore -Raw | ConvertFrom-Json) } catch { $d = $null }
    }
    if (-not $d) { $d = @{} }
    if (-not ($d.hours -is [System.Collections.IDictionary])) { $d.hours = @{} }
    $d.tops   = New-ReportList $d.tops
    $d.events = New-ReportList $d.events
    $script:ReportData = $d
    return $d
}

function Save-ReportData {
    $d = Get-ReportData
    $cutHour = (Get-ReportHour (Get-Date)) - $ReportKeepDays * 24
    foreach ($k in @($d.hours.Keys)) { if ([long]$k -lt $cutHour) { $d.hours.Remove($k) } }
    $cut = (Get-Date).AddDays(-$ReportKeepDays)
    $d.tops   = New-ReportList (@($d.tops) | Where-Object { [datetime]$_.at -gt $cut })
    $d.events = New-ReportList (@($d.events) | Where-Object { [datetime]$_.at -gt $cut } | Select-Object -Last 500)
    try {
        New-Item -ItemType Directory -Path $ReportDir -Force | Out-Null
        $tmp = "$ReportStore.tmp"
        $d | ConvertTo-Json -Depth 6 -Compress | Set-Content $tmp -Encoding UTF8
        Move-Item $tmp $ReportStore -Force
    } catch { }
}

# Hours since 1970 (UTC), the same units AdGuard Home uses for its stats.
function Get-ReportHour([datetime]$t) {
    return [long][Math]::Floor(([DateTimeOffset]$t.ToUniversalTime()).ToUnixTimeSeconds() / 3600)
}

# ---------- Recording ----------
# kind: "fixed", "problem", "info", "vpn-connect", "vpn-drop", "nord-connect", "scan".
function Add-ReportEvent([string]$kind, [string]$text) {
    $d = Get-ReportData
    [void]$d.events.Add(@{ at = (Get-Date).ToString("o"); kind = $kind; text = $text })
    Save-ReportData
}

function Register-ReportSection([scriptblock]$block) { [void]$script:ReportSections.Add($block) }

# Called on every status check (every few seconds) with the app's state.
# Counts how long the app ran, the VPN (or NordVPN) was on, and blocking wasn't working.
function Update-ReportTime($st) {
    $now = Get-Date
    $last = $script:ReportLastTick
    $script:ReportLastTick = $now
    if (-not $last) { return }
    $dt = ($now - $last).TotalSeconds
    if ($dt -le 0 -or $dt -gt 30) { return }   # asleep or busy: don't guess
    $h = "$(Get-ReportHour $now)"
    if (-not $script:ReportPending.ContainsKey($h)) { $script:ReportPending[$h] = @{ seen = 0.0; vpn = 0.0; off = 0.0; nord = 0.0 } }
    $p = $script:ReportPending[$h]
    $p.seen += $dt
    if ($st.vpn -eq "on") { $p.vpn += $dt }
    if ($st.nord -eq "on") { $p.nord += $dt }   # NordVPN connected (nordvpn-ui.ps1)
    $working = $st.agh -eq "ok" -and $st.protection -and $st.dnsRouted -and $st.nordDnsOk -ne $false
    if ($st.agh -ne "auth" -and $st.agh -ne "unknown" -and -not $working) { $p.off += $dt }
}

function Save-ReportTime {
    $d = Get-ReportData
    foreach ($h in @($script:ReportPending.Keys)) {
        if (-not $d.hours.ContainsKey($h)) { $d.hours[$h] = @{} }
        $b = $d.hours[$h]
        foreach ($k in "seen", "vpn", "off", "nord") {
            $b[$k] = [double]$(if ($b[$k]) { $b[$k] } else { 0 }) + [double]$script:ReportPending[$h][$k]
        }
    }
    $script:ReportPending = @{}
    Save-ReportData
}

# Keeps AdGuard Home's hourly numbers. A past hour only ever grows, so keep
# the bigger of what we had and what we got.
function Add-ReportSample($s) {
    $d = Get-ReportData
    if ($s.time_units -ne "hours") { $script:ReportDaysStats = $s; return }
    $q = @($s.dns_queries); $n = $q.Count
    if ($n -eq 0) { return }
    $nowHour = Get-ReportHour (Get-Date)
    $series = @{ q = $q; b = @($s.blocked_filtering); s = @($s.replaced_safebrowsing); p = @($s.replaced_parental) }
    for ($i = 0; $i -lt $n; $i++) {
        $h = "$($nowHour - ($n - 1 - $i))"
        if (-not $d.hours.ContainsKey($h)) { $d.hours[$h] = @{} }
        $b = $d.hours[$h]
        foreach ($k in $series.Keys) {
            if ($i -lt $series[$k].Count) {
                $v = [long]$series[$k][$i]
                if (-not $b.ContainsKey($k) -or [long]$b[$k] -lt $v) { $b[$k] = $v }
            }
        }
    }
    # Most blocked: AdGuard Home only gives totals for its last 24 hours, so
    # keep one list a day and add them up.
    $newest = @($d.tops) | Sort-Object { [datetime]$_.at } | Select-Object -Last 1
    if (-not $newest -or ((Get-Date) - [datetime]$newest.at).TotalHours -ge 24) {
        $dom = @{}
        foreach ($entry in @($s.top_blocked_domains)) {
            foreach ($p in $entry.PSObject.Properties) { $dom[$p.Name] = [long]$p.Value }
        }
        [void]$d.tops.Add(@{ at = (Get-Date).ToString("o"); domains = $dom })
    }
}

# ---------- Building a report ----------
function Format-Duration([double]$sec) {
    if ($sec -lt 60) { return "under a minute" }
    $t = [TimeSpan]::FromSeconds($sec)
    if ($t.TotalHours -lt 1) { return "$([int][Math]::Round($t.TotalMinutes)) min" }
    $hrs = [int][Math]::Floor($t.TotalHours)
    if ($t.Minutes -eq 0) { return "$hrs h" }
    return "$hrs h $($t.Minutes) min"
}

function New-ReportRow([string]$text, $value = "", [string]$tone = "") {
    return @{ Text = $text; Value = "$value"; Tone = $tone }
}

function Get-ReportBlocking($d, [datetime]$from, [datetime]$to) {
    $h0 = Get-ReportHour $from; $h1 = Get-ReportHour $to
    $q = 0L; $b = 0L; $s = 0L; $p = 0L; $off = 0.0; $hoursWithData = 0
    foreach ($k in $d.hours.Keys) {
        $h = [long]$k
        if ($h -lt $h0 -or $h -gt $h1) { continue }
        $v = $d.hours[$k]
        if ($v.ContainsKey("q")) {
            $q += [long]$v.q; $b += [long]$v.b; $s += [long]$v.s; $p += [long]$v.p
            $hoursWithData++
        }
        if ($v.off) { $off += [double]$v.off }
    }
    $daysCovered = [int][Math]::Min($ReportEveryDays, [Math]::Ceiling($hoursWithData / 24.0))

    # Stats kept in days (someone changed it in the panel): use the last 7 directly.
    $ds = $script:ReportDaysStats
    if ($daysCovered -eq 0 -and $ds) {
        $last = { param($a) $a = @($a); if ($a.Count -eq 0) { return 0L }; $sum = 0L; foreach ($x in ($a | Select-Object -Last $ReportEveryDays)) { $sum += [long]$x }; return $sum }
        $q = & $last $ds.dns_queries; $b = & $last $ds.blocked_filtering
        $s = & $last $ds.replaced_safebrowsing; $p = & $last $ds.replaced_parental
        $daysCovered = [Math]::Min($ReportEveryDays, @($ds.dns_queries).Count)
    }

    $blocked = $b + $s + $p
    $rows = New-Object System.Collections.ArrayList
    if ($q -eq 0) {
        [void]$rows.Add((New-ReportRow "No blocking stats for this week yet."))
    } else {
        $pct = 100.0 * $blocked / $q
        [void]$rows.Add((New-ReportRow "Blocked" ("{0}  ({1:0.#}%)" -f (Format-Count $blocked), $pct) "good"))
        [void]$rows.Add((New-ReportRow "Ads and trackers" (Format-Count $b)))
        [void]$rows.Add((New-ReportRow "Malware and phishing sites" (Format-Count $s) $(if ($s -gt 0) { "bad" } else { "" })))
        if ($p -gt 0) { [void]$rows.Add((New-ReportRow "Adult sites" (Format-Count $p))) }
        [void]$rows.Add((New-ReportRow "Lookups checked" (Format-Count $q)))
    }
    if ($off -ge 60) { [void]$rows.Add((New-ReportRow "Blocking off, paused or on normal DNS" (Format-Duration $off) $(if ($off -ge 3600) { "warn" } else { "" }))) }

    # Most blocked, added up from the daily lists.
    $dom = @{}
    foreach ($t in @($d.tops)) {
        $at = [datetime]$t.at
        if ($at -lt $from -or $at -gt $to) { continue }
        foreach ($k in $t.domains.Keys) { $dom[$k] = [long]$(if ($dom[$k]) { $dom[$k] } else { 0 }) + [long]$t.domains[$k] }
    }
    if ($dom.Count -eq 0 -and $ds) {
        foreach ($entry in @($ds.top_blocked_domains)) { foreach ($pp in $entry.PSObject.Properties) { $dom[$pp.Name] = [long]$pp.Value } }
    }
    $top = @($dom.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 5)
    if ($top.Count -gt 0) {
        [void]$rows.Add((New-ReportRow "Most blocked" "" "head"))
        foreach ($e in $top) { [void]$rows.Add((New-ReportRow $e.Key (Format-Count $e.Value) "muted")) }
    }

    $note = ""
    if ($q -gt 0 -and $daysCovered -lt $ReportEveryDays) {
        $note = "Based on $daysCovered of $ReportEveryDays days. FierSec keeps these numbers while the app runs, so days the PC was off or the app was closed are missing."
    }
    return @{ Section = @{ Title = "Ad and malware blocking"; Rows = $rows; Note = $note }; Blocked = $blocked; Threats = $s; Off = $off }
}

function Get-ReportDefender($d, [datetime]$from, [datetime]$to) {
    $rows = New-Object System.Collections.ArrayList
    $found = 0; $open = 0; $note = ""
    try {
        $names = @{}
        foreach ($t in @(Get-MpThreat -ErrorAction Stop)) { $names["$($t.ThreatID)"] = $t.ThreatName }
        $det = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -ge $from -and $_.InitialDetectionTime -le $to } |
            Sort-Object InitialDetectionTime -Descending)
        $found = $det.Count
        foreach ($x in $det) { if (-not $x.ActionSuccess) { $open++ } }
        [void]$rows.Add((New-ReportRow "Threats found" $found $(if ($open -gt 0) { "bad" } elseif ($found -gt 0) { "warn" } else { "good" })))
        foreach ($x in ($det | Select-Object -First 5)) {
            $n = $names["$($x.ThreatID)"]; if (-not $n) { $n = "Threat $($x.ThreatID)" }
            [void]$rows.Add((New-ReportRow $n $(if ($x.ActionSuccess) { "dealt with" } else { "needs you" }) $(if ($x.ActionSuccess) { "muted" } else { "bad" })))
        }
        if ($open -gt 0) { $note = "Open Windows Security > Protection history to deal with what's left." }
    } catch {
        [void]$rows.Add((New-ReportRow "Threats found" "unknown" "muted"))
    }

    # Scans: Defender's own log if Windows lets us read it, else what FierSec saw.
    $scans = $null
    try {
        $scans = @(Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-Windows Defender/Operational"; Id = 1001; StartTime = $from; EndTime = $to } -ErrorAction Stop).Count
    } catch {
        if ($_.FullyQualifiedErrorId -match "NoMatchingEventsFound") { $scans = 0 }
    }
    if ($null -eq $scans) { $scans = @($d.events | Where-Object { $_.kind -eq "scan" -and [datetime]$_.at -ge $from -and [datetime]$_.at -le $to }).Count }
    [void]$rows.Add((New-ReportRow "Scans finished" $scans $(if ($scans -eq 0) { "warn" } else { "" })))

    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        $full = $mp.FullScanEndTime
        [void]$rows.Add((New-ReportRow "Last full scan" (Format-Ago $full) "muted"))
        $age = (Get-Date) - [datetime]$mp.AntivirusSignatureLastUpdated
        [void]$rows.Add((New-ReportRow "Virus definitions updated" (Format-Ago $mp.AntivirusSignatureLastUpdated) $(if ($age.TotalDays -gt 3) { "warn" } else { "muted" })))
        $rtp = $mp.AMServiceEnabled -and $mp.AntivirusEnabled -and $mp.RealTimeProtectionEnabled
        [void]$rows.Add((New-ReportRow "Real-time protection now" $(if ($rtp) { "on" } else { "OFF" }) $(if ($rtp) { "good" } else { "bad" })))
    } catch { }
    return @{ Section = @{ Title = "Microsoft Defender"; Rows = $rows; Note = $note }; Found = $found; Open = $open }
}

function Get-ReportVpn($d, [datetime]$from, [datetime]$to) {
    $h0 = Get-ReportHour $from; $h1 = Get-ReportHour $to
    $seen = 0.0; $vpn = 0.0
    foreach ($k in $d.hours.Keys) {
        $h = [long]$k
        if ($h -lt $h0 -or $h -gt $h1) { continue }
        if ($d.hours[$k].seen) { $seen += [double]$d.hours[$k].seen }
        if ($d.hours[$k].vpn)  { $vpn  += [double]$d.hours[$k].vpn }
    }
    $inWeek = @($d.events | Where-Object { [datetime]$_.at -ge $from -and [datetime]$_.at -le $to })
    $connects = @($inWeek | Where-Object { $_.kind -eq "vpn-connect" }).Count
    $drops = @($inWeek | Where-Object { $_.kind -eq "vpn-drop" }).Count
    $rows = New-Object System.Collections.ArrayList
    if ($vpn -lt 60 -and $connects -eq 0) {
        [void]$rows.Add((New-ReportRow "The VPN wasn't used this week." "" "muted"))
    } else {
        $share = if ($seen -gt 0) { "  ({0:0}% of the time)" -f (100.0 * $vpn / $seen) } else { "" }
        [void]$rows.Add((New-ReportRow "Connected for" "$(Format-Duration $vpn)$share" "good"))
        [void]$rows.Add((New-ReportRow "Times connected" $connects))
        [void]$rows.Add((New-ReportRow "Dropped without you asking" $drops $(if ($drops -gt 0) { "warn" } else { "" })))
    }
    return @{ Section = @{ Title = "VPN"; Rows = $rows; Note = "" }; Seconds = $vpn }
}

function Get-ReportEvents($d, [datetime]$from, [datetime]$to) {
    $list = @($d.events | Where-Object { $_.kind -in "fixed", "problem" -and [datetime]$_.at -ge $from -and [datetime]$_.at -le $to } |
        Sort-Object { [datetime]$_.at } -Descending)
    $rows = New-Object System.Collections.ArrayList
    if ($list.Count -eq 0) {
        [void]$rows.Add((New-ReportRow "Nothing needed fixing." "" "muted"))
    }
    foreach ($e in ($list | Select-Object -First 10)) {
        $mark = if ($e.kind -eq "fixed") { [char]0x2713 } else { "!" }
        [void]$rows.Add((New-ReportRow "$mark  $($e.text)" ([datetime]$e.at).ToString("ddd d MMM") $(if ($e.kind -eq "fixed") { "good" } else { "warn" })))
    }
    $note = if ($list.Count -gt 10) { "And $($list.Count - 10) more." } else { "" }
    return @{ Section = @{ Title = "Fixed and alerts"; Rows = $rows; Note = $note }; Fixed = @($list | Where-Object { $_.kind -eq "fixed" }).Count; Problems = @($list | Where-Object { $_.kind -eq "problem" }).Count }
}

function New-WeeklyReport([datetime]$to = (Get-Date)) {
    Save-ReportTime
    $from = $to.AddDays(-$ReportEveryDays)
    $d = Get-ReportData
    $blk = Get-ReportBlocking $d $from $to
    $def = Get-ReportDefender $d $from $to
    $vpn = Get-ReportVpn $d $from $to
    $evt = Get-ReportEvents $d $from $to
    $sections = New-Object System.Collections.ArrayList
    foreach ($x in $blk, $def, $vpn) { [void]$sections.Add($x.Section) }
    foreach ($block in $script:ReportSections) {
        try { $extra = & $block $from $to; if ($extra) { [void]$sections.Add($extra) } } catch { }
    }
    [void]$sections.Add($evt.Section)

    $parts = @()
    if ($blk.Blocked -gt 0) { $parts += "blocked $(Format-Count $blk.Blocked) ads, trackers and dangerous sites" }
    if ($def.Open -gt 0) { $parts += "Defender found $($def.Found) threat(s), and $($def.Open) still need you" }
    elseif ($def.Found -gt 0) { $parts += "Defender found and dealt with $($def.Found) threat(s)" }
    else { $parts += "Defender found no threats" }
    $summary = "This week FierSec " + ($parts -join ", and ") + "."
    if ($blk.Blocked -eq 0) { $summary = $summary -replace "^This week FierSec ", "This week " }
    if ($evt.Problems -gt 0) { $summary += " $($evt.Problems) thing(s) went wrong; see below." }

    return @{
        Title    = "{0:d MMM} to {1:d MMM yyyy}" -f $from, $to
        From     = $from.ToString("o"); To = $to.ToString("o")
        Summary  = $summary
        Short    = "Blocked $(Format-Count $blk.Blocked)  $([char]0x00B7)  threats $($def.Found)  $([char]0x00B7)  VPN $(Format-Duration $vpn.Seconds)"
        Bad      = ($def.Open -gt 0 -or $evt.Problems -gt 0)
        Sections = $sections
    }
}

function Save-WeeklyReport($r) {
    try {
        New-Item -ItemType Directory -Path $ReportSavedDir -Force | Out-Null
        $name = ([datetime]$r.To).ToString("yyyy-MM-dd") + ".json"
        $r | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $ReportSavedDir $name) -Encoding UTF8
        Get-ChildItem $ReportSavedDir -Filter *.json | Sort-Object Name -Descending |
            Select-Object -Skip $ReportKeepWeeks | Remove-Item -Force -ErrorAction SilentlyContinue
    } catch { }
}

function Get-SavedReports {
    if (-not (Test-Path $ReportSavedDir)) { return @() }
    return @(Get-ChildItem $ReportSavedDir -Filter *.json | Sort-Object Name -Descending)
}

# ---------- Timer: save numbers, and make the report once a week ----------
function Invoke-ReportTick([int]$tick) {
    # About every 10 minutes (and 15 seconds after start).
    if ($tick % 200 -ne 5) { return }
    if ($script:State.agh -eq "ok") {
        try { Add-ReportSample (Invoke-Agh GET "stats") } catch { }
    }
    Save-ReportTime
    $d = Get-ReportData
    if (-not $d.lastReportAt) {
        # First run: the first report comes a week from now, once there's data.
        $d.lastReportAt = (Get-Date).ToString("o"); Save-ReportData; return
    }
    if (((Get-Date) - [datetime]$d.lastReportAt).TotalDays -lt $ReportEveryDays) { return }
    $r = New-WeeklyReport
    Save-WeeklyReport $r
    $d.lastReportAt = (Get-Date).ToString("o"); Save-ReportData
    Notify "Your weekly report is ready. $($r.Short). Click to see it." $(if ($r.Bad) { "Warning" } else { "Info" }) "report"
}

# Notes an update to FierSec itself, once, after it happens.
function Initialize-Report($version) {
    $d = Get-ReportData
    if ($version) {
        if ($d.lastVersion -and $d.lastVersion -ne "$version") { [void]$d.events.Add(@{ at = (Get-Date).ToString("o"); kind = "fixed"; text = "Updated FierSec to $version" }) }
        $d.lastVersion = "$version"
        Save-ReportData
    }
}

# ---------- Window ----------
function Show-ReportContent($panel, $r) {
    $panel.SuspendLayout()
    foreach ($c in @($panel.Controls)) { $c.Dispose() }
    $panel.Controls.Clear()
    $w = $panel.ClientSize.Width - [System.Windows.Forms.SystemInformation]::VerticalScrollBarWidth - 4
    $y = 0
    $sum = Add-Label $panel 0 $y $w 40 $r.Summary $font $C.Text
    $sum.AutoEllipsis = $false
    $sum.MaximumSize = New-Object System.Drawing.Size $w, 0
    $sum.AutoSize = $true
    $y += $sum.PreferredHeight + 12
    $toneColor = @{ good = $Green; bad = $Red; warn = $Amber; muted = $C.Muted; head = $C.Text; "" = $C.Text }
    foreach ($sec in @($r.Sections)) {
        $rows = @($sec.Rows)
        $h = 14 + 26 + $rows.Count * 21 + 8
        if ($sec.Note) { $h += 36 }
        $card = Add-Card $panel 0 $y $w $h
        [void](Add-Label $card 16 12 ($w - 32) 22 $sec.Title $fontHead $C.Text)
        $ry = 40
        foreach ($row in $rows) {
            $tone = "$($row.Tone)"
            $tFont = if ($tone -eq "head") { $fontHead } else { $font }
            if ($tone -eq "head") { $ry += 4 }
            $indent = if ($tone -eq "muted" -and $row.Value) { 28 } else { 16 }
            $tColor = if ($tone -eq "muted" -and -not $row.Value) { $C.Muted } else { $C.Text }
            [void](Add-Label $card $indent $ry ($w - 130 - $indent) 20 $row.Text $tFont $tColor)
            if ($row.Value) {
                $v = Add-Label $card ($w - 130) $ry 114 20 $row.Value $font $toneColor[$tone]
                $v.TextAlign = "TopRight"
            }
            $ry += 21
        }
        if ($sec.Note) {
            $n = Add-Label $card 16 ($ry + 4) ($w - 32) 32 $sec.Note $fontSmall $C.Muted
            $n.AutoEllipsis = $false
        }
        $y += $h + 10
    }
    $panel.ResumeLayout()
    $panel.AutoScrollPosition = New-Object System.Drawing.Point 0, 0
}

# -Latest opens the newest saved report; otherwise the last 7 days, live.
function Show-ReportWindow([switch]$Latest) {
    if ($script:ReportForm -and -not $script:ReportForm.IsDisposed) {
        if (-not $Latest) { $script:ReportForm.WindowState = "Normal"; $script:ReportForm.Activate(); return }
        $script:ReportForm.Close()   # reopen so the new report is in the list
    }
    $rw = 460
    $f = New-Object System.Windows.Forms.Form
    $f.AutoScaleDimensions = New-Object System.Drawing.SizeF 96, 96
    $f.AutoScaleMode = "Dpi"
    $f.Text = "$AppName weekly report"
    $f.Icon = $Icons.on
    $f.Font = $font
    $f.BackColor = $C.Bg; $f.ForeColor = $C.Text
    $f.FormBorderStyle = "FixedSingle"; $f.MaximizeBox = $false
    $f.StartPosition = "CenterScreen"
    $area = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
    $fh = [Math]::Min(680, $area.Height - 40)
    $f.ClientSize = New-Object System.Drawing.Size $rw, $fh
    Set-DarkTitleBar $f

    $title = Add-Label $f 16 14 ($rw - 32) 30 "Your week" $fontTitle $C.Text
    $pick = Add-Control $f "ComboBox" 16 50 ($rw - 32) 24
    $pick.DropDownStyle = "DropDownList"
    $pick.FlatStyle = "Flat"
    $pick.BackColor = $C.Card; $pick.ForeColor = $C.Text
    [void]$pick.Items.Add("Last 7 days, up to now")
    $files = Get-SavedReports
    foreach ($file in $files) { [void]$pick.Items.Add("Week to " + ([datetime]::ParseExact($file.BaseName, "yyyy-MM-dd", $null)).ToString("ddd d MMM yyyy")) }

    $body = Add-Control $f "Panel" 16 84 ($rw - 32) ($fh - 84 - 56)
    $body.AutoScroll = $true
    $body.BackColor = $C.Bg

    $close = Add-Button $f ($rw - 16 - 94) ($fh - 44) 94 32 "Close" $true
    $close.Add_Click({ $script:ReportForm.Close() })
    $f.CancelButton = $close

    $pick.Tag = @{ Files = $files; Body = $body; Title = $title }
    $pick.Add_SelectedIndexChanged({
        param($s, $e)
        $t = $s.Tag
        $s.Parent.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
        try {
            if ($s.SelectedIndex -le 0) { $r = New-WeeklyReport }
            else { $r = ConvertTo-ReportHash (Get-Content $t.Files[$s.SelectedIndex - 1].FullName -Raw | ConvertFrom-Json) }
            $t.Title.Text = $r.Title
            Show-ReportContent $t.Body $r
        } catch {
            $t.Title.Text = "Couldn't show this report"
        } finally { $s.Parent.Cursor = [System.Windows.Forms.Cursors]::Default }
    })
    $script:ReportForm = $f
    $script:ReportPick = $pick
    $f.Add_FormClosed({ $script:ReportForm = $null })
    $f.Show()
    $pick.SelectedIndex = $(if ($Latest -and $files.Count -gt 0) { 1 } else { 0 })
    $f.Activate()
}
