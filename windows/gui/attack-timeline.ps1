<#
.SYNOPSIS
  The Liminary Attack Mode timeline: every firewall change, flagged
  program, startup change, Defender result and restore action, per Attack
  Mode session, with an export to an HTML report plus JSON and CSV.
  Dot-sourced by FierSec.ps1 after attack-ui.ps1.

  Two logs feed it (see Add-AttackEvent in attack-common.ps1):
    C:\Program Files\FierSec\AttackMode\events.jsonl
        what was done with Administrator rights. Only Administrators can
        change it.
    %LOCALAPPDATA%\FierSec\attack-events.jsonl
        what the app noticed and did as you.
  Each line carries the hash of the line before, so an edited or deleted
  line shows up as a broken chain. The timeline and the report say which
  log is intact.
#>

$AttackCatNames = [ordered]@{
    mode = "Attack Mode"; firewall = "Firewall"; process = "Program"; startup = "Startup"; quarantine = "Quarantine"
    settings = "Settings"; defender = "Defender"; restore = "Restore"; check = "Check"
}
$script:AttackTimeline = $null

# Both logs, merged in time order, with their chain checks.
function Get-AttackTimeline {
    $admin = Read-AttackEvents $AttackEventsAdmin
    $user = Read-AttackEvents $AttackEventsUser
    $all = @(@($admin.Events) + @($user.Events) | Sort-Object { try { [datetime]$_.at } catch { [datetime]::MinValue } })
    return @{ Events = $all; Admin = $admin; User = $user }
}

# Sessions, newest first: @{ Id; Label; Start; End }.
function Get-AttackSessions($timeline) {
    $list = @()
    $ids = @($timeline.Events | Where-Object { $_.session } | ForEach-Object { [string]$_.session } | Select-Object -Unique)
    foreach ($id in $ids) {
        $ev = @($timeline.Events | Where-Object { $_.session -eq $id })
        $start = [datetime]$ev[0].at
        try { $start = [datetime]$id } catch { }
        $endEv = @($ev | Where-Object { $_.cat -eq "mode" -and $_.text -like "Attack Mode ended*" } | Select-Object -Last 1)
        $end = if ($endEv.Count) { [datetime]$endEv[0].at } else { $null }
        $label = if ($end) { "$($start.ToString('g')) to $($end.ToString('t'))$(if ($end.Date -ne $start.Date) { ' ' + $end.ToString('d') })" }
                 elseif ((Get-AttackState) -and (Get-AttackState).Since -eq $id) { "$($start.ToString('g')), on now" }
                 else { "$($start.ToString('g')), didn't end cleanly" }
        $list += @{ Id = $id; Label = $label; Start = $start; End = $end }
    }
    $list = @($list | Sort-Object { $_.Start } -Descending)
    $list += @{ Id = ""; Label = "Outside Attack Mode"; Start = $null; End = $null }
    return $list
}

# A short "key: value" line for an event's details.
function Format-AttackData($data) {
    if ($null -eq $data) { return "" }
    $parts = foreach ($p in $data.PSObject.Properties) {
        $v = $p.Value
        if ($v -is [System.Array]) {
            if ($v.Count -gt 5) { $v = "$(@($v | Select-Object -First 5) -join ', ') (+$($v.Count - 5) more)" } else { $v = @($v) -join ", " }
        } elseif ($v -is [System.Management.Automation.PSCustomObject]) {
            $v = ($v | ConvertTo-Json -Compress -Depth 4)
        }
        if ("$v" -ne "") { "$($p.Name): $v" }
    }
    return @($parts) -join "; "
}

$script:AttackSessionList = @()
function Get-AttackSelectedSession {
    $i = $script:AttackUi.Sessions.SelectedIndex
    if ($i -ge 0 -and $i -lt $script:AttackSessionList.Count) { return $script:AttackSessionList[$i] }
    return $null
}

function Get-AttackSessionEvents($timeline, [string]$id) {
    return @($timeline.Events | Where-Object { [string]$_.session -eq $id })
}

function Fill-AttackTimeline([switch]$Reload) {
    $ui = $script:AttackUi
    if (-not $ui.Form -or $ui.Form.IsDisposed) { return }
    if ($Reload -or -not $script:AttackTimeline) {
        $script:AttackTimeline = Get-AttackTimeline
        $old = Get-AttackSelectedSession
        $keep = if ($old) { $old.Id } else { $null }
        $script:AttackSessionList = @(Get-AttackSessions $script:AttackTimeline)
        $ui.Sessions.BeginUpdate()
        $ui.Sessions.Items.Clear()
        foreach ($s in $script:AttackSessionList) { [void]$ui.Sessions.Items.Add($s.Label) }
        $ui.Sessions.EndUpdate()
        $pick = 0
        for ($i = 0; $i -lt $script:AttackSessionList.Count; $i++) { if ($null -ne $keep -and $script:AttackSessionList[$i].Id -eq $keep) { $pick = $i } }
        if ($ui.Sessions.Items.Count) { $ui.Sessions.SelectedIndex = $pick; return }   # its change event fills the list
    }
    $t = $script:AttackTimeline
    $sel = Get-AttackSelectedSession
    $events = if ($sel) { Get-AttackSessionEvents $t $sel.Id } else { @() }

    $ui.Timeline.BeginUpdate()
    $ui.Timeline.Items.Clear()
    foreach ($e in $events) {
        $when = "$($e.at)"
        try { $when = ([datetime]$e.at).ToString("g") } catch { }
        $item = New-Object System.Windows.Forms.ListViewItem $when
        $cat = $AttackCatNames[[string]$e.cat]; if (-not $cat) { $cat = "$($e.cat)" }
        [void]$item.SubItems.Add($cat)
        [void]$item.SubItems.Add("$($e.text)")
        [void]$item.SubItems.Add($(if ($e.source -eq "admin") { "Admin" } else { "App" }))
        [void]$item.SubItems.Add((Format-AttackData $e.data))
        if (-not $e.Ok) { $item.ForeColor = $Amber }
        elseif ($e.cat -in "process", "defender" -or $e.text -like "*changed*" -or $e.text -like "*fail*" -or $e.text -like "Couldn't*") { $item.ForeColor = $Red }
        $item.Tag = $e
        [void]$ui.Timeline.Items.Add($item)
    }
    $ui.Timeline.EndUpdate()
    $ui.Integrity.Text = "$($events.Count) event(s). " + (Get-AttackIntegrityText $t)
}

function Get-AttackIntegrityText($t) {
    $parts = foreach ($pair in @(@("Admin log", $t.Admin), @("App log", $t.User))) {
        $r = $pair[1]
        if ($r.Count -eq 0) { "$($pair[0]): empty" }
        elseif ($r.Broken) { "$($pair[0]): CHANGED OR DAMAGED from event $($r.Broken) on (shown in amber)" }
        else { "$($pair[0]): intact ($($r.Count) events)" }
    }
    return (@($parts) -join ".  ") + "."
}

# ---------- Export ----------

# Takes your user name, profile folder and PC name out of text and details.
function Protect-AttackValue($v) {
    if ($null -eq $v) { return $null }
    if ($v -is [string]) {
        $s = $v
        if ($env:USERPROFILE) { $s = [regex]::Replace($s, [regex]::Escape($env:USERPROFILE), "%USERPROFILE%", "IgnoreCase") }
        foreach ($pair in @(@($env:USERNAME, "<user>"), @($env:COMPUTERNAME, "<pc>"), @($env:USERDOMAIN, "<domain>"))) {
            if ($pair[0] -and $pair[0].Length -ge 2) { $s = [regex]::Replace($s, "(?<![A-Za-z0-9])$([regex]::Escape($pair[0]))(?![A-Za-z0-9])", $pair[1], "IgnoreCase") }
        }
        return $s
    }
    if ($v -is [System.Array]) { return ,@($v | ForEach-Object { Protect-AttackValue $_ }) }
    if ($v -is [System.Management.Automation.PSCustomObject]) {
        $o = [ordered]@{}
        foreach ($p in $v.PSObject.Properties) { $o[$p.Name] = Protect-AttackValue $p.Value }
        return [pscustomobject]$o
    }
    return $v
}

function ConvertTo-AttackExportEvent($e, [bool]$redact) {
    $o = [ordered]@{
        at = "$($e.at)"; session = "$($e.session)"; source = "$($e.source)"; category = "$($e.cat)"
        text = "$($e.text)"; data = $e.data; hash = "$($e.Hash)"; chainOk = [bool]$e.Ok
    }
    if ($redact) { $o.text = Protect-AttackValue $o.text; $o.data = Protect-AttackValue $o.data }
    return [pscustomobject]$o
}

function Export-AttackTimeline([string]$htmlPath, $session, [bool]$redact) {
    $t = Get-AttackTimeline
    $events = @(Get-AttackSessionEvents $t $session.Id | ForEach-Object { ConvertTo-AttackExportEvent $_ $redact })
    $base = [IO.Path]::Combine([IO.Path]::GetDirectoryName($htmlPath), [IO.Path]::GetFileNameWithoutExtension($htmlPath))
    $integrity = Get-AttackIntegrityText $t
    $utf8 = New-Object Text.UTF8Encoding $false

    # JSON: everything, for other tools.
    $doc = [ordered]@{
        app = $AppName; version = (Get-InstalledVersion); generated = (Get-Date).ToString("o")
        session = [ordered]@{ label = $session.Label; start = $(if ($session.Start) { $session.Start.ToString("o") } else { "" }); end = $(if ($session.End) { $session.End.ToString("o") } else { "" }) }
        redacted = $redact; integrity = $integrity
        note = "Hashes are those of the original log lines on the PC. A redacted copy won't re-hash to them."
        events = $events
    }
    [IO.File]::WriteAllText("$base.json", (ConvertTo-Json -InputObject $doc -Depth 8), $utf8)

    # CSV: one row per event, for a spreadsheet.
    $rows = $events | ForEach-Object {
        [pscustomobject]@{ Time = $_.at; Category = $AttackCatNames[$_.category]; Source = $_.source; Event = $_.text
                           Details = $(if ($null -ne $_.data) { ConvertTo-Json -InputObject $_.data -Compress -Depth 6 } else { "" }); Hash = $_.hash; ChainOk = $_.chainOk }
    }
    if ($rows) { $rows | Export-Csv -LiteralPath "$base.csv" -NoTypeInformation -Encoding UTF8 }
    else { [IO.File]::WriteAllText("$base.csv", "Time,Category,Source,Event,Details,Hash,ChainOk`r`n", $utf8) }

    # HTML: a readable report.
    $enc = { param($s) [Net.WebUtility]::HtmlEncode("$s") }
    $counts = foreach ($k in $AttackCatNames.Keys) {
        $n = @($events | Where-Object { $_.category -eq $k }).Count
        if ($n) { "<div class=tile><b>$n</b><span>$(& $enc $AttackCatNames[$k])</span></div>" }
    }
    $trs = foreach ($e in $events) {
        $when = "$($e.at)"
        try { $when = ([datetime]$e.at).ToString("yyyy-MM-dd HH:mm:ss") } catch { }
        $cls = "c-$($e.category)$(if (-not $e.chainOk) { ' broken' })"
        $details = Format-AttackData $e.data
        "<tr class='$cls'><td class=t>$(& $enc $when)</td><td><span class=tag>$(& $enc $AttackCatNames[$e.category])</span></td><td>$(& $enc $e.text)</td><td class=d>$(& $enc $details)</td><td class=h title='$(& $enc $e.hash)'>$(& $enc $e.hash.Substring(0, [Math]::Min(12, $e.hash.Length)))</td></tr>"
    }
    $html = @"
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Liminary Attack Mode timeline</title>
<style>
body{font:14px/1.45 "Segoe UI",system-ui,sans-serif;margin:32px;color:#111827;background:#f3f4f6}
h1{font-size:22px;margin:0 0 4px}.sub{color:#6b7280;margin:0 0 18px}
.card{background:#fff;border:1px solid #e5e7eb;border-radius:8px;padding:16px 20px;margin-bottom:16px}
.tiles{display:flex;flex-wrap:wrap;gap:10px}.tile{background:#f9fafb;border:1px solid #e5e7eb;border-radius:6px;padding:8px 14px;min-width:90px}
.tile b{display:block;font-size:20px}.tile span{color:#6b7280;font-size:12px}
table{border-collapse:collapse;width:100%;background:#fff}th,td{text-align:left;padding:7px 9px;border-bottom:1px solid #e5e7eb;vertical-align:top}
th{background:#f9fafb;font-weight:600}td.t{white-space:nowrap;color:#374151}td.d{color:#4b5563;font-size:12px;word-break:break-all}td.h{font:11px Consolas,monospace;color:#9ca3af}
.tag{display:inline-block;padding:1px 7px;border-radius:10px;font-size:12px;background:#e5e7eb}
.c-firewall .tag{background:#dbeafe}.c-process .tag,.c-defender .tag{background:#fee2e2}.c-restore .tag{background:#dcfce7}
.c-quarantine .tag{background:#fef3c7}.c-startup .tag{background:#ede9fe}.c-mode .tag{background:#111827;color:#fff}
tr.broken td{background:#fff7ed}.warn{color:#b45309}.note{color:#6b7280;font-size:12px}
</style></head><body>
<h1>Liminary Attack Mode timeline</h1>
<p class=sub>$(& $enc $AppName) $(& $enc (Get-InstalledVersion)) &middot; Session: $(& $enc $session.Label) &middot; Exported $(& $enc (Get-Date).ToString('g'))$(if ($redact) { ' &middot; user and PC names hidden' })</p>
<div class=card><div class=tiles><div class=tile><b>$($events.Count)</b><span>Events</span></div>$(@($counts) -join '')</div></div>
<div class=card><b>Integrity.</b> <span$(if ($integrity -match 'CHANGED') { ' class=warn' })>$(& $enc $integrity)</span>
<p class=note>Each log line carries a hash of the line before it, so an edited or deleted line breaks the chain from there on. This shows tampering but can't prevent it: malware with Administrator rights could rewrite a whole log. Hashes refer to the original lines on the PC$(if ($redact) { '; this copy has names hidden, so it won''t re-hash to them' }).</p></div>
<table><thead><tr><th>Time</th><th>Type</th><th>What happened</th><th>Details</th><th>Hash</th></tr></thead><tbody>
$(@($trs) -join "`n")
</tbody></table>
<p class=note>Liminary Attack Mode contains a threat and helps with cleanup. It can't promise the PC is clean.</p>
</body></html>
"@
    [IO.File]::WriteAllText($htmlPath, $html, $utf8)
    return @($htmlPath, "$base.json", "$base.csv")
}

function Export-AttackTimelineUi {
    $ui = $script:AttackUi
    $sel = Get-AttackSelectedSession
    if (-not $sel) { return }
    $dlg = New-Object System.Windows.Forms.SaveFileDialog
    $dlg.Title = "Export Attack Mode timeline"
    $dlg.Filter = "HTML report (also saves .json and .csv)|*.html"
    $stamp = if ($sel.Start) { $sel.Start.ToString("yyyy-MM-dd-HHmm") } else { "outside" }
    $dlg.FileName = "FierSec-AttackMode-$stamp.html"
    $dlg.InitialDirectory = [Environment]::GetFolderPath("MyDocuments")
    if ($dlg.ShowDialog() -ne "OK") { return }
    try {
        $files = Export-AttackTimeline $dlg.FileName $sel $ui.Redact.Checked
        $r = [System.Windows.Forms.MessageBox]::Show("Saved:`n`n$($files -join "`n")`n`nOpen the report now?", $AppName, "YesNo", "Information")
        if ($r -eq "Yes") { Start-Process $files[0] }
    } catch {
        [void][System.Windows.Forms.MessageBox]::Show("Couldn't export: $($_.Exception.Message)", $AppName, "OK", "Error")
    }
}
