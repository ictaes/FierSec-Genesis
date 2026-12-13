<#
  Blocklists in the FierSec tray app. Dot-sourced by FierSec.ps1 and uses
  its helpers (Invoke-Agh, Add-Card, Notify, the weekly report, ...).

  - The "Blocklists" window: when each list really last updated, how much
    the lists overlap, "Update now", and the optional OISD extras list.
  - Every 10 minutes: makes sure AdGuard Home refreshes lists at least
    every 12 hours, forces a refresh when a list is behind, and warns (at
    most once a day) when one still won't update.
  - A "Blocklists" section in the weekly report.

  The facts come from blocklists.ps1, which runs as SYSTEM and writes
  C:\Program Files\FierSec\Status\blocklists.json. This app can't read
  AdGuard Home's own files, and blocklists.ps1 doesn't know the panel
  password, so each does the half it can.
#>

$BlStatusFile   = Join-Path $env:ProgramFiles "FierSec\Status\blocklists.json"
$BlAppFile      = Join-Path $SettingsDir "blocklists.json"   # this app's own notes: last forced refresh, last alert
$BlUpdateHours  = 12   # same as $BlocklistUpdateHours in common.ps1
$BlRefreshHours = 6    # at most one automatic forced refresh this often
$BlAlertHours   = 24
$OisdName       = "OISD Big (extras only)"
$script:BlJob   = $null

function Get-BlocklistStatus {
    try { return Get-Content $BlStatusFile -Raw -ErrorAction Stop | ConvertFrom-Json } catch { return $null }
}

function Get-BlAppState {
    $s = [pscustomobject]@{ forcedAt = $null; alertedAt = $null; alerting = $false }
    if (Test-Path $BlAppFile) {
        try {
            $j = Get-Content $BlAppFile -Raw | ConvertFrom-Json
            foreach ($p in $j.PSObject.Properties) { $s | Add-Member NoteProperty $p.Name $p.Value -Force }
        } catch { }
    }
    return $s
}
function Save-BlAppState($s) {
    New-Item -ItemType Directory -Path $SettingsDir -Force | Out-Null
    $s | ConvertTo-Json | Set-Content $BlAppFile
}

# Asks the SYSTEM task to look again. Users may start it (not change it).
function Start-BlocklistCheck {
    try { Start-ScheduledTask -TaskPath "\FierSec\" -TaskName "Blocklists" -ErrorAction Stop; return $true } catch { }
    try { schtasks.exe /Run /TN "\FierSec\Blocklists" | Out-Null; return $LASTEXITCODE -eq 0 } catch { return $false }
}

# ---------- Forced refresh, in the background ----------
# AdGuard Home downloads every list before it answers, which can take a
# minute, so this runs off the window's thread.
function Start-BlocklistRefresh {
    if ($script:BlJob) { return $false }
    $pair = "$($script:Settings.User):$($script:Settings.Password)"
    $auth = "Basic " + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($pair))
    $ps = [powershell]::Create()
    [void]$ps.AddScript({
        param($url, $auth)
        $req = [Net.HttpWebRequest]::Create($url)
        $req.Method = "POST"; $req.Proxy = $null
        $req.Timeout = 300000; $req.ReadWriteTimeout = 300000
        $req.Headers["Authorization"] = $auth
        $req.ContentType = "application/json"
        $b = [Text.Encoding]::UTF8.GetBytes('{"whitelist":false}')
        $req.ContentLength = $b.Length
        $s = $req.GetRequestStream(); $s.Write($b, 0, $b.Length); $s.Close()
        $r = $req.GetResponse()
        try { return (New-Object IO.StreamReader($r.GetResponseStream())).ReadToEnd() } finally { $r.Close() }
    }).AddArgument("$($script:Settings.Panel)/control/filtering/refresh").AddArgument($auth)
    $script:BlJob = @{ PS = $ps; Handle = $ps.BeginInvoke(); Started = Get-Date }
    $st = Get-BlAppState; $st.forcedAt = (Get-Date).ToString("o"); Save-BlAppState $st
    return $true
}

# $null while it's still running; otherwise @{ Ok; Updated; Error }.
function Complete-BlocklistRefresh {
    $j = $script:BlJob
    if (-not $j -or -not $j.Handle.IsCompleted) { return $null }
    $res = @{ Ok = $false; Updated = 0; Error = "" }
    try {
        $out = @($j.PS.EndInvoke($j.Handle))
        if ($j.PS.HadErrors -and $j.PS.Streams.Error.Count) { throw $j.PS.Streams.Error[0].Exception }
        $res.Ok = $true
        try { $res.Updated = [int](("$($out[-1])" | ConvertFrom-Json).updated) } catch { }
    } catch {
        $res.Error = $_.Exception.Message
    } finally {
        $j.PS.Dispose()
        $script:BlJob = $null
    }
    [void](Start-BlocklistCheck)
    return $res
}

# ---------- Every 10 minutes ----------
function Invoke-BlocklistTick([int]$tick) {
    if ($script:BlJob) { [void](Complete-BlocklistRefresh) }
    if ($tick % 200 -ne 40) { return }
    if ($script:State.agh -ne "ok") { return }

    # Keep AdGuard Home refreshing lists at least every 12 hours, even if
    # the setting was changed in the panel.
    try {
        $f = Invoke-Agh GET "filtering/status"
        $ivl = [int]$f.interval
        if ($ivl -eq 0 -or $ivl -gt $BlUpdateHours) {
            Invoke-Agh POST "filtering/config" @{ enabled = [bool]$f.enabled; interval = $BlUpdateHours } | Out-Null
            Add-ReportEvent "fixed" "Blocklists set to update every $BlUpdateHours hours (were every $(if ($ivl) { "$ivl hours" } else { 'never' }))"
        }
    } catch { }

    $status = Get-BlocklistStatus
    if (-not $status) { return }
    $stale = @($status.lists | Where-Object { $_.stale })
    $app = Get-BlAppState
    if ($stale.Count) {
        $since = if ($app.forcedAt) { ((Get-Date) - [datetime]$app.forcedAt).TotalHours } else { 1e9 }
        if ($since -ge $BlRefreshHours) { [void](Start-BlocklistRefresh); $app = Get-BlAppState }
        $alerted = if ($app.alertedAt) { ((Get-Date) - [datetime]$app.alertedAt).TotalHours } else { 1e9 }
        if ($alerted -ge $BlAlertHours) {
            $names = ($stale | ForEach-Object { $_.name }) -join ", "
            Notify "Blocklists not updating: $names. FierSec keeps trying; click for details." "Warning" "blocklists"
            if (-not $app.alerting) { Add-ReportEvent "problem" "Blocklists stopped updating: $names" }
            $app.alertedAt = (Get-Date).ToString("o"); $app.alerting = $true
            Save-BlAppState $app
        }
    } elseif ($app.alerting) {
        Add-ReportEvent "fixed" "Blocklists are updating again"
        $app.alerting = $false; $app.alertedAt = $null
        Save-BlAppState $app
    }
}

# ---------- The Blocklists window ----------
function Get-OisdText($status) {
    $o = $status.oisd
    if ($o -and $o.total -and $o.kept) {
        $have = [long]$o.total - [long]$o.kept
        $pct = [int](100.0 * $have / [long]$o.total)
        return "OISD Big is another well known list ($(Format-Count $o.total) domains). $pct% of it ($(Format-Count $have)) is already in your lists, so FierSec keeps only the other $(Format-Count $o.kept) and nothing is loaded twice. It refreshes every 12 hours. HaGeZi advises against stacking big lists, so a few more sites may break; turn this off if one does."
    }
    return "OISD Big is another well known list (about 210k domains). About three quarters of it is already in your HaGeZi lists, so FierSec keeps only the rest (about 50k) and nothing is loaded twice. It refreshes every 12 hours. HaGeZi advises against stacking big lists, so a few more sites may break; turn this off if one does."
}

function Show-Blocklists {
    if ($script:InDialog) { return }
    $script:InDialog = $true
    $status = Get-BlocklistStatus
    $counts = @{}
    try { foreach ($f in @((Invoke-Agh GET "filtering/status").filters)) { $counts["$($f.url)"] = $f } } catch { }

    $dlg = New-Object System.Windows.Forms.Form
    $dlg.AutoScaleDimensions = New-Object System.Drawing.SizeF 96, 96
    $dlg.AutoScaleMode = "Dpi"
    $dlg.Text = "$AppName blocklists"
    $dlg.Icon = $Icons.unknown
    $dlg.Font = $font
    $dlg.BackColor = $C.Bg
    $dlg.ForeColor = $C.Text
    $dlg.FormBorderStyle = "FixedDialog"
    $dlg.MaximizeBox = $false; $dlg.MinimizeBox = $false
    $dlg.StartPosition = "CenterScreen"
    $dlg.ShowInTaskbar = $true
    $dlg.TopMost = $true
    Set-DarkTitleBar $dlg

    $dw = 460
    $lists = @()
    if ($status) { $lists = @($status.lists) }
    $h1 = 50 + [Math]::Max(1, $lists.Count) * 44 + 62
    $card = Add-Card $dlg 16 16 ($dw - 32) $h1
    [void](Add-Label $card 16 12 ($dw - 64) 22 "Blocklists" $fontHead $C.Text)
    $y = 42
    if (-not $status) {
        [void](Add-Label $card 16 $y ($dw - 64) 40 "FierSec hasn't checked the lists yet. It does that a minute after the PC starts and every 6 hours." $fontSmall $C.Muted)
        $y += 44
    }
    $entries = 0; $repeats = 0
    foreach ($l in $lists) {
        [void](Add-Label $card 16 $y ($dw - 200) 20 $l.name $font $C.Text)
        $when = if ($l.listDate) { "updated $(Format-Ago $l.listDate)" } elseif (-not $l.file) { "not downloaded yet" } else { "no date in list" }
        $v = Add-Label $card ($dw - 196) $y 148 20 $when $font $(if ($l.stale) { $Amber } else { $Green })
        $v.TextAlign = "TopRight"
        $bits = @()
        $n = if ($counts["$($l.url)"]) { [long]$counts["$($l.url)"].rules_count } elseif ($l.entries) { [long]$l.entries } else { 0 }
        if ($n) { $bits += "$(Format-Count $n) rules" }
        if ($l.entries -and $null -ne $l.overlap -and $l.name -ne $OisdName) {
            $entries += [long]$l.entries; $repeats += [long]$l.overlap
            if ([long]$l.overlap -gt 0) { $bits += "$([Math]::Round(100.0 * [long]$l.overlap / [long]$l.entries))% also in the lists above" }
        }
        if ($l.stale) { $bits += "not updating, FierSec keeps trying" }
        [void](Add-Label $card 16 ($y + 19) ($dw - 64) 18 ($bits -join "  ·  ") $fontSmall $C.Muted)
        $y += 44
    }
    $ivl = if ($status -and $status.interval) { [int]$status.interval } else { $BlUpdateHours }
    $foot = "AdGuard Home downloads every list again every $ivl hours. FierSec checks each list's own date, so a download that failed shows up here."
    if ($entries -gt 0) {
        $foot += " $([Math]::Round(100.0 * $repeats / $entries))% of the entries repeat across these lists; AdGuard Home indexes a repeated domain once, so they're left as they are."
    }
    $lblFoot = Add-Label $card 16 ($y + 2) ($dw - 64) 54 $foot $fontSmall $C.Muted
    $lblFoot.AutoEllipsis = $false

    # OISD extras
    $y2 = 16 + $h1 + 12
    $card2 = Add-Card $dlg 16 $y2 ($dw - 32) 136
    $chk = Add-Control $card2 "CheckBox" 16 12 ($dw - 64) 24 "Also use OISD Big, only what your lists miss"
    $chk.Font = $fontHead
    $wanted = $status -and $status.oisd -and $status.oisd.enabled
    $chk.Checked = [bool]$wanted
    $lblOisd = Add-Label $card2 16 40 ($dw - 64) 76 (Get-OisdText $status) $fontSmall $C.Muted
    $lblOisd.AutoEllipsis = $false
    if ($status -and $status.oisd -and $status.oisd.error) {
        $lblOisd.Text = "Last download failed ($($status.oisd.error)). The last good copy stays in use. " + $lblOisd.Text
    }

    $by = $y2 + 136 + 12
    $lblBusy = Add-Label $dlg 16 ($by + 8) ($dw - 260) 20 "" $fontSmall $C.Muted
    $btnNow = Add-Button $dlg ($dw - 16 - 220) $by 120 32 "Update now" $true
    $btnClose = Add-Button $dlg ($dw - 16 - 94) $by 94 32 "Close"
    $btnClose.DialogResult = "Cancel"
    $dlg.CancelButton = $btnClose
    $dlg.ClientSize = New-Object System.Drawing.Size $dw, ($by + 48)

    $script:BlDlg = @{ Proc = $null; Want = $null; Busy = $false }
    $poll = New-Object System.Windows.Forms.Timer
    $poll.Interval = 1000
    $poll.Add_Tick({
        $d = $script:BlDlg
        if ($script:BlJob) {
            $r = Complete-BlocklistRefresh
            if ($r) {
                $lblBusy.Text = if ($r.Ok) { "Done. $($r.Updated) list(s) had changes. Reopen this window in a minute to see new dates." } else { "AdGuard Home couldn't update: $($r.Error)" }
                $btnNow.Enabled = $true
            }
        }
        if ($d.Proc -and $d.Proc.HasExited) {
            $code = try { $d.Proc.ExitCode } catch { -1 }
            $d.Proc = $null
            $st = Get-BlocklistStatus
            $path = if ($st -and $st.oisd) { "$($st.oisd.path)" } else { "" }
            if ($d.Want) {
                if ($code -eq 0 -and $path) {
                    try {
                        Invoke-Agh POST "filtering/add_url" @{ name = $OisdName; url = $path; whitelist = $false } | Out-Null
                        $lblBusy.Text = "OISD extras on: $(Format-Count $st.oisd.kept) domains added."
                        $lblOisd.Text = Get-OisdText $st
                        Add-ReportEvent "fixed" "Added OISD Big (only the $(Format-Count $st.oisd.kept) domains your lists missed)"
                        [void](Start-BlocklistCheck)
                    } catch {
                        $lblBusy.Text = "The list was built, but AdGuard Home wouldn't add it: $($_.Exception.Message)"
                        $chk.Checked = $false
                    }
                } else {
                    $lblBusy.Text = "Couldn't download OISD Big. Try again later."
                    $chk.Checked = $false
                }
            } else {
                $lblBusy.Text = "OISD extras off."
            }
            $d.Busy = $false
            $chk.Enabled = $true
        }
    })
    $poll.Start()

    $btnNow.Add_Click({
        if (Start-BlocklistRefresh) {
            $btnNow.Enabled = $false
            $lblBusy.Text = "Downloading the lists again..."
        }
    })
    $chk.Add_CheckedChanged({
        $d = $script:BlDlg
        if ($d.Busy) { return }
        $want = $chk.Checked
        $st = Get-BlocklistStatus
        if (-not $want -and $st -and $st.oisd -and $st.oisd.path) {
            # Out of AdGuard Home first, so it never points at a missing file.
            try { Invoke-Agh POST "filtering/remove_url" @{ url = "$($st.oisd.path)"; whitelist = $false } | Out-Null } catch { }
        }
        $argList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", "`"$AdminHelper`"",
                     "-Action", "oisd-set", "-Value", $(if ($want) { "on" } else { "off" }))
        try {
            $d.Proc = Start-Process -FilePath "powershell.exe" -ArgumentList $argList -Verb RunAs -PassThru -WindowStyle Hidden
        } catch {
            # UAC prompt declined: put the box back without running this again.
            $d.Busy = $true; $chk.Checked = -not $want; $d.Busy = $false
            return
        }
        $d.Want = $want
        $d.Busy = $true
        $chk.Enabled = $false
        $lblBusy.Text = if ($want) { "Downloading OISD Big and removing repeats (about a minute)..." } else { "Turning OISD extras off..." }
    })

    [void]$dlg.ShowDialog()
    $poll.Stop(); $poll.Dispose()
    $dlg.Dispose()
    $script:InDialog = $false
}

# ---------- Weekly report ----------
Register-ReportSection {
    param($from, $to)
    $status = Get-BlocklistStatus
    if (-not $status) { return $null }
    $rows = New-Object System.Collections.ArrayList
    $hist = @($status.history | Where-Object { $_ -and [datetime]$_.at -ge $from -and [datetime]$_.at -le $to })
    foreach ($l in @($status.lists)) {
        $n = @($hist | Where-Object { $_.kind -eq "updated" -and $_.list -eq $l.name }).Count
        if ($l.stale) {
            $since = if ($l.listDate) { ([datetime]$l.listDate).ToString("ddd d MMM") } else { "a while" }
            [void]$rows.Add((New-ReportRow $l.name "not since $since" "warn"))
        } else {
            [void]$rows.Add((New-ReportRow $l.name "$n new version$(if ($n -ne 1) { "s" })" $(if ($n -gt 0) { "good" } else { "" })))
        }
    }
    foreach ($e in @($hist | Where-Object { $_.kind -eq "stale" } | Select-Object -Last 3)) {
        [void]$rows.Add((New-ReportRow "! $($e.list): $($e.text)" ([datetime]$e.at).ToString("ddd d MMM") "warn"))
    }
    $note = "FierSec checks each list's own date, so a failed download shows here. Counts start when the app first saw the list."
    if ($status.oisd -and $status.oisd.enabled -and $status.oisd.kept) {
        $note = "OISD Big adds $(Format-Count $status.oisd.kept) of its $(Format-Count $status.oisd.total) domains; the rest were already blocked. " + $note
    }
    return @{ Title = "Blocklists"; Rows = $rows; Note = $note }
}
