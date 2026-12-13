<#
.SYNOPSIS
  Window parts for the security checkup: the small card in the main window
  and the full checkup window with "Fix" buttons. Dot-sourced by FierSec.ps1
  after checkup.ps1; uses the app's building blocks (Add-Card, Add-Label,
  Add-Button, Notify, colours in $C).
#>

$CheckupFixer   = Join-Path $PSScriptRoot "checkup-fix.ps1"
$CheckupHistory = Join-Path $env:APPDATA "FierSec\checkup.json"
$script:CheckupResult = $null
$script:CheckupUi = @{}

function Get-CheckupColor([int]$score) {
    if ($score -ge 75) { return $Green }
    if ($score -ge 50) { return $Amber }
    return $Red
}

# Round score badge: a ring filled to the score, with the number inside.
function Add-CheckupRing($parent, [int]$x, [int]$y, [int]$size, $numFont) {
    $ring = Add-Control $parent "Panel" $x $y $size $size
    $ring.BackColor = $parent.BackColor
    $ring.Tag = $null
    $ring.Add_Paint({
        param($s, $e)
        $g = $e.Graphics
        $g.SmoothingMode = "AntiAlias"
        $g.TextRenderingHint = "ClearTypeGridFit"
        $thick = [float][Math]::Max(4, $s.Width / 10)
        $rect = New-Object System.Drawing.RectangleF ($thick / 2), ($thick / 2), ($s.Width - $thick - 1), ($s.Height - $thick - 1)
        $track = New-Object System.Drawing.Pen $C.Track, $thick
        $g.DrawEllipse($track, $rect); $track.Dispose()
        $text = "-"
        if ($null -ne $s.Tag) {
            $score = [int]$s.Tag
            $pen = New-Object System.Drawing.Pen (Get-CheckupColor $score), $thick
            $pen.StartCap = "Round"; $pen.EndCap = "Round"
            if ($score -gt 0) { $g.DrawArc($pen, $rect, -90, [float](3.6 * $score)) }
            $pen.Dispose()
            $text = "$score"
        }
        $fmt = New-Object System.Drawing.StringFormat
        $fmt.Alignment = "Center"; $fmt.LineAlignment = "Center"
        $brush = New-Object System.Drawing.SolidBrush $C.Text
        $g.DrawString($text, $s.Font, $brush, (New-Object System.Drawing.RectangleF 0, 0, $s.Width, $s.Height), $fmt)
        $brush.Dispose()
    })
    $ring.Font = $numFont
    return $ring
}

# ---------- Card in the main window ----------
function Add-CheckupCard($parent, [int]$x, [int]$y, [int]$width) {
    $card = Add-Card $parent $x $y $width 76
    $ui = $script:CheckupUi
    $ui.Ring = Add-CheckupRing $card 14 12 52 (New-Font 12 "Regular" "Segoe UI Semibold")
    $ui.Title = Add-Label $card 78 14 ($width - 210) 24 "Security checkup" $fontHead $C.Text
    $ui.Info = Add-Label $card 78 40 ($width - 210) 20 "Not checked yet" $fontSmall $C.Muted
    $ui.Open = Add-Button $card ($width - 132) 21 116 34 "Open checkup"
    $ui.Open.Add_Click({ Show-Checkup })
    return $card
}

function Update-CheckupCard {
    $ui = $script:CheckupUi
    if (-not $ui.Ring) { return }
    $r = $script:CheckupResult
    if (-not $r) { $ui.Ring.Tag = $null; $ui.Ring.Invalidate(); return }
    $ui.Ring.Tag = $r.Score; $ui.Ring.Invalidate()
    $ui.Title.Text = "Security checkup: $($r.Grade)"
    $ui.Info.Text = if ($r.Issues -eq 0) { "Nothing to fix" } elseif ($r.Issues -eq 1) { "1 thing to improve" } else { "$($r.Issues) things to improve" }
    $ui.Info.Text += "  $([char]0x00B7)  checked $($r.At.ToString('t'))"
    $ui.Info.ForeColor = if (@($r.Checks | Where-Object { $_.Status -eq "fail" }).Count -gt 0) { $Red } else { $C.Muted }
}

# Runs the checks. In the background it warns once about anything that
# was fine last time and now fails (for example the firewall turned off).
function Invoke-Checkup([switch]$Background) {
    $before = $null
    try { if (Test-Path $CheckupHistory) { $before = Get-Content $CheckupHistory -Raw | ConvertFrom-Json } } catch { }
    $r = Get-SecurityCheckup
    $script:CheckupResult = $r
    $fails = @($r.Checks | Where-Object { $_.Status -eq "fail" } | ForEach-Object { $_.Id })

    if ($Background) {
        if ($before) {
            $new = @($r.Checks | Where-Object { $_.Status -eq "fail" -and $_.Id -notin @($before.Fails) })
            if (Get-Command Add-ReportEvent -ErrorAction SilentlyContinue) {
                foreach ($n in $new) { try { Add-ReportEvent "problem" "Security checkup: $($n.Title) stopped passing" } catch { } }
            }
            if ($new.Count -eq 1) { Notify "Security checkup: '$($new[0].Title)' isn't true any more. Open FierSec to fix it." }
            elseif ($new.Count -gt 1) { Notify "Security checkup found $($new.Count) new problems. Open FierSec to fix them." }
        } elseif ($fails.Count -gt 0) {
            Notify "Security checkup: your PC scores $($r.Score)/100. Open FierSec to see what to fix." "Info"
        }
    }

    # Keep the latest result, plus a short history the weekly report can use.
    try {
        $hist = @()
        if ($before -and $before.History) { $hist = @($before.History) }
        $hist += [pscustomobject]@{ At = $r.At.ToString("o"); Score = $r.Score }
        if ($hist.Count -gt 60) { $hist = $hist[-60..-1] }
        New-Item -ItemType Directory -Path (Split-Path $CheckupHistory) -Force | Out-Null
        [pscustomobject]@{ At = $r.At.ToString("o"); Score = $r.Score; Fails = $fails; History = $hist } |
            ConvertTo-Json -Depth 4 | Set-Content $CheckupHistory
    } catch { }
    Update-CheckupCard
    return $r
}

# ---------- Fixing ----------
function Invoke-CheckupAdmin([string[]]$ids) {
    $argList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", "`"$CheckupFixer`"", "-Fix", ($ids -join ","))
    try {
        $p = Start-Process -FilePath "powershell.exe" -ArgumentList $argList -Verb RunAs -Wait -PassThru -WindowStyle Hidden
        return $p.ExitCode
    } catch {
        return -1   # UAC prompt was declined
    }
}

function Open-CheckupPage([string]$target) {
    if ($target -like "control.exe *") { Start-Process "control.exe" -ArgumentList $target.Substring(12) }
    else { Start-Process $target }
}

# Applies the fixes for these checks: user ones straight away, all the
# admin ones behind a single Windows prompt. Returns $true if anything ran.
function Invoke-CheckupFixes($checks) {
    $admin = @(); $restart = $false; $problems = @()
    foreach ($chk in $checks) {
        $f = $chk.Fix
        if (-not $f) { continue }
        switch ($f.Kind) {
            "open"   { Open-CheckupPage $f.Arg }
            "user"   { try { Invoke-CheckupUserFix $f.Arg } catch { $problems += $chk.Title } }
            "action" {
                if ($f.Arg -eq "defender-update") {
                    if (Get-Command Start-DefenderJob -ErrorAction SilentlyContinue) { Start-DefenderJob "update" }
                    else { Start-Process (Join-Path $env:ProgramFiles "Windows Defender\MpCmdRun.exe") -ArgumentList "-SignatureUpdate" -WindowStyle Hidden }
                }
            }
            "admin"  { $admin += $f.Arg; if ($f.Restart) { $restart = $true } }
        }
    }
    if ($admin.Count -gt 0) {
        $code = Invoke-CheckupAdmin $admin
        if ($code -eq -1) { return $false }
        if ($code -ne 0) { $problems += "some changes (details in $env:ProgramData\FierSec\checkup-fix.log)" }
    }
    # Tell the weekly report what was fixed (if it's there).
    if ($problems.Count -eq 0 -and (Get-Command Add-ReportEvent -ErrorAction SilentlyContinue)) {
        foreach ($chk in $checks) {
            if ($chk.Fix -and $chk.Fix.Kind -in "admin", "user") { try { Add-ReportEvent "fixed" "Security checkup: $($chk.Title)" } catch { } }
        }
    }
    if ($problems.Count -gt 0) {
        [void][System.Windows.Forms.MessageBox]::Show("Windows didn't accept: $($problems -join ', ').`n`nA policy, Tamper Protection or another security app may be managing that setting.", $AppName, "OK", "Warning")
    } elseif ($restart) {
        [void][System.Windows.Forms.MessageBox]::Show("Done. Restart Windows to finish the change.", $AppName, "OK", "Information")
    }
    return $true
}

function Invoke-CheckupFixOne($check) {
    $f = $check.Fix
    if ($f.Confirm) {
        $r = [System.Windows.Forms.MessageBox]::Show($f.Confirm, $AppName, "YesNo", "Question")
        if ($r -ne "Yes") { return }
    }
    [void](Invoke-CheckupFixes @($check))
    # Settings pages are fixed by hand, so re-check when they come back.
    if ($f.Kind -ne "open") { Invoke-Checkup | Out-Null; Update-CheckupWindow }
}

# What "Fix all" covers: changes that are safe to make without asking about
# each one. Ones that may break something you use (Remote Desktop, SMBv1)
# and settings pages stay as their own buttons.
function Get-CheckupAutoFixes {
    $r = $script:CheckupResult
    if (-not $r) { return @() }
    return @($r.Checks | Where-Object { $_.Status -in "fail", "warn" -and $_.Fix -and $_.Fix.Kind -in "admin", "user" -and -not $_.Fix.Confirm })
}

# ---------- Checkup window ----------
function Update-CheckupWindow {
    $ui = $script:CheckupUi
    $dlg = $ui.Dialog
    if (-not $dlg -or $dlg.IsDisposed) { return }
    $r = $script:CheckupResult
    $ui.BigRing.Tag = $r.Score; $ui.BigRing.Invalidate()
    $ui.Grade.Text = $r.Grade
    $ui.Grade.ForeColor = Get-CheckupColor $r.Score
    $ui.Summary.Text = if ($r.Issues -eq 0) { "Everything FierSec checks looks good." } else { "$($r.Issues) of $(@($r.Checks | Where-Object { $_.Status -ne 'na' }).Count) checks need attention." }
    $auto = @(Get-CheckupAutoFixes)
    $ui.FixAll.Text = "Fix $($auto.Count) now"
    $ui.FixAll.Visible = $auto.Count -gt 0

    $list = $ui.List
    $list.SuspendLayout()
    foreach ($old in @($list.Controls)) { $old.Dispose() }
    $list.Controls.Clear()
    $rowW = $list.ClientSize.Width - [System.Windows.Forms.SystemInformation]::VerticalScrollBarWidth - 2
    $marks = @{
        pass = @{ Char = [char]0x2713; Color = $Green }
        warn = @{ Char = "!"; Color = $Amber }
        fail = @{ Char = [char]0x2715; Color = $Red }
        na   = @{ Char = [char]0x2013; Color = $Grey }
    }
    $ry = 0
    foreach ($chk in $r.Checks) {
        $row = Add-Card $list 0 $ry $rowW 66
        $mk = $marks[$chk.Status]
        $mark = Add-Label $row 10 12 22 24 ([string]$mk.Char) (New-Font 12 "Bold" "Segoe UI Symbol") $mk.Color
        $mark.TextAlign = "MiddleCenter"
        $textW = if ($chk.Fix -and $chk.Status -ne "pass") { $rowW - 150 } else { $rowW - 50 }
        [void](Add-Label $row 38 9 $textW 20 $chk.Title $font $C.Text)
        $detail = Add-Label $row 38 29 $textW 32 $chk.Detail $fontSmall $C.Muted
        $detail.AutoEllipsis = $true
        $tip = New-Object System.Windows.Forms.ToolTip
        $tip.SetToolTip($detail, $chk.Detail)
        if ($chk.Fix -and $chk.Status -ne "pass") {
            $b = Add-Button $row ($rowW - 100) 17 88 30 $chk.Fix.Label ($chk.Status -eq "fail")
            $b.Tag = $chk
            $b.Add_Click({ param($s, $e) Invoke-CheckupFixOne $s.Tag })
        }
        $ry += 72
    }
    $list.ResumeLayout()
}

function Show-Checkup {
    $ui = $script:CheckupUi
    if ($ui.Dialog -and -not $ui.Dialog.IsDisposed) { $ui.Dialog.Activate(); return }
    if (-not $script:CheckupResult) {
        [System.Windows.Forms.Cursor]::Current = [System.Windows.Forms.Cursors]::WaitCursor
        Invoke-Checkup | Out-Null
        [System.Windows.Forms.Cursor]::Current = [System.Windows.Forms.Cursors]::Default
    }

    $dw = 480
    $dlg = New-Object System.Windows.Forms.Form
    $dlg.AutoScaleDimensions = New-Object System.Drawing.SizeF 96, 96
    $dlg.AutoScaleMode = "Dpi"
    $dlg.Text = "$AppName security checkup"
    $dlg.Icon = $Icons.unknown
    $dlg.Font = $font
    $dlg.BackColor = $C.Bg
    $dlg.ForeColor = $C.Text
    $dlg.FormBorderStyle = "FixedSingle"
    $dlg.MaximizeBox = $false
    $dlg.StartPosition = "CenterScreen"
    $dlg.ShowInTaskbar = $true
    $dlg.KeyPreview = $true
    $dlg.Add_KeyDown({ param($s, $e) if ($e.KeyCode -eq "Escape") { $s.Close() } })
    Set-DarkTitleBar $dlg
    $ui.Dialog = $dlg

    $head = Add-Card $dlg 16 16 ($dw - 32) 104
    $ui.BigRing = Add-CheckupRing $head 16 14 76 (New-Font 18 "Regular" "Segoe UI Semibold")
    $ui.Grade = Add-Label $head 108 16 ($dw - 160) 30 "" $fontTitle $C.Text
    $ui.Summary = Add-Label $head 110 48 ($dw - 160) 20 "" $font $C.Muted
    $ui.FixAll = Add-Button $head 110 66 130 30 "Fix now" $true
    $again = Add-Button $head 248 66 110 30 "Check again"
    $tip = New-Object System.Windows.Forms.ToolTip
    $tip.SetToolTip($ui.FixAll, "Fixes everything that's safe to change in one go. Windows asks for permission once.")

    $listH = 440
    $ui.List = Add-Control $dlg "Panel" 16 132 ($dw - 32) $listH
    $ui.List.AutoScroll = $true
    $ui.List.BackColor = $C.Bg

    $note = Add-Label $dlg 16 (132 + $listH + 10) ($dw - 140) 34 "Score weighs each check by how much it matters. Checks that don't apply to this PC aren't counted." $fontSmall $C.Muted
    $close = Add-Button $dlg ($dw - 16 - 94) (132 + $listH + 12) 94 30 "Close"
    $close.Add_Click({ $script:CheckupUi.Dialog.Close() })
    $dlg.ClientSize = New-Object System.Drawing.Size $dw, (132 + $listH + 56)

    $ui.FixAll.Add_Click({
        $auto = @(Get-CheckupAutoFixes)
        if ($auto.Count -eq 0) { return }
        $names = ($auto | ForEach-Object { "  $([char]0x2022) $($_.Title)" }) -join "`n"
        $r = [System.Windows.Forms.MessageBox]::Show("FierSec will change these settings:`n`n$names`n`nWindows asks for permission once. Continue?", $AppName, "YesNo", "Question")
        if ($r -ne "Yes") { return }
        if (Invoke-CheckupFixes $auto) { Invoke-Checkup | Out-Null; Update-CheckupWindow }
    })
    $again.Add_Click({
        $script:CheckupUi.Dialog.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
        Invoke-Checkup | Out-Null
        Update-CheckupWindow
        $script:CheckupUi.Dialog.Cursor = [System.Windows.Forms.Cursors]::Default
    })
    # Coming back from a Windows settings page: look again.
    $dlg.Add_Activated({
        if ($script:CheckupResult -and ((Get-Date) - $script:CheckupResult.At).TotalSeconds -gt 10) {
            Invoke-Checkup | Out-Null; Update-CheckupWindow
        }
    })
    $dlg.Add_FormClosed({ $script:CheckupUi.Dialog = $null })

    Update-CheckupWindow
    $dlg.Show()
    $dlg.Activate()
}
