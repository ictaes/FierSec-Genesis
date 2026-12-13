<#
.SYNOPSIS
  The Liminary Attack Mode window. Dot-sourced by FierSec.ps1 after
  attack-mode.ps1, and uses the app's building blocks (Add-Button,
  Add-Label, colours and so on). Show-AttackWindow opens it.
#>

$script:AttackUi = @{ Form = $null }

$AttackHonestNote = "Attack Mode contains a threat and helps you clean up, but it can't promise the PC is clean. " +
    "Malware with Administrator rights can hide from or undo anything running on the same PC, FierSec included. " +
    "If Defender keeps finding things, or you're not sure, back up your files and reset Windows (see If it's bad)."

$AttackIntro = @"
Use this when you think malware is already on this PC: a program you don't recognise, files being renamed or encrypted, pop-ups, your accounts sending things you didn't send, or Defender finding something it can't remove.

When you start it, FierSec:
  $([char]0x2022) Cuts this PC off from the internet and your home network, so malware can't spread, send your files out, or take orders. Only Microsoft Defender's updates get through. The VPN disconnects.
  $([char]0x2022) Turns on ransomware protection, so unknown programs can't change your documents, pictures and desktop.
  $([char]0x2022) Starts a Defender full scan, and offers the Offline scan, which restarts the PC and scans before Windows loads.
  $([char]0x2022) Shows what's running and what starts with Windows, flags what looks suspicious, and lets you stop it or quarantine it.
  $([char]0x2022) Keeps checking every minute until you end it, and logs everything.

Ending it brings your network and VPN back, but leaves anything that looks like malware's work switched off. Windows asks for permission once each way. Open About Liminary Attack Mode above for the details.

$AttackHonestNote
"@

# The "About Liminary Attack Mode" panel at the top of the Overview tab.
$AttackAbout = @"
WHAT IT IS
Liminary Attack Mode is for when malware is probably already on this PC. It doesn't stop malware getting in (FierSec's blocking and Windows Defender do that). It contains what's there, helps you find it and clean up, and then gives you your normal setup back.

WHEN TO USE IT
  $([char]0x2022) A program you don't recognise is running, or something new starts with Windows.
  $([char]0x2022) Files are being renamed or encrypted, or a ransom note appeared.
  $([char]0x2022) Strange pop-ups, a changed browser home page, or the PC is suddenly slow and busy.
  $([char]0x2022) Your accounts send messages or emails you didn't send.
  $([char]0x2022) Defender found something it couldn't remove.
If you're just curious whether the PC is clean, run a Defender scan or FierSec's Security checkup instead.

WHAT EACH STEP CHANGES
1. Start. Click Start Liminary Attack Mode and approve one Windows prompt. FierSec first writes down your firewall and VPN settings.
2. Isolate. Windows Firewall blocks all incoming connections, and all outgoing ones except Defender's updates, FierSec's DNS and getting a network address. The VPN disconnects so nothing slips around the firewall. Malware can't send your files out, take orders, or spread to other devices on your network. Your browser and other apps won't reach the internet until you end it.
3. Protect files. Windows ransomware protection (Controlled folder access) turns on, so unknown programs can't change your Documents, Pictures and Desktop.
4. Hunt. Defender updates and starts a full scan. The Programs and Startup tabs list what's running and what starts with Windows, and flag unsigned, new or odd entries. You can stop, quarantine or turn off what's flagged. Core Windows parts are protected and can't be touched.
5. Check settings. The Settings check tab compares DNS, proxy, the hosts file, firewall rules and FierSec's DNS servers against FierSec's own setup, and shows anything malware may have changed so you can fix it.
6. Watch. Every minute it checks for new programs, startup changes and anything undoing the isolation, and tells you. A quick scan runs every $AttackQuickScanHours hours. Everything is logged, and the Timeline tab shows it in order and can export it to a file.
7. Escalate if needed. Offline scan restarts the PC and scans before Windows loads (it asks first). Emergency shutdown turns the PC off at once if files are being encrypted. The If it's bad tab has a step-by-step checklist, including changing passwords from another device and resetting Windows.

HOW TO END IT
Once the Full scan and the Offline scan both come back clean (or you've decided to reset Windows), click End Attack Mode at the top of this window and approve the Windows prompt. If the FierSec app won't open, use Start menu > End Liminary Attack Mode instead. That entry only exists while Attack Mode is on. Either way, the event goes into your weekly report.

WHY ENDING IT IS SAFE EVEN IF MALWARE CHANGED THINGS
Settings saved when Attack Mode started may already be the malware's work, so FierSec doesn't blindly put them back:
  $([char]0x2022) The firewall is always left on, and never goes back to allowing all incoming connections, even if that's how it was before.
  $([char]0x2022) Firewall rules that look suspicious, or that appeared while Attack Mode was on, stay off unless you choose Keep for them in Settings check.
  $([char]0x2022) DNS, proxy and hosts file are checked against FierSec's own setup, not the saved copy, so a hijacked setting is fixed rather than restored.
  $([char]0x2022) It asks whether to keep ransomware protection on (keeping it is a good idea). The VPN reconnects if it was on.

WHAT IT CAN'T DO
Attack Mode contains a threat and helps you clean up. It can't guarantee the PC is clean. Malware with Administrator rights can hide from or undo anything running on the same PC, FierSec included. It also can't undo damage already done: files already encrypted or sent out, or passwords already stolen. If Defender keeps finding things, or you're not sure, back up your own files and reset Windows (see If it's bad).
"@

$AttackChecklist = @"
IF IT'S BAD: WHAT TO DO, IN ORDER

1. Files being encrypted or renamed RIGHT NOW, or a ransom note appeared?
   Click Emergency shutdown. Every minute it runs, more files are lost. When you turn the PC back on, Attack Mode is still on: go to step 2.

2. Leave Attack Mode on, and let Defender work.
   Run the Full scan (it starts by itself), then the Offline scan. The Offline scan restarts the PC and finds malware that hides while Windows is running.

3. Change your passwords FROM ANOTHER DEVICE (your phone, or a different computer).
   Start with your email, then banking and payments, then anything that shares a password. Turn on two-step sign-in, and use "sign out of all devices" where the site has it (Google, Microsoft, Apple, Discord, Steam, social media). Don't type passwords on this PC until it's clean.

4. Bank or card details may have been taken?
   Call your bank's number from the back of your card. In the US, also see identitytheft.gov and reportfraud.ftc.gov.

5. When to reset Windows instead of cleaning:
   - Defender keeps finding things, or finds the same thing again after removing it.
   - Attack Mode says something keeps changing the isolation.
   - It was ransomware, or a remote-access tool someone used to control the PC.
   - You simply don't trust the PC any more.
   Then: copy only your own files (documents, photos, not programs) to a USB drive. Reset with Settings > System > Recovery > Reset this PC > Remove everything > Cloud download. Scan the USB drive on a clean PC before opening anything on it.

6. When the Full scan AND the Offline scan come back clean:
   End Attack Mode, then run FierSec's Security checkup. Keep an eye out for a few days.

$AttackHonestNote
"@

function New-AttackListView($parent, $columns) {
    $list = New-Object System.Windows.Forms.ListView
    $list.View = "Details"
    $list.FullRowSelect = $true
    $list.MultiSelect = $false
    $list.HideSelection = $false
    $list.BorderStyle = "FixedSingle"
    $list.BackColor = $C.Card; $list.ForeColor = $C.Text
    $list.Dock = "Fill"
    foreach ($col in $columns) { [void]$list.Columns.Add($col[0], $col[1]) }
    $parent.Controls.Add($list)
    $list.BringToFront()
    return $list
}

# A strip of buttons along the bottom of a tab.
function New-AttackButtonBar($parent) {
    $bar = New-Object System.Windows.Forms.FlowLayoutPanel
    $bar.Dock = "Bottom"
    $bar.Height = 46
    $bar.Padding = New-Object System.Windows.Forms.Padding 0, 8, 0, 0
    $bar.BackColor = $C.Bg
    $parent.Controls.Add($bar)
    return $bar
}

function Add-AttackBarButton($bar, [string]$text, [int]$width = 110, [bool]$primary = $false, $accent = $null) {
    $b = Add-Button $bar 0 0 $width 30 $text $primary
    if ($accent) { Set-ButtonStyle $b $primary $accent }
    return $b
}

function New-AttackTextBox($parent) {
    $t = New-Object System.Windows.Forms.TextBox
    $t.Multiline = $true
    $t.ReadOnly = $true
    $t.ScrollBars = "Vertical"
    $t.BorderStyle = "None"
    $t.BackColor = $C.Card; $t.ForeColor = $C.Text
    $t.Font = $font
    $t.Dock = "Fill"
    $parent.Controls.Add($t)
    $t.BringToFront()
    return $t
}

function New-AttackTab($tabs, [string]$title) {
    $page = New-Object System.Windows.Forms.TabPage $title
    $page.BackColor = $C.Bg
    $page.Padding = New-Object System.Windows.Forms.Padding 10
    $tabs.TabPages.Add($page)
    return $page
}

function Get-AttackSelected($list) {
    if ($list -and $list.SelectedItems.Count) { return $list.SelectedItems[0].Tag }
    return $null
}

function Show-AttackFile([string]$path) {
    if ($path -and (Test-Path -LiteralPath $path)) { Start-Process explorer.exe "/select,`"$path`"" }
}

# Opens or closes the About panel. Closed, only its header button shows.
function Set-AttackAboutOpen([bool]$open) {
    $ui = $script:AttackUi
    $arrow = if ($open) { [char]0x25BE } else { [char]0x25B8 }
    $ui.BtnAbout.Text = "$arrow  About Liminary Attack Mode"
    $ui.AboutBody.Visible = $open
    $ui.AboutPanel.Height = if ($open) { [Math]::Max(260, [int]($ui.AboutPanel.Parent.ClientSize.Height * 0.65)) } else { 34 }
    if ($open) { $ui.AboutBody.SelectionStart = 0; $ui.AboutBody.ScrollToCaret() }
}

function Show-AttackWindow {
    $ui = $script:AttackUi
    if ($ui.Form -and -not $ui.Form.IsDisposed) { $ui.Form.Show(); $ui.Form.Activate(); Request-AttackScan; return }

    $f = New-Object System.Windows.Forms.Form
    $f.AutoScaleDimensions = New-Object System.Drawing.SizeF 96, 96
    $f.AutoScaleMode = "Dpi"
    $f.Text = "Liminary Attack Mode - $AppName"
    $f.Icon = $Icons.attack
    $f.Font = $font
    $f.BackColor = $C.Bg
    $f.ForeColor = $C.Text
    $f.StartPosition = "CenterScreen"
    $f.ClientSize = New-Object System.Drawing.Size 800, 600
    $f.MinimumSize = New-Object System.Drawing.Size 700, 520
    $f.ShowInTaskbar = $true
    Set-DarkTitleBar $f
    $ui.Form = $f

    # Header: says, in words, whether Attack Mode is on, with the main actions.
    $head = New-Object System.Windows.Forms.Panel
    $head.Dock = "Top"
    $head.Height = 112
    $f.Controls.Add($head)
    $ui.Head = $head
    $ui.Pic = Add-Control $head "PictureBox" 18 18 52 52
    $ui.Pic.BackColor = [System.Drawing.Color]::Transparent
    $ui.Title = Add-Label $head 84 14 690 32 "" $fontTitle $White
    $ui.Detail = Add-Label $head 86 46 690 20 "" $font $White
    $ui.Title.Anchor = "Top, Left, Right"; $ui.Detail.Anchor = "Top, Left, Right"
    $ui.BtnStart = Add-Button $head 86 72 230 32 "Start Liminary Attack Mode" $true
    Set-ButtonStyle $ui.BtnStart $true $Red
    $ui.BtnEnd = Add-Button $head 86 72 150 32 "End Attack Mode"
    $ui.BtnReapply = Add-Button $head 244 72 150 32 "Re-apply isolation"
    $ui.BtnOffline = Add-Button $head 402 72 130 32 "Offline scan..."
    $ui.BtnShutdown = Add-Button $head 540 72 170 32 "Emergency shutdown"

    $tabs = New-Object System.Windows.Forms.TabControl
    $tabs.Dock = "Fill"
    $tabs.Padding = New-Object System.Drawing.Point 12, 5
    $f.Controls.Add($tabs)
    $tabs.BringToFront()
    $ui.Tabs = $tabs

    # Overview
    $pOver = New-AttackTab $tabs "Overview"
    $bar = New-AttackButtonBar $pOver
    $ui.BtnUpdate = Add-AttackBarButton $bar "Update Defender" 130
    $ui.BtnQuick = Add-AttackBarButton $bar "Quick scan" 100
    $ui.BtnFull = Add-AttackBarButton $bar "Full scan" 100
    $ui.BtnHistory = Add-AttackBarButton $bar "Threat history" 120
    $aboutPanel = New-Object System.Windows.Forms.Panel
    $aboutPanel.Dock = "Top"; $aboutPanel.Height = 34; $aboutPanel.BackColor = $C.Bg
    $aboutPanel.Padding = New-Object System.Windows.Forms.Padding 0, 0, 0, 6
    $pOver.Controls.Add($aboutPanel)
    $ui.AboutPanel = $aboutPanel
    $ui.AboutBody = New-AttackTextBox $aboutPanel
    $ui.AboutBody.Text = $AttackAbout -replace "(?<!\r)\n", "`r`n"
    $ui.AboutBody.Visible = $false
    $ui.BtnAbout = Add-Button $aboutPanel 0 0 300 28 ""
    $ui.BtnAbout.Dock = "Top"
    $ui.BtnAbout.TextAlign = "MiddleLeft"
    $ui.BtnAbout.Font = $fontHead
    Set-AttackAboutOpen $false
    $ui.Overview = New-AttackTextBox $pOver

    # Programs
    $pProc = New-AttackTab $tabs "Programs"
    $top = New-Object System.Windows.Forms.Panel
    $top.Dock = "Top"; $top.Height = 30; $top.BackColor = $C.Bg
    $pProc.Controls.Add($top)
    $ui.OnlyFlagged = Add-Control $top "CheckBox" 0 2 260 24 "Only show suspicious programs"
    $ui.OnlyFlagged.Checked = $true
    $ui.ProcNote = Add-Label $top 270 6 480 20 "" $fontSmall $C.Muted
    $ui.ProcNote.Anchor = "Top, Left, Right"
    $bar = New-AttackButtonBar $pProc
    $ui.BtnStop = Add-AttackBarButton $bar "Stop" 90 $true $Red
    $ui.BtnQuar = Add-AttackBarButton $bar "Quarantine" 110
    $ui.BtnCheck = Add-AttackBarButton $bar "Check file" 100
    $ui.BtnShow = Add-AttackBarButton $bar "Show file" 100
    $ui.BtnRefresh = Add-AttackBarButton $bar "Refresh" 90
    $ui.Procs = New-AttackListView $pProc @(@("Program", 230), @("Why it's flagged", 230), @("Publisher", 140), @("Online", 55), @("Process", 60), @("File", 300))

    # Startup
    $pStart = New-AttackTab $tabs "Startup"
    $split = New-Object System.Windows.Forms.SplitContainer
    $split.Dock = "Fill"; $split.Orientation = "Horizontal"; $split.SplitterDistance = 260
    $split.BackColor = $C.Bg
    $pStart.Controls.Add($split)
    $bar = New-AttackButtonBar $pStart
    $ui.BtnSOff = Add-AttackBarButton $bar "Turn off" 100 $true $Red
    $ui.BtnSOn = Add-AttackBarButton $bar "Turn back on" 120
    $ui.BtnSCheck = Add-AttackBarButton $bar "Check file" 100
    $ui.BtnSShow = Add-AttackBarButton $bar "Show file" 100
    $split.BringToFront()
    $lbl1 = Add-Label $split.Panel1 0 0 400 20 "Starts with Windows (suspicious first)" $fontHead $C.Text
    $lbl1.Dock = "Top"
    $ui.Startup = New-AttackListView $split.Panel1 @(@("Name", 200), @("Why it's flagged", 220), @("Kind", 110), @("Publisher", 140), @("Command", 360))
    $lbl2 = Add-Label $split.Panel2 0 0 400 20 "Turned off by FierSec" $fontHead $C.Text
    $lbl2.Dock = "Top"
    $ui.StartupOff = New-AttackListView $split.Panel2 @(@("Name", 200), @("Kind", 110), @("Turned off", 130), @("Where", 400))

    # Settings check
    $pSet = New-AttackTab $tabs "Settings check"
    $top = New-Object System.Windows.Forms.Panel
    $top.Dock = "Top"; $top.Height = 40; $top.BackColor = $C.Bg
    $pSet.Controls.Add($top)
    $ui.SetNote = Add-Label $top 0 0 760 38 "Malware often changes these so it can watch or redirect you. FierSec compares them with what it sets up itself, not with what was saved before, since that may already be the malware's." $fontSmall $C.Muted
    $ui.SetNote.Anchor = "Top, Left, Right"
    $bar = New-AttackButtonBar $pSet
    $ui.BtnFix = Add-AttackBarButton $bar "Fix" 90 $true $Red
    $ui.BtnKeep = Add-AttackBarButton $bar "Keep as is" 110
    $ui.BtnSetAgain = Add-AttackBarButton $bar "Check again" 110
    $ui.Settings = New-AttackListView $pSet @(@("What's different", 330), @("Details", 330), @("Fix", 120))

    # Quarantine
    $pQ = New-AttackTab $tabs "Quarantine"
    $bar = New-AttackButtonBar $pQ
    $ui.BtnQRestore = Add-AttackBarButton $bar "Restore" 100
    $ui.BtnQDelete = Add-AttackBarButton $bar "Delete for good" 130 $true $Red
    $ui.Quar = New-AttackListView $pQ @(@("File", 200), @("Quarantined", 130), @("Was at", 330), @("SHA-256", 200))

    # If it's bad
    $pBad = New-AttackTab $tabs "If it's bad"
    $bar = New-AttackButtonBar $pBad
    $b1 = Add-AttackBarButton $bar "Emergency shutdown" 160 $true $Red
    $b2 = Add-AttackBarButton $bar "Offline scan..." 130
    $b3 = Add-AttackBarButton $bar "Reset this PC..." 130
    $bad = New-AttackTextBox $pBad
    $bad.Text = $AttackChecklist -replace "(?<!\r)\n", "`r`n"
    $b1.Add_Click({ Invoke-AttackShutdown })
    $b2.Add_Click({ Start-AttackOfflineScan })
    $b3.Add_Click({ Start-Process "ms-settings:recovery" })

    # Timeline
    $pLog = New-AttackTab $tabs "Timeline"
    $top = New-Object System.Windows.Forms.Panel
    $top.Dock = "Top"; $top.Height = 56; $top.BackColor = $C.Bg
    $pLog.Controls.Add($top)
    [void](Add-Label $top 0 6 60 20 "Session" $font $C.Text)
    $ui.Sessions = Add-Control $top "ComboBox" 62 2 300 24
    $ui.Sessions.DropDownStyle = "DropDownList"
    $ui.Redact = Add-Control $top "CheckBox" 376 2 300 24 "Hide my user name and PC name in exports"
    $ui.Redact.Checked = $true
    $ui.Integrity = Add-Label $top 0 32 760 20 "" $fontSmall $C.Muted
    $ui.Integrity.Anchor = "Top, Left, Right"
    $bar = New-AttackButtonBar $pLog
    $ui.BtnExport = Add-AttackBarButton $bar "Export..." 100 $true $Blue
    $ui.BtnLog = Add-AttackBarButton $bar "Refresh" 90
    $ui.BtnLogDir = Add-AttackBarButton $bar "Open log folders" 140
    $ui.Timeline = New-AttackListView $pLog @(@("When", 130), @("Type", 90), @("What happened", 380), @("By", 70), @("Details", 400))

    # ---------- Events ----------
    $ui.BtnStart.Add_Click({ Start-AttackModeUi })
    $ui.BtnEnd.Add_Click({ Stop-AttackModeUi })
    $ui.BtnReapply.Add_Click({ Repair-AttackModeUi })
    $ui.BtnOffline.Add_Click({ Start-AttackOfflineScan })
    $ui.BtnShutdown.Add_Click({ Invoke-AttackShutdown })
    $ui.BtnUpdate.Add_Click({ Start-DefenderJob "update"; Update-AttackWindow })
    $ui.BtnQuick.Add_Click({ Start-DefenderJob "quick"; Update-AttackWindow })
    $ui.BtnFull.Add_Click({ Start-DefenderJob "full"; Update-AttackWindow })
    $ui.BtnHistory.Add_Click({ Start-Process "windowsdefender://threathistory/" })
    $ui.OnlyFlagged.Add_CheckedChanged({ Fill-AttackLists })
    $ui.BtnRefresh.Add_Click({ $script:AttackUi.ProcNote.Text = "Looking..."; Request-AttackScan })
    $ui.BtnStop.Add_Click({
        $row = Get-AttackSelected $script:AttackUi.Procs; if (-not $row) { return }
        if (Stop-AttackProgram $row) { Request-AttackScan }
    })
    $ui.BtnQuar.Add_Click({
        $row = Get-AttackSelected $script:AttackUi.Procs; if (-not $row) { return }
        if (Invoke-AttackQuarantineUi $row.Path $row.Exe) { Request-AttackScan; Fill-AttackQuarantine }
    })
    $ui.BtnCheck.Add_Click({ $row = Get-AttackSelected $script:AttackUi.Procs; if ($row -and $row.Path) { Open-FileCheck $row.Path } })
    $ui.BtnShow.Add_Click({ $row = Get-AttackSelected $script:AttackUi.Procs; if ($row) { Show-AttackFile $row.Path } })
    $ui.BtnSOff.Add_Click({ $e = Get-AttackSelected $script:AttackUi.Startup; if ($e) { Disable-AttackStartupUi $e; Fill-AttackLists } })
    $ui.BtnSOn.Add_Click({ $e = Get-AttackSelected $script:AttackUi.StartupOff; if ($e) { Enable-AttackStartupUi $e; Fill-AttackLists } })
    $ui.BtnSCheck.Add_Click({ $e = Get-AttackSelected $script:AttackUi.Startup; if ($e -and $e.Path -and (Test-Path -LiteralPath $e.Path)) { Open-FileCheck $e.Path } })
    $ui.BtnSShow.Add_Click({ $e = Get-AttackSelected $script:AttackUi.Startup; if ($e) { Show-AttackFile $e.Path } })
    $ui.BtnQRestore.Add_Click({ $q = Get-AttackSelected $script:AttackUi.Quar; if ($q) { Restore-AttackQuarantineUi $q $false; Fill-AttackQuarantine } })
    $ui.BtnQDelete.Add_Click({ $q = Get-AttackSelected $script:AttackUi.Quar; if ($q) { Restore-AttackQuarantineUi $q $true; Fill-AttackQuarantine } })
    $ui.BtnLog.Add_Click({ Fill-AttackTimeline -Reload })
    $ui.Sessions.Add_SelectedIndexChanged({ Fill-AttackTimeline })
    $ui.BtnExport.Add_Click({ Export-AttackTimelineUi })
    $ui.BtnLogDir.Add_Click({ Start-Process explorer.exe "`"$AttackDir`""; Start-Process explorer.exe "`"$(Split-Path $AttackEventsUser)`"" })
    $ui.BtnAbout.Add_Click({ Set-AttackAboutOpen (-not $script:AttackUi.AboutBody.Visible) })
    $ui.BtnFix.Add_Click({ $x = Get-AttackSelected $script:AttackUi.Settings; if ($x) { Repair-AttackSettingUi $x } })
    $ui.BtnKeep.Add_Click({
        $x = Get-AttackSelected $script:AttackUi.Settings; if (-not $x) { return }
        $r = [System.Windows.Forms.MessageBox]::Show("Keep this as it is? Only if you set it up yourself, or an app you trust did.`n`n$($x.Title)`n$($x.Detail)", $AppName, "YesNo", "Question")
        if ($r -eq "Yes") { Set-AttackKeep $x; Fill-AttackSettings }
    })
    $ui.BtnSetAgain.Add_Click({ $script:AttackUi.SetNote.Text = "Checking..."; Request-AttackSettingsCheck })
    $tabs.Add_SelectedIndexChanged({
        switch ($script:AttackUi.Tabs.SelectedTab.Text) { "Timeline" { Fill-AttackTimeline -Reload } "Quarantine" { Fill-AttackQuarantine } }
    })
    $f.Add_FormClosed({ $script:AttackUi.Form = $null })
    $f.KeyPreview = $true
    $f.Add_KeyDown({ param($s, $e) if ($e.KeyCode -eq "Escape") { $s.Close() } })

    Update-AttackWindow -Lists
    Request-AttackScan
    Request-AttackSettingsCheck
    $f.Show()
    $f.Activate()
}

function Update-AttackWindow([switch]$Lists) {
    $ui = $script:AttackUi
    if (-not $ui.Form -or $ui.Form.IsDisposed) { return }
    $active = Test-AttackActive
    $s = Get-AttackState
    $look = Get-AttackLook

    if ($active) {
        $ui.Head.BackColor = $Red
        $ui.Pic.Image = $HeroArt.attack
        $ui.Title.Text = "Liminary Attack Mode is ON"
        $ui.Detail.Text = $look.Detail
    } else {
        $ui.Head.BackColor = $Grey
        $ui.Pic.Image = $HeroArt.unknown
        $ui.Title.Text = "Liminary Attack Mode is off"
        $ui.Detail.Text = "For when malware is already on this PC. Read what it does below."
    }
    $ui.BtnStart.Visible = -not $active
    foreach ($b in $ui.BtnEnd, $ui.BtnReapply, $ui.BtnOffline) { $b.Visible = $active }
    $ui.BtnShutdown.Left = if ($active) { 540 } else { 324 }
    $ui.Form.Icon = if ($active) { $Icons.attack } else { $Icons.unknown }
    $scanning = $script:ScanProc -and -not $script:ScanProc.HasExited
    foreach ($b in $ui.BtnUpdate, $ui.BtnQuick, $ui.BtnFull) { $b.Enabled = -not $scanning }

    # Overview text
    if (-not $active) {
        $ui.Overview.Text = $AttackIntro -replace "(?<!\r)\n", "`r`n"
    } else {
        $ok = [char]0x2713
        $lines = New-Object System.Collections.ArrayList
        $since = Get-AttackSince
        if ($since) { [void]$lines.Add("Started $($since.ToString('g')) ($(Format-Ago $since)).") }
        [void]$lines.Add("")
        $r = $script:AttackScan.Result
        $problems = if ($r) { @($r.Problems) } else { @() }
        if ($s.Phase -eq "starting") { [void]$lines.Add("!  Attack Mode didn't finish starting. End it, then start it again.") }
        elseif ($problems.Count) { [void]$lines.Add("!  Isolation was changed: $($problems -join '; '). Click Re-apply isolation, or unplug the network.") }
        elseif (-not $s.Verified) { [void]$lines.Add("!  Network: blocked, but a test connection to $($s.Leak) still got out. Unplug the network cable or turn on airplane mode.") }
        else { [void]$lines.Add("$ok  Network: cut off. A test connection was blocked. Only Defender, FierSec's DNS and DHCP can go out.") }
        [void]$lines.Add($(if ($s.CfaOn) { "$ok  Ransomware protection: on." } else { "!  Ransomware protection couldn't be turned on (Tamper Protection or another antivirus may manage it)." }))
        [void]$lines.Add("$ok  AutoPlay and AutoRun: off, so a USB drive can't start anything by itself.")
        [void]$lines.Add($(if ($s.VpnWasOn) { "$ok  VPN: disconnected. It reconnects when you end Attack Mode." } else { "$ok  VPN: off." }))
        $scanText = if ($scanning) { "a $($script:ScanKind) is running now" } else { "no scan running" }
        $threats = Get-ThreatCount
        [void]$lines.Add("$ok  Defender: $scanText. A quick scan runs every $AttackQuickScanHours hours. Threats on record: $threats.")
        if ($r) {
            $flagged = @($r.Processes | Where-Object { @($_.Flags).Count }).Count
            $sFlag = @($r.Startup | Where-Object { @($_.Flags).Count }).Count
            [void]$lines.Add("$ok  Checks: last at $($r.At.ToString('t')), every minute. $flagged suspicious program(s) running, $sFlag suspicious startup entr$(if ($sFlag -eq 1) { 'y' } else { 'ies' }).")
        } else {
            [void]$lines.Add("   Checks: the first look is running...")
        }
        $nSet = @(Get-AttackOpenFindings).Count
        if ($script:AttackScan.Settings) {
            [void]$lines.Add($(if ($nSet) { "!  Settings check: $nSet setting(s) differ from FierSec's own (DNS, proxy, hosts file or firewall). See Settings check." } else { "$ok  Settings check: DNS, proxy, hosts file and firewall rules match FierSec's own." }))
        }
        [void]$lines.Add("")
        [void]$lines.Add("Next: let the full scan finish, look at Programs and Startup, then run the Offline scan. If anything looks bad, see If it's bad.")
        [void]$lines.Add("")
        [void]$lines.Add($AttackHonestNote)
        $ui.Overview.Text = $lines -join "`r`n"
    }

    if ($Lists) { Fill-AttackLists; Fill-AttackQuarantine; Fill-AttackSettings }
}

function Fill-AttackLists {
    $ui = $script:AttackUi
    if (-not $ui.Form -or $ui.Form.IsDisposed) { return }
    $r = $script:AttackScan.Result
    if (-not $r) { $ui.ProcNote.Text = "Looking..."; return }

    # Programs
    $sel = Get-AttackSelected $ui.Procs
    $ui.Procs.BeginUpdate()
    $ui.Procs.Items.Clear()
    $rows = @($r.Processes | Sort-Object @{ Expression = { -@($_.Flags).Count } }, Name)
    if ($ui.OnlyFlagged.Checked) { $rows = @($rows | Where-Object { @($_.Flags).Count }) }
    foreach ($p in $rows) {
        $item = New-Object System.Windows.Forms.ListViewItem $p.Name
        [void]$item.SubItems.Add((@($p.Flags) -join ", "))
        [void]$item.SubItems.Add($(if ($p.Publisher) { $p.Publisher } elseif ($p.Path) { "Not signed" } else { "" }))
        [void]$item.SubItems.Add($(if ($p.Connections) { "$($p.Connections)" } else { "" }))
        [void]$item.SubItems.Add("$($p.Pid)")
        [void]$item.SubItems.Add("$($p.Path)")
        if (@($p.Flags).Count) { $item.ForeColor = $Red }
        $item.Tag = $p
        [void]$ui.Procs.Items.Add($item)
        if ($sel -and $sel.Pid -eq $p.Pid) { $item.Selected = $true }
    }
    $ui.Procs.EndUpdate()
    $total = @($r.Processes).Count
    $nFlag = @($r.Processes | Where-Object { @($_.Flags).Count }).Count
    $ui.ProcNote.Text = "$nFlag of $total running programs look suspicious. Checked at $($r.At.ToString('t')). Suspicious isn't proof: check a file before you quarantine it."

    # Startup
    $ui.Startup.BeginUpdate()
    $ui.Startup.Items.Clear()
    $kinds = @{ run = "Registry (Run)"; folder = "Startup folder"; task = "Scheduled task"; service = "Service" }
    foreach ($e in @($r.Startup | Sort-Object @{ Expression = { -@($_.Flags).Count } }, Name)) {
        $item = New-Object System.Windows.Forms.ListViewItem $e.Name
        [void]$item.SubItems.Add((@($e.Flags) -join ", "))
        [void]$item.SubItems.Add("$($kinds[$e.Kind])$(if ($e.Scope -eq 'user') { ', you' } else { '' })")
        [void]$item.SubItems.Add($(if ($e.Publisher) { $e.Publisher } elseif ($e.Path -and (Test-Path -LiteralPath $e.Path)) { "Not signed" } else { "" }))
        [void]$item.SubItems.Add("$($e.Command)")
        if (@($e.Flags).Count) { $item.ForeColor = $Red }
        $item.Tag = $e
        [void]$ui.Startup.Items.Add($item)
    }
    $ui.Startup.EndUpdate()

    $ui.StartupOff.BeginUpdate()
    $ui.StartupOff.Items.Clear()
    foreach ($o in Get-AttackStartupOff) {
        $item = New-Object System.Windows.Forms.ListViewItem $o.Name
        [void]$item.SubItems.Add("$($kinds[$o.Kind])")
        [void]$item.SubItems.Add($(try { ([datetime]$o.At).ToString("g") } catch { "" }))
        [void]$item.SubItems.Add("$($o.Location)")
        $item.Tag = $o
        [void]$ui.StartupOff.Items.Add($item)
    }
    $ui.StartupOff.EndUpdate()
}

function Fill-AttackQuarantine {
    $ui = $script:AttackUi
    if (-not $ui.Form -or $ui.Form.IsDisposed) { return }
    $ui.Quar.BeginUpdate()
    $ui.Quar.Items.Clear()
    foreach ($q in @(Read-AttackFileList $AttackQIndex | Sort-Object { $_.At } -Descending)) {
        $item = New-Object System.Windows.Forms.ListViewItem ([IO.Path]::GetFileName($q.Path))
        [void]$item.SubItems.Add($(try { ([datetime]$q.At).ToString("g") } catch { "" }))
        [void]$item.SubItems.Add("$($q.Path)")
        [void]$item.SubItems.Add("$($q.Sha256)")
        $item.Tag = $q
        [void]$ui.Quar.Items.Add($item)
    }
    $ui.Quar.EndUpdate()
}

function Fill-AttackSettings {
    $ui = $script:AttackUi
    if (-not $ui.Form -or $ui.Form.IsDisposed) { return }
    $fixes = @{ dns = "Point at FierSec"; hosts = "Reset file"; proxy = "Remove proxy"; winhttp = "Remove proxy"; firewall = "Turn rule off"
                exit = "When it ends"; "agh-upstream" = "FierSec's servers"; "agh-allow" = "Remove rules" }
    $ui.Settings.BeginUpdate()
    $ui.Settings.Items.Clear()
    $open = @(Get-AttackOpenFindings)
    foreach ($x in $open) {
        $item = New-Object System.Windows.Forms.ListViewItem $x.Title
        [void]$item.SubItems.Add("$($x.Detail)")
        [void]$item.SubItems.Add("$($fixes[$x.Fix])")
        $item.ForeColor = $Red
        $item.Tag = $x
        [void]$ui.Settings.Items.Add($item)
    }
    $ui.Settings.EndUpdate()
    $s = $script:AttackScan.Settings
    $ui.SetNote.Text = if (-not $s) { "Checking..." }
        elseif ($open.Count) { "$($open.Count) setting(s) differ from what FierSec sets up. Fix them, or Keep the ones you set up yourself. Suspicious firewall rules you don't keep stay off when Attack Mode ends. Checked at $($s.At.ToString('t'))." }
        else { "DNS, proxy, hosts file, firewall rules and FierSec's DNS servers all match what FierSec sets up. Checked at $($s.At.ToString('t'))." }
}
