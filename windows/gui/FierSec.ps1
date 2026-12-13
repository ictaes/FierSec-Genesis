<#
.SYNOPSIS
  FierSec Genesis tray app. Shows whether ad and malware blocking is on,
  lets you turn it off or pause it, shows what was blocked, and connects or
  disconnects the WireGuard VPN.

  Runs as your normal user. Actions that need Administrator rights (VPN on
  or off, starting the blocking service) go through a UAC prompt.

  Started by the shortcut that install-gui.ps1 creates. To run it by hand:
    powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File .\FierSec.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

# ---------- One copy only ----------
$createdNew = $false
$script:Mutex = New-Object System.Threading.Mutex($true, "Local\FierSecGenesisTray", [ref]$createdNew)
if (-not $createdNew) { exit 0 }

$AppName      = "FierSec Genesis"
$AdminHelper  = Join-Path $PSScriptRoot "fiersec-admin.ps1"
$SettingsDir  = Join-Path $env:APPDATA "FierSec"
$SettingsFile = Join-Path $SettingsDir "gui.json"
$PauseMinutes = 5
$PollSeconds  = 3

# ---------- Settings (password encrypted for this Windows user with DPAPI) ----------
function Load-Settings {
    $s = [pscustomobject]@{ Panel = "http://127.0.0.1:3080"; User = "admin"; Password = ""; Tunnel = "FierSec" }
    if (Test-Path $SettingsFile) {
        try {
            $saved = Get-Content $SettingsFile -Raw | ConvertFrom-Json
            foreach ($k in "Panel", "User", "Tunnel") { if ($saved.$k) { $s.$k = $saved.$k } }
            if ($saved.Password) {
                $secure = ConvertTo-SecureString $saved.Password
                $s.Password = [Runtime.InteropServices.Marshal]::PtrToStringBSTR(
                    [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
            }
        } catch { }
    }
    return $s
}

function Save-Settings($s) {
    New-Item -ItemType Directory -Path $SettingsDir -Force | Out-Null
    $enc = ""
    if ($s.Password) { $enc = ConvertTo-SecureString $s.Password -AsPlainText -Force | ConvertFrom-SecureString }
    [pscustomobject]@{ Panel = $s.Panel; User = $s.User; Password = $enc; Tunnel = $s.Tunnel } |
        ConvertTo-Json | Set-Content $SettingsFile
}

$script:Settings = Load-Settings

# ---------- AdGuard Home API (localhost only, never through a proxy) ----------
function Invoke-Agh([string]$Method, [string]$Path, $Body = $null) {
    $req = [Net.HttpWebRequest]::Create("$($script:Settings.Panel)/control/$Path")
    $req.Method = $Method
    $req.Proxy = $null
    $req.Timeout = 3000
    $req.ReadWriteTimeout = 3000
    $pair = "$($script:Settings.User):$($script:Settings.Password)"
    $req.Headers["Authorization"] = "Basic " + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($pair))
    if ($null -ne $Body) {
        $bytes = [Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Compress))
        $req.ContentType = "application/json"
        $req.ContentLength = $bytes.Length
        $stream = $req.GetRequestStream(); $stream.Write($bytes, 0, $bytes.Length); $stream.Close()
    }
    $resp = $req.GetResponse()
    try {
        $isJson = $resp.ContentType -like "*json*"
        $text = (New-Object IO.StreamReader($resp.GetResponseStream())).ReadToEnd()
    } finally { $resp.Close() }
    if ($isJson -and $text.Trim()) { return $text | ConvertFrom-Json }   # some calls just answer "OK"
}

# Returns "ok", "auth" (wrong password) or "down" (not reachable).
function Get-AghError($err) {
    $ex = $err.Exception
    while ($ex -and -not ($ex -is [Net.WebException])) { $ex = $ex.InnerException }
    if ($ex -and $ex.Response -and [int]$ex.Response.StatusCode -in 401, 403) { return "auth" }
    return "down"
}

# ---------- Elevated actions ----------
function Invoke-Admin([string]$Action, [string]$Tunnel = "") {
    $argList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", "`"$AdminHelper`"", "-Action", $Action)
    if ($Tunnel) { $argList += @("-Tunnel", $Tunnel) }
    try {
        $p = Start-Process -FilePath "powershell.exe" -ArgumentList $argList -Verb RunAs -Wait -PassThru -WindowStyle Hidden
        return $p.ExitCode
    } catch {
        return -1   # UAC prompt was declined
    }
}

# ---------- Icons (drawn here, so there are no image files to ship) ----------
function New-ShieldIcon([System.Drawing.Color]$color) {
    $bmp = New-Object System.Drawing.Bitmap 32, 32
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = "AntiAlias"
    $pts = [System.Drawing.Point[]]@(
        (New-Object System.Drawing.Point 16, 1), (New-Object System.Drawing.Point 29, 6),
        (New-Object System.Drawing.Point 28, 17), (New-Object System.Drawing.Point 16, 31),
        (New-Object System.Drawing.Point 4, 17), (New-Object System.Drawing.Point 3, 6))
    $g.FillPolygon((New-Object System.Drawing.SolidBrush $color), $pts)
    $pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::White), 3
    $g.DrawLines($pen, [System.Drawing.Point[]]@(
        (New-Object System.Drawing.Point 10, 16), (New-Object System.Drawing.Point 14, 21),
        (New-Object System.Drawing.Point 22, 11)))
    $g.Dispose()
    return [System.Drawing.Icon]::FromHandle($bmp.GetHicon())
}
$Green  = [System.Drawing.Color]::FromArgb(22, 163, 74)
$Amber  = [System.Drawing.Color]::FromArgb(217, 119, 6)
$Red    = [System.Drawing.Color]::FromArgb(220, 38, 38)
$Grey   = [System.Drawing.Color]::FromArgb(107, 114, 128)
$Icons = @{ on = (New-ShieldIcon $Green); paused = (New-ShieldIcon $Amber); off = (New-ShieldIcon $Red); unknown = (New-ShieldIcon $Grey) }

# ---------- Window ----------
$font     = New-Object System.Drawing.Font("Segoe UI", 9)
$fontBig  = New-Object System.Drawing.Font("Segoe UI Semibold", 13)
$fontHead = New-Object System.Drawing.Font("Segoe UI Semibold", 10)

$form = New-Object System.Windows.Forms.Form
$form.Text = $AppName
$form.Icon = $Icons.unknown
$form.Font = $font
$form.FormBorderStyle = "FixedSingle"
$form.MaximizeBox = $false
$form.StartPosition = "CenterScreen"
$form.ClientSize = New-Object System.Drawing.Size 380, 490
$form.BackColor = [System.Drawing.Color]::White

function Add-Control($parent, $type, [int]$x, [int]$y, [int]$w, [int]$h, [string]$text = "") {
    $c = New-Object "System.Windows.Forms.$type"
    $c.Location = New-Object System.Drawing.Point $x, $y
    $c.Size = New-Object System.Drawing.Size $w, $h
    if ($text) { $c.Text = $text }
    $parent.Controls.Add($c)
    return $c
}

# Protection
$grpProt = Add-Control $form "GroupBox" 12 10 356 142 "Ad and malware blocking"
$grpProt.Font = $fontHead
$lblProt = Add-Control $grpProt "Label" 14 26 330 28 "Checking..."
$lblProt.Font = $fontBig
$lblProtDetail = Add-Control $grpProt "Label" 14 54 330 20 ""
$lblProtDetail.Font = $font
$btnToggle = Add-Control $grpProt "Button" 14 80 105 28 "Turn off"
$btnPause  = Add-Control $grpProt "Button" 125 80 105 28 "Pause $PauseMinutes min"
$btnPanel  = Add-Control $grpProt "Button" 236 80 105 28 "Open panel"
foreach ($b in $btnToggle, $btnPause, $btnPanel) { $b.Font = $font }
$lnkWifi = Add-Control $grpProt "LinkLabel" 14 116 330 20 "Wi-Fi login page won't load? Use normal DNS for $PauseMinutes min"
$lnkWifi.Font = $font

# Stats
$grpStats = Add-Control $form "GroupBox" 12 160 356 190 "Blocked"
$grpStats.Font = $fontHead
$lblStats = Add-Control $grpStats "Label" 14 24 330 54 ""
$lblStats.Font = $font
$lblTop = Add-Control $grpStats "Label" 14 80 330 18 "Most blocked:"
$lblTop.Font = $font
$lstTop = Add-Control $grpStats "ListBox" 14 100 328 80
$lstTop.Font = $font
$lstTop.BorderStyle = "None"
$lstTop.SelectionMode = "None"

# VPN
$grpVpn = Add-Control $form "GroupBox" 12 358 356 92 "VPN"
$grpVpn.Font = $fontHead
$lblVpn = Add-Control $grpVpn "Label" 14 24 330 24 "Checking..."
$lblVpn.Font = $fontBig
$btnVpn = Add-Control $grpVpn "Button" 14 54 105 28 "Connect"
$btnVpn.Font = $font
$lblTunnel = Add-Control $grpVpn "Label" 128 60 214 20 ""
$lblTunnel.Font = $font
$lblTunnel.ForeColor = $Grey

$lnkSettings = Add-Control $form "LinkLabel" 12 462 120 20 "Settings"
$lblUpdated = Add-Control $form "Label" 160 462 208 20 ""
$lblUpdated.TextAlign = "MiddleRight"
$lblUpdated.ForeColor = $Grey

# ---------- Tray ----------
$tray = New-Object System.Windows.Forms.NotifyIcon
$tray.Icon = $Icons.unknown
$tray.Text = $AppName
$tray.Visible = $true

$menu = New-Object System.Windows.Forms.ContextMenuStrip
$miOpen   = $menu.Items.Add("Open FierSec")
$miOpen.Font = New-Object System.Drawing.Font($miOpen.Font, [System.Drawing.FontStyle]::Bold)
[void]$menu.Items.Add("-")
$miToggle = $menu.Items.Add("Turn blocking off")
$miPause  = $menu.Items.Add("Pause blocking for $PauseMinutes minutes")
$miWifi   = $menu.Items.Add("Wi-Fi login page: normal DNS for $PauseMinutes minutes")
$miVpn    = $menu.Items.Add("Connect VPN")
[void]$menu.Items.Add("-")
$miPanel  = $menu.Items.Add("Open AdGuard Home panel")
$miExit   = $menu.Items.Add("Exit")
$tray.ContextMenuStrip = $menu

# ---------- State ----------
$script:State = @{ agh = "unknown"; protection = $null; dnsRouted = $true; pausedMs = 0; vpn = "unknown"; lastAgh = $null; lastVpn = $null; settingsAsked = $false }

function Get-VpnState {
    $svc = Get-Service -Name "WireGuardTunnel`$$($script:Settings.Tunnel)" -ErrorAction SilentlyContinue
    if (-not $svc) { return "off" }
    switch ($svc.Status) {
        "Running"      { return "on" }
        "StartPending" { return "connecting" }
        "StopPending"  { return "disconnecting" }
        default        { return "off" }
    }
}

# True when every connected network adapter sends DNS to FierSec. It isn't
# during a Wi-Fi login pause, or if the watchdog fell back to normal DNS.
function Test-DnsRouted {
    try {
        foreach ($nic in Get-NetAdapter | Where-Object { $_.Status -eq "Up" -and $_.InterfaceDescription -notmatch "WireGuard|Wintun" }) {
            $servers = @((Get-DnsClientServerAddress -InterfaceIndex $nic.ifIndex).ServerAddresses)
            if ($servers -notcontains "127.0.0.1") { return $false }
        }
    } catch { }
    return $true
}

function Format-Count([long]$n) { return $n.ToString("N0") }

function Update-Ui {
    $st = $script:State

    # Protection
    switch ($st.agh) {
        "down" {
            $lblProt.Text = "Not running"; $lblProt.ForeColor = $Red
            $lblProtDetail.Text = "The blocking service is stopped. Click Start to turn it back on."
            $btnToggle.Text = "Start"; $btnToggle.Enabled = $true; $btnPause.Enabled = $false
            $icon = "off"; $tip = "FierSec: blocking NOT running"
        }
        "auth" {
            $lblProt.Text = "Sign-in needed"; $lblProt.ForeColor = $Amber
            $lblProtDetail.Text = "Open Settings and enter the AdGuard Home password."
            $btnToggle.Text = "Settings"; $btnToggle.Enabled = $true; $btnPause.Enabled = $false
            $icon = "unknown"; $tip = "FierSec: sign-in needed"
        }
        "ok" {
            if ($st.protection -and -not $st.dnsRouted) {
                $lblProt.Text = "Not in use"; $lblProt.ForeColor = $Amber
                $lblProtDetail.Text = "Windows is using normal DNS (Wi-Fi login pause or failsafe)."
                $btnToggle.Text = "Turn off"; $btnPause.Enabled = $true
                $icon = "paused"; $tip = "FierSec: not in use right now"
            } elseif ($st.protection) {
                $lblProt.Text = "On"; $lblProt.ForeColor = $Green
                $lblProtDetail.Text = "Ads, trackers, malware and phishing are blocked."
                $btnToggle.Text = "Turn off"; $btnPause.Enabled = $true
                $icon = "on"; $tip = "FierSec: protected"
            } elseif ($st.pausedMs -gt 0) {
                $left = [TimeSpan]::FromMilliseconds($st.pausedMs)
                $lblProt.Text = "Paused"; $lblProt.ForeColor = $Amber
                $lblProtDetail.Text = "Back on automatically in {0}:{1:00}." -f [int][Math]::Floor($left.TotalMinutes), $left.Seconds
                $btnToggle.Text = "Turn on"; $btnPause.Enabled = $false
                $icon = "paused"; $tip = "FierSec: paused"
            } else {
                $lblProt.Text = "Off"; $lblProt.ForeColor = $Red
                $lblProtDetail.Text = "Nothing is being blocked."
                $btnToggle.Text = "Turn on"; $btnPause.Enabled = $false
                $icon = "off"; $tip = "FierSec: blocking OFF"
            }
            $btnToggle.Enabled = $true
        }
        default {
            $lblProt.Text = "Checking..."; $lblProt.ForeColor = $Grey
            $icon = "unknown"; $tip = $AppName
        }
    }
    $miToggle.Text = if ($st.agh -eq "ok" -and -not $st.protection) { "Turn blocking on" } elseif ($st.agh -eq "down") { "Start blocking service" } else { "Turn blocking off" }
    $miToggle.Enabled = $st.agh -in "ok", "down"
    $miPause.Enabled = $btnPause.Enabled -and $st.agh -eq "ok"

    # VPN
    switch ($st.vpn) {
        "on"            { $lblVpn.Text = "Connected";      $lblVpn.ForeColor = $Green; $btnVpn.Text = "Disconnect" }
        "connecting"    { $lblVpn.Text = "Connecting...";  $lblVpn.ForeColor = $Amber; $btnVpn.Text = "Disconnect" }
        "disconnecting" { $lblVpn.Text = "Disconnecting..."; $lblVpn.ForeColor = $Amber; $btnVpn.Text = "Connect" }
        default         { $lblVpn.Text = "Not connected";  $lblVpn.ForeColor = $Grey;  $btnVpn.Text = "Connect" }
    }
    $lblTunnel.Text = "Tunnel: $($script:Settings.Tunnel)"
    $miVpn.Text = if ($st.vpn -in "on", "connecting") { "Disconnect VPN" } else { "Connect VPN" }
    if ($st.vpn -eq "on") { $tip += ", VPN on" }

    $form.Icon = $Icons[$icon]
    $tray.Icon = $Icons[$icon]
    $tray.Text = $tip.Substring(0, [Math]::Min(63, $tip.Length))   # tray tooltip limit
    $lblUpdated.Text = "Updated " + (Get-Date).ToString("HH:mm:ss")
}

function Update-Stats {
    try {
        $s = Invoke-Agh GET "stats"
        $blocked = [long]$s.num_blocked_filtering + [long]$s.num_replaced_safebrowsing + [long]$s.num_replaced_parental
        $total = [long]$s.num_dns_queries
        $pct = if ($total -gt 0) { [Math]::Round(100.0 * $blocked / $total, 1) } else { 0 }
        $period = if ($s.time_units -eq "days") { "in the stats period" } else { "in the last 24 hours" }
        $lblStats.Text = "{0} of {1} lookups blocked ({2}%) {3}.`n{4} malware or phishing sites stopped." -f `
            (Format-Count $blocked), (Format-Count $total), $pct, $period, (Format-Count $s.num_replaced_safebrowsing)
        $lstTop.BeginUpdate(); $lstTop.Items.Clear()
        foreach ($entry in @($s.top_blocked_domains | Select-Object -First 5)) {
            foreach ($p in $entry.PSObject.Properties) { [void]$lstTop.Items.Add(("{0}  ({1})" -f $p.Name, (Format-Count $p.Value))) }
        }
        $lstTop.EndUpdate()
    } catch {
        $lblStats.Text = "Stats aren't available right now."
        $lstTop.Items.Clear()
    }
}

function Notify([string]$text, [System.Windows.Forms.ToolTipIcon]$kind = "Warning") {
    $tray.ShowBalloonTip(5000, $AppName, $text, $kind)
}

function Refresh-All([switch]$WithStats) {
    $st = $script:State
    try {
        $status = Invoke-Agh GET "status"
        $st.agh = "ok"
        $st.protection = [bool]$status.protection_enabled
        $st.pausedMs = [long]$status.protection_disabled_duration
    } catch {
        $st.agh = Get-AghError $_
    }
    $st.vpn = Get-VpnState
    $st.dnsRouted = Test-DnsRouted

    # Warn once when protection drops without the user asking for it.
    $now = if ($st.agh -eq "ok") { if ($st.protection) { "on" } else { "off" } } else { $st.agh }
    if ($st.lastAgh -eq "on" -and $now -eq "down") { Notify "Blocking stopped running. Your PC isn't protected. Open FierSec to start it again." }
    $userActedRecently = ((Get-Date) - $script:VpnActionAt).TotalSeconds -lt 20
    if ($st.lastVpn -eq "on" -and $st.vpn -eq "off" -and -not $userActedRecently) { Notify "The VPN disconnected." }
    $st.lastAgh = $now; $st.lastVpn = $st.vpn

    if ($st.agh -eq "auth" -and -not $st.settingsAsked) {
        $st.settingsAsked = $true
        Show-Settings
        return
    }
    if ($WithStats -and $st.agh -eq "ok") { Update-Stats }
    Update-Ui
}

# ---------- Actions ----------
function Set-Protection([bool]$enabled, [int]$minutes = 0) {
    try {
        $body = @{ enabled = $enabled }
        if (-not $enabled -and $minutes -gt 0) { $body.duration = $minutes * 60 * 1000 }
        Invoke-Agh POST "protection" $body | Out-Null
    } catch {
        [System.Windows.Forms.MessageBox]::Show("Couldn't change blocking: $($_.Exception.Message)", $AppName, "OK", "Error") | Out-Null
    }
    Refresh-All
}

function Confirm-Off {
    $r = [System.Windows.Forms.MessageBox]::Show(
        "Turn off ad and malware blocking until you turn it back on?`n`nTip: Pause turns it back on by itself after $PauseMinutes minutes.",
        $AppName, "YesNo", "Warning")
    return $r -eq "Yes"
}

function Do-Toggle {
    switch ($script:State.agh) {
        "down" {
            $code = Invoke-Admin "start-adguard"
            if ($code -ne 0 -and $code -ne -1) {
                [System.Windows.Forms.MessageBox]::Show("Couldn't start the blocking service. Try running install.ps1 again.", $AppName, "OK", "Error") | Out-Null
            }
            Refresh-All -WithStats
        }
        "auth" { Show-Settings }
        "ok" {
            if ($script:State.protection) { if (Confirm-Off) { Set-Protection $false } }
            else { Set-Protection $true }
        }
    }
}

function Do-Vpn {
    $tunnel = $script:Settings.Tunnel
    $up = $script:State.vpn -notin "on", "connecting"
    if (-not $up) {
        $r = [System.Windows.Forms.MessageBox]::Show(
            "Disconnect the VPN?`n`nOn public Wi-Fi, others on that network can then see which sites you visit. If auto-connect is set up, it stays off until you join a different network.",
            $AppName, "YesNo", "Question")
        if ($r -ne "Yes") { return }
    }
    $script:VpnActionAt = Get-Date
    $code = Invoke-Admin $(if ($up) { "vpn-up" } else { "vpn-down" }) $tunnel
    $msg = switch ($code) {
        0  { $null }
        -1 { $null }   # user said no to the UAC prompt
        2  { "WireGuard isn't installed. Get it from wireguard.com/install, then import your tunnel." }
        3  { "There's no tunnel called '$tunnel' in the WireGuard app. Import your .conf file there first, or change the tunnel name in Settings." }
        4  { "'$tunnel' isn't a valid tunnel name. Change it in Settings." }
        default { "Couldn't change the VPN. Open the WireGuard app to see its log." }
    }
    if ($msg) { [System.Windows.Forms.MessageBox]::Show($msg, $AppName, "OK", "Error") | Out-Null }
    $script:VpnActionAt = Get-Date
    Refresh-All
}

function Do-WifiPause {
    $code = Invoke-Admin "pause-dns"
    if ($code -eq 0) {
        Notify "Normal DNS for $PauseMinutes minutes, so the Wi-Fi login page can load. Blocking comes back by itself." "Info"
    } elseif ($code -ne -1) {
        [System.Windows.Forms.MessageBox]::Show("Couldn't pause. This needs the FierSec watchdog from install.ps1.", $AppName, "OK", "Error") | Out-Null
    }
    Refresh-All
}

function Open-Panel { Start-Process $script:Settings.Panel }

function Show-Main {
    $form.Show()
    $form.WindowState = "Normal"
    $form.Activate()
    Refresh-All -WithStats
}

function Show-Settings {
    if ($script:InDialog) { return }
    $script:InDialog = $true
    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text = "$AppName settings"
    $dlg.Font = $font
    $dlg.FormBorderStyle = "FixedDialog"
    $dlg.MaximizeBox = $false; $dlg.MinimizeBox = $false
    $dlg.StartPosition = "CenterScreen"
    $dlg.ClientSize = New-Object System.Drawing.Size 360, 230
    $dlg.TopMost = $true

    $y = 14
    $fields = @{}
    foreach ($f in @(
        @{ k = "User";     l = "AdGuard Home user" },
        @{ k = "Password"; l = "AdGuard Home password" },
        @{ k = "Panel";    l = "Panel address" },
        @{ k = "Tunnel";   l = "WireGuard tunnel name" })) {
        [void](Add-Control $dlg "Label" 14 ($y + 3) 150 20 $f.l)
        $tb = Add-Control $dlg "TextBox" 170 $y 175 24
        $tb.Text = $script:Settings.($f.k)
        if ($f.k -eq "Password") { $tb.UseSystemPasswordChar = $true }
        $fields[$f.k] = $tb
        $y += 34
    }
    $note = Add-Control $dlg "Label" 14 $y 330 32 "The password is the one install.ps1 printed. It's stored encrypted, readable only by your Windows account."
    $note.ForeColor = $Grey
    $ok = Add-Control $dlg "Button" 170 190 85 28 "Save"
    $cancel = Add-Control $dlg "Button" 260 190 85 28 "Cancel"
    $dlg.AcceptButton = $ok; $dlg.CancelButton = $cancel
    $ok.DialogResult = "OK"; $cancel.DialogResult = "Cancel"

    if ($dlg.ShowDialog() -eq "OK") {
        $panel = $fields.Panel.Text.Trim().TrimEnd("/")
        # Only allow this PC, so the password never leaves it.
        if ($panel -notmatch '^http://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$') {
            [System.Windows.Forms.MessageBox]::Show("The panel address must be on this PC, like http://127.0.0.1:3080.", $AppName, "OK", "Error") | Out-Null
        } elseif ($fields.Tunnel.Text.Trim() -notmatch '^[A-Za-z0-9_=+.-]{1,32}$') {
            [System.Windows.Forms.MessageBox]::Show("Tunnel names use letters, numbers and _ = + . - only.", $AppName, "OK", "Error") | Out-Null
        } else {
            $script:Settings.User = $fields.User.Text.Trim()
            $script:Settings.Password = $fields.Password.Text
            $script:Settings.Panel = $panel
            $script:Settings.Tunnel = $fields.Tunnel.Text.Trim()
            Save-Settings $script:Settings
            $script:State.settingsAsked = $false
        }
    }
    $dlg.Dispose()
    $script:InDialog = $false
    Refresh-All -WithStats
}

# ---------- Wire up events ----------
$btnToggle.Add_Click({ Do-Toggle })
$btnPause.Add_Click({ Set-Protection $false $PauseMinutes })
$btnPanel.Add_Click({ Open-Panel })
$btnVpn.Add_Click({ Do-Vpn })
$lnkSettings.Add_LinkClicked({ Show-Settings })
$lnkWifi.Add_LinkClicked({ Do-WifiPause })
$miWifi.Add_Click({ Do-WifiPause })

$miOpen.Add_Click({ Show-Main })
$miToggle.Add_Click({ Do-Toggle })
$miPause.Add_Click({ Set-Protection $false $PauseMinutes })
$miVpn.Add_Click({ Do-Vpn })
$miPanel.Add_Click({ Open-Panel })
$miExit.Add_Click({
    $script:Exiting = $true
    $tray.Visible = $false
    $form.Close()
    [System.Windows.Forms.Application]::Exit()
})
$tray.Add_MouseDoubleClick({ Show-Main })

# Closing the window hides it to the tray; Exit in the tray menu quits.
$form.Add_FormClosing({
    param($sender, $e)
    if (-not $script:Exiting -and $e.CloseReason -eq "UserClosing") { $e.Cancel = $true; $form.Hide() }
})

$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = $PollSeconds * 1000
$script:Tick = 0
$timer.Add_Tick({
    if ($script:InDialog) { return }
    $script:Tick++
    # Status every few seconds; stats every 30 seconds, and only while the window is open.
    $withStats = $form.Visible -and ($script:Tick % 10 -eq 0)
    Refresh-All -WithStats:$withStats
})

# ---------- Start ----------
$script:VpnActionAt = [datetime]::MinValue
$script:InDialog = $false
$script:Exiting = $false
if (-not $script:Settings.Password) { Show-Settings } else { Refresh-All -WithStats }
$timer.Start()
$ctx = New-Object System.Windows.Forms.ApplicationContext
[System.Windows.Forms.Application]::Run($ctx)
$timer.Stop()
$tray.Dispose()
$script:Mutex.ReleaseMutex()
