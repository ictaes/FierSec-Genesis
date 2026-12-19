<#
.SYNOPSIS
  FierSec Genesis tray app. Shows whether ad and malware blocking is on,
  lets you turn it off or pause it, shows what was blocked, and connects or
  disconnects the WireGuard VPN. Also shows which apps are online and
  blocks any of them with Windows Firewall (see firewall.ps1). Spots the
  NordVPN app and works alongside it (see nordvpn-ui.ps1).

  Runs as your normal user. Actions that need Administrator rights (VPN on
  or off, starting the blocking service, security checkup fixes) go through
  a UAC prompt.

  Started by the shortcuts that install-gui.ps1 creates. To run it by hand:
    powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File .\FierSec.ps1
  -Background starts it in the tray without opening the window (used at
  sign-in). Starting it again while it runs opens the running copy.
#>
[CmdletBinding()]
param([switch]$Background)

$ErrorActionPreference = "Stop"
$LogFile = Join-Path $env:LOCALAPPDATA "FierSec\app-error.log"

# The app has no console, so write any crash to a log and say so.
trap {
    $text = "$(Get-Date -Format s) $($_.Exception.Message)`r`n$($_.InvocationInfo.PositionMessage)`r`n$($_.ScriptStackTrace)`r`n"
    try {
        New-Item -ItemType Directory -Path (Split-Path $LogFile) -Force | Out-Null
        Add-Content -Path $LogFile -Value $text
    } catch { }
    try {
        Add-Type -AssemblyName System.Windows.Forms
        [void][System.Windows.Forms.MessageBox]::Show("FierSec couldn't start:`n`n$($_.Exception.Message)`n`nDetails were saved to $LogFile", "FierSec Genesis", "OK", "Error")
    } catch { }
    exit 1
}
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

# Sharp text on high-DPI screens, and a dark title bar in dark mode.
$script:Native = $null
try {
    $script:Native = Add-Type -Name FierSecNative -Namespace FierSec -PassThru -MemberDefinition @"
[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
[System.Runtime.InteropServices.DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(System.IntPtr hwnd, int attr, ref int value, int size);
public static void DarkTitleBar(System.IntPtr hwnd) { int on = 1; DwmSetWindowAttribute(hwnd, 20, ref on, 4); }
"@
    [void]$script:Native::SetProcessDPIAware()
} catch { }

# ---------- One copy only; starting it again opens the running copy ----------
$script:ShowSignal = New-Object System.Threading.EventWaitHandle($false, "AutoReset", "Local\FierSecGenesisShow")
$createdNew = $false
$script:Mutex = New-Object System.Threading.Mutex($true, "Local\FierSecGenesisTray", [ref]$createdNew)
if (-not $createdNew) {
    if (-not $Background) { [void]$script:ShowSignal.Set() }
    exit 0
}

$AppName      = "FierSec Genesis"
$AdminHelper  = Join-Path $PSScriptRoot "fiersec-admin.ps1"
$SettingsDir  = Join-Path $env:APPDATA "FierSec"
$SettingsFile = Join-Path $SettingsDir "gui.json"
$PauseMinutes = 5
$PollSeconds  = 3
$UpdateRepo   = "ictaes/FierSec-Genesis"   # new versions come from this repo's GitHub Releases
$UninstallKey = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\FierSecGenesis"
# Optional add-on, downloaded separately (AskFierSec-Setup.exe). Its entries only show when it's installed.
$AssistantScript = Join-Path $env:ProgramFiles "FierSec\Assistant\AskFierSec.ps1"

# ---------- Settings (password encrypted for this Windows user with DPAPI) ----------
function Load-Settings {
    $s = [pscustomobject]@{ Panel = "http://127.0.0.1:3080"; User = "admin"; Password = ""; Tunnel = "FierSec"; Window = "Standard" }
    if (Test-Path $SettingsFile) {
        try {
            $saved = Get-Content $SettingsFile -Raw | ConvertFrom-Json
            foreach ($k in "Panel", "User", "Tunnel") { if ($saved.$k) { $s.$k = $saved.$k } }
            if ($saved.Window -eq "Maximized") { $s.Window = "Maximized" }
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
    [pscustomobject]@{ Panel = $s.Panel; User = $s.User; Password = $enc; Tunnel = $s.Tunnel; Window = $s.Window } |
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
function Invoke-Admin([string]$Action, [string]$Tunnel = "", [string[]]$Extra = @()) {
    $argList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", "`"$AdminHelper`"", "-Action", $Action)
    if ($Tunnel) { $argList += @("-Tunnel", $Tunnel) }
    $argList += $Extra
    try {
        $p = Start-Process -FilePath "powershell.exe" -ArgumentList $argList -Verb RunAs -Wait -PassThru -WindowStyle Hidden
        return $p.ExitCode
    } catch {
        return -1   # UAC prompt was declined
    }
}


# ---------- Theme: follows Windows light or dark mode ----------
$script:Dark = $false
try {
    $v = Get-ItemPropertyValue "HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize" "AppsUseLightTheme" -ErrorAction Stop
    $script:Dark = ($v -eq 0)
} catch { }

function Rgb([int]$r, [int]$g, [int]$b) { return [System.Drawing.Color]::FromArgb($r, $g, $b) }
$Green = Rgb 22 163 74
$Amber = Rgb 217 119 6
$Red   = Rgb 220 38 38
$Grey  = Rgb 107 114 128
$Blue  = Rgb 37 99 235
$White = [System.Drawing.Color]::White
if ($script:Dark) {
    $C = @{ Bg = (Rgb 17 19 24); Card = (Rgb 28 31 38); Text = (Rgb 243 244 246); Muted = (Rgb 156 163 175); Border = (Rgb 42 46 55); Track = (Rgb 42 46 55); Hover = (Rgb 38 42 51); Side = (Rgb 22 24 30); Select = (Rgb 34 38 46) }
} else {
    $C = @{ Bg = (Rgb 243 244 246); Card = $White; Text = (Rgb 17 24 39); Muted = (Rgb 107 114 128); Border = (Rgb 229 231 235); Track = (Rgb 229 231 235); Hover = (Rgb 243 244 246); Side = (Rgb 232 234 238); Select = $White }
}

# ---------- Shield artwork (drawn here, so there are no image files to ship) ----------
# The mark inside differs by state (tick, pause bars, cross, dash), so the
# state is clear without relying on colour alone.
function New-ShieldBitmap([int]$size, [System.Drawing.Color]$fill, [System.Drawing.Color]$ink, [string]$mark) {
    $bmp = New-Object System.Drawing.Bitmap $size, $size
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = "AntiAlias"
    $s = $size / 32.0
    function P([double]$x, [double]$y) { New-Object System.Drawing.PointF ([float]($x * $s)), ([float]($y * $s)) }
    $g.FillPolygon((New-Object System.Drawing.SolidBrush $fill), [System.Drawing.PointF[]]@(
        (P 16 1), (P 29 5.5), (P 28 17), (P 16 31), (P 4 17), (P 3 5.5)))
    $pen = New-Object System.Drawing.Pen $ink, ([float](3 * $s))
    $pen.StartCap = "Round"; $pen.EndCap = "Round"; $pen.LineJoin = "Round"
    switch ($mark) {
        "tick"  { $g.DrawLines($pen, [System.Drawing.PointF[]]@((P 10.5 16), (P 14.5 20.5), (P 21.5 11.5))) }
        "pause" { $g.DrawLine($pen, (P 13 11), (P 13 21)); $g.DrawLine($pen, (P 19 11), (P 19 21)) }
        "cross" { $g.DrawLine($pen, (P 11.5 11.5), (P 20.5 20.5)); $g.DrawLine($pen, (P 20.5 11.5), (P 11.5 20.5)) }
        "alert" { $g.DrawLine($pen, (P 16 9.5), (P 16 17.5)); $g.FillEllipse((New-Object System.Drawing.SolidBrush $ink), [float](14.3 * $s), [float](21 * $s), [float](3.4 * $s), [float](3.4 * $s)) }
        default { $g.DrawLine($pen, (P 11.5 16), (P 20.5 16)) }
    }
    $g.Dispose()
    return $bmp
}
$Looks = @{
    on      = @{ Color = $Green; Mark = "tick" }
    paused  = @{ Color = $Amber; Mark = "pause" }
    off     = @{ Color = $Red;   Mark = "cross" }
    unknown = @{ Color = $Grey;  Mark = "dash" }
    attack  = @{ Color = $Red;   Mark = "alert" }   # Liminary Attack Mode
}
$Icons = @{}; $HeroArt = @{}
foreach ($k in $Looks.Keys) {
    $Icons[$k]   = [System.Drawing.Icon]::FromHandle((New-ShieldBitmap 32 $Looks[$k].Color $White $Looks[$k].Mark).GetHicon())
    $HeroArt[$k] = New-ShieldBitmap 52 $White $Looks[$k].Color $Looks[$k].Mark
}

# ---------- Building blocks ----------
$FontFace = "Segoe UI"
function New-Font([float]$size, [string]$style = "Regular", [string]$face = $FontFace) {
    return New-Object System.Drawing.Font($face, $size, [System.Drawing.FontStyle]$style)
}
$font      = New-Font 9
$fontSmall = New-Font 8.25
$fontTitle = New-Font 15 "Regular" "Segoe UI Semibold"
$fontNum   = New-Font 16 "Regular" "Segoe UI Semibold"
$fontHead  = New-Font 10.5 "Regular" "Segoe UI Semibold"

function Add-Control($parent, $type, [int]$x, [int]$y, [int]$w, [int]$h, [string]$text = "") {
    $c = New-Object "System.Windows.Forms.$type"
    $c.Location = New-Object System.Drawing.Point $x, $y
    $c.Size = New-Object System.Drawing.Size $w, $h
    if ($text) { $c.Text = $text }
    $parent.Controls.Add($c)
    return $c
}

function Add-Label($parent, [int]$x, [int]$y, [int]$w, [int]$h, [string]$text, $fnt = $font, $color = $C.Text) {
    $l = Add-Control $parent "Label" $x $y $w $h $text
    $l.Font = $fnt; $l.ForeColor = $color; $l.BackColor = [System.Drawing.Color]::Transparent
    $l.AutoEllipsis = $true
    return $l
}

# ---------- Rounded shapes ----------
function New-RoundPath([single]$x, [single]$y, [single]$w, [single]$h, [single]$r) {
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = [Math]::Min($r * 2, [Math]::Min($w, $h))
    if ($d -le 0) { $path.AddRectangle((New-Object System.Drawing.RectangleF $x, $y, $w, $h)); return $path }
    $path.AddArc($x, $y, $d, $d, 180, 90)
    $path.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
    $path.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
    $path.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    return $path
}
function Shade([System.Drawing.Color]$c, [int]$by) {
    $f = { param($v) [Math]::Max(0, [Math]::Min(255, $v + $by)) }
    return [System.Drawing.Color]::FromArgb((& $f $c.R), (& $f $c.G), (& $f $c.B))
}
function Mix([System.Drawing.Color]$a, [System.Drawing.Color]$b, [double]$t) {
    return [System.Drawing.Color]::FromArgb([int]($a.R + ($b.R - $a.R) * $t), [int]($a.G + ($b.G - $a.G) * $t), [int]($a.B + ($b.B - $a.B) * $t))
}

$CardRadius = 10
$script:CardSet = @{}       # cards, so their parent can draw smooth corners
$script:HookedParents = @{}

# A card's own corners are clipped (which looks jagged), so its parent also
# draws a smooth, anti-aliased outline underneath every card it holds.
function Register-CardParent($parent) {
    if (-not $parent -or $script:HookedParents.ContainsKey($parent)) { return }
    $script:HookedParents[$parent] = $true
    $parent.Add_Paint({
        param($s, $e)
        try {
            $g = $e.Graphics
            $g.SmoothingMode = "AntiAlias"
            $fill = New-Object System.Drawing.SolidBrush $C.Card
            $pen = New-Object System.Drawing.Pen $C.Border
            foreach ($ch in $s.Controls) {
                if (-not $ch.Visible -or -not $script:CardSet.ContainsKey($ch)) { continue }
                $path = New-RoundPath ($ch.Left - 0.5) ($ch.Top - 0.5) $ch.Width $ch.Height ($CardRadius + 0.5)
                $g.FillPath($fill, $path); $g.DrawPath($pen, $path); $path.Dispose()
            }
            $fill.Dispose(); $pen.Dispose()
        } catch { }
    })
}

function Set-CardRegion($p) {
    $path = New-RoundPath 0 0 $p.Width $p.Height $CardRadius
    $p.Region = New-Object System.Drawing.Region $path
}

# A card with rounded corners and a 1px border.
function Add-Card($parent, [int]$x, [int]$y, [int]$w, [int]$h) {
    $p = Add-Control $parent "Panel" $x $y $w $h
    $p.BackColor = $C.Card
    $script:CardSet[$p] = $true
    Set-CardRegion $p
    Register-CardParent $parent
    $p.Add_SizeChanged({ param($s, $e) Set-CardRegion $s })
    $p.Add_ParentChanged({ param($s, $e) Register-CardParent $s.Parent })
    $p.Add_Paint({
        param($s, $e)
        try {
            $e.Graphics.SmoothingMode = "AntiAlias"
            $pen = New-Object System.Drawing.Pen $C.Border
            $path = New-RoundPath 0 0 ($s.Width - 1) ($s.Height - 1) $CardRadius
            $e.Graphics.DrawPath($pen, $path)
            $path.Dispose(); $pen.Dispose()
        } catch { }
    })
    return $p
}

# Rounded button, drawn by hand. Primary = filled with the accent colour;
# otherwise a quiet outlined button. Style lives in $script:BtnState, since
# other code uses the button's Tag.
$script:BtnState = @{}
function Add-Button($parent, [int]$x, [int]$y, [int]$w, [int]$h, [string]$text, [bool]$primary = $false) {
    $b = Add-Control $parent "Button" $x $y $w $h $text
    $b.FlatStyle = "Flat"
    $b.FlatAppearance.BorderSize = 0
    $b.Font = $font
    $b.Cursor = [System.Windows.Forms.Cursors]::Hand
    $b.UseVisualStyleBackColor = $false
    $script:BtnState[$b] = @{ Primary = $primary; Accent = $Blue; Hover = $false; Down = $false }
    $b.Add_MouseEnter({ param($s, $e) $script:BtnState[$s].Hover = $true; $s.Invalidate() })
    $b.Add_MouseLeave({ param($s, $e) $script:BtnState[$s].Hover = $false; $script:BtnState[$s].Down = $false; $s.Invalidate() })
    $b.Add_MouseDown({ param($s, $e) $script:BtnState[$s].Down = $true; $s.Invalidate() })
    $b.Add_MouseUp({ param($s, $e) $script:BtnState[$s].Down = $false; $s.Invalidate() })
    $b.Add_Paint({ param($s, $e) Paint-Button $s $e })
    Set-ButtonStyle $b $primary $Blue
    return $b
}

function Paint-Button($s, $e) {
    try {
        $st = $script:BtnState[$s]
        if (-not $st) { return }
        $g = $e.Graphics
        $g.SmoothingMode = "AntiAlias"
        $bg = $s.Parent.BackColor
        if ($bg.A -lt 255) { $bg = $C.Bg }
        $g.Clear($bg)
        if ($st.Primary) {
            $fill = $st.Accent
            if ($st.Down) { $fill = Shade $fill -36 } elseif ($st.Hover) { $fill = Shade $fill -18 }
            if (-not $s.Enabled) { $fill = Mix $fill $bg 0.55 }
            $ink = $White; $edge = $null
        } else {
            $fill = if ($st.Down) { Shade $C.Hover $(if ($script:Dark) { 10 } else { -10 }) } elseif ($st.Hover) { $C.Hover } else { $C.Card }
            if ($fill.ToArgb() -eq $bg.ToArgb() -and -not $st.Hover) { $fill = $C.Card }
            $ink = if ($s.Enabled) { $C.Text } else { $C.Muted }
            $edge = $C.Border
        }
        $path = New-RoundPath 0.5 0.5 ($s.Width - 1.5) ($s.Height - 1.5) 8
        $brush = New-Object System.Drawing.SolidBrush $fill
        $g.FillPath($brush, $path); $brush.Dispose()
        if ($edge) { $pen = New-Object System.Drawing.Pen $edge; $g.DrawPath($pen, $path); $pen.Dispose() }
        $path.Dispose()
        $flags = [System.Windows.Forms.TextFormatFlags]"HorizontalCenter, VerticalCenter, EndEllipsis, SingleLine, NoPrefix"
        [System.Windows.Forms.TextRenderer]::DrawText($g, $s.Text, $s.Font, $s.ClientRectangle, $ink, $flags)
    } catch { }
}

function Set-ButtonStyle($b, [bool]$primary, [System.Drawing.Color]$accent) {
    # Kept so the button still looks right if custom drawing ever fails.
    if ($primary) {
        $b.BackColor = $accent; $b.ForeColor = $White
    } else {
        $b.BackColor = $C.Card; $b.ForeColor = $C.Text
    }
    $b.FlatAppearance.BorderColor = $b.BackColor
    $b.FlatAppearance.MouseOverBackColor = $b.BackColor
    $b.FlatAppearance.MouseDownBackColor = $b.BackColor
    if ($script:BtnState.ContainsKey($b)) {
        $script:BtnState[$b].Primary = $primary
        $script:BtnState[$b].Accent = $accent
    }
    $b.Invalidate()
}

function Add-Link($parent, [int]$x, [int]$y, [int]$w, [int]$h, [string]$text) {
    $l = Add-Control $parent "LinkLabel" $x $y $w $h $text
    $l.Font = $font
    $l.LinkBehavior = "HoverUnderline"
    $l.LinkColor = if ($script:Dark) { Rgb 96 165 250 } else { $Blue }
    $l.ActiveLinkColor = $l.LinkColor
    $l.BackColor = [System.Drawing.Color]::Transparent
    return $l
}

# A small round dot, for the VPN state.
function Add-Dot($parent, [int]$x, [int]$y) {
    $d = Add-Control $parent "Panel" $x $y 12 12
    $d.BackColor = $parent.BackColor
    $d.Tag = $Grey
    $d.Add_Paint({
        param($s, $e)
        $e.Graphics.SmoothingMode = "AntiAlias"
        $e.Graphics.FillEllipse((New-Object System.Drawing.SolidBrush $s.Tag), 1, 1, $s.Width - 3, $s.Height - 3)
    })
    return $d
}

function Set-DarkTitleBar($f) {
    if (-not $script:Dark) { return }
    $f.Add_HandleCreated({
        param($s, $e)
        try { if ($script:Native) { $script:Native::DarkTitleBar($s.Handle) } } catch { }
    })
}

# ---------- Security checkup (checks in checkup.ps1, its window in checkup-ui.ps1) ----------
. (Join-Path $PSScriptRoot "checkup.ps1")
. (Join-Path $PSScriptRoot "checkup-ui.ps1")
# Per-app firewall and new-app alerts live in their own file.
. (Join-Path $PSScriptRoot "firewall.ps1")
# Liminary Attack Mode: shared rules (the rest is loaded after the weekly report).
. (Join-Path $PSScriptRoot "attack-common.ps1")

# ---------- Window ----------
$W = 400            # client width; everything below is laid out at 100% scale
$M = 16             # outer margin
$CW = $W - 2 * $M   # card width

$form = New-Object System.Windows.Forms.Form
$form.AutoScaleDimensions = New-Object System.Drawing.SizeF 96, 96
$form.AutoScaleMode = "Dpi"
$form.Text = $AppName
$form.Icon = $Icons.unknown
$form.Font = $font
$form.FormBorderStyle = "FixedSingle"
# Two sizes: standard (above the tray) and maximized. See "Standard and maximized window".
$form.MaximizeBox = $true
$form.StartPosition = "Manual"
$form.ClientSize = New-Object System.Drawing.Size $W, 604
$form.BackColor = $C.Bg
$form.ForeColor = $C.Text
$form.ShowInTaskbar = $true
Set-DarkTitleBar $form

# Status card: big coloured banner that says, in words, whether you're safe.
$hero = Add-Control $form "Panel" $M $M $CW 96
$hero.BackColor = $C.Bg
$hero.Tag = $Grey
$hero.Add_Paint({
    param($s, $e)
    try {
        $g = $e.Graphics
        $g.SmoothingMode = "AntiAlias"
        $col = [System.Drawing.Color]$s.Tag
        $rect = New-Object System.Drawing.RectangleF 0, 0, $s.Width, $s.Height
        $brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush $rect, (Shade $col 22), (Shade $col -14), ([single]35)
        $path = New-RoundPath 0 0 ($s.Width - 0.5) ($s.Height - 0.5) 14
        $g.FillPath($brush, $path)
        # A faint large shield in the corner, for depth.
        $ghost = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(28, 255, 255, 255))
        $k = $s.Height / 22.0; $ox = $s.Width - 15 * $k; $oy = -2 * $k
        $pts = [System.Drawing.PointF[]]@(
            (New-Object System.Drawing.PointF ($ox + 8 * $k), ($oy)),
            (New-Object System.Drawing.PointF ($ox + 15 * $k), ($oy + 2.5 * $k)),
            (New-Object System.Drawing.PointF ($ox + 14.5 * $k), ($oy + 9 * $k)),
            (New-Object System.Drawing.PointF ($ox + 8 * $k), ($oy + 16 * $k)),
            (New-Object System.Drawing.PointF ($ox + 1.5 * $k), ($oy + 9 * $k)),
            (New-Object System.Drawing.PointF ($ox + 1 * $k), ($oy + 2.5 * $k)))
        $g.SetClip($path)
        $g.FillPolygon($ghost, $pts)
        $g.ResetClip()
        $brush.Dispose(); $ghost.Dispose(); $path.Dispose()
    } catch { }
})
$heroPic = Add-Control $hero "PictureBox" 18 22 52 52
$heroPic.BackColor = [System.Drawing.Color]::Transparent
$heroPic.Image = $HeroArt.unknown
$lblProt = Add-Label $hero 84 20 ($CW - 100) 32 "Checking..." $fontTitle $White
$lblProtDetail = Add-Label $hero 86 52 ($CW - 100) 36 "" $font $White

# Actions under the status card.
$y = $M + 96 + 10
$bw = [int](($CW - 16) / 3)
$btnToggle = Add-Button $form $M $y $bw 34 "Turn off"
$btnPause  = Add-Button $form ($M + $bw + 8) $y $bw 34 "Pause  $([char]0x25BE)"
$btnPanel  = Add-Button $form ($M + 2 * ($bw + 8)) $y $bw 34 "Open panel"
$lnkWifi   = Add-Link $form $M ($y + 42) ($CW - 130) 20 "Wi-Fi login page won't load?"
$lnkAsk    = Add-Link $form ($M + $CW - 126) ($y + 42) 126 20 "Ask FierSec"
$lnkAsk.TextAlign = "TopRight"
$lnkAsk.Visible = $false

$pauseMenu = New-Object System.Windows.Forms.ContextMenuStrip
$PauseChoices = [ordered]@{ "5 minutes" = 5; "30 minutes" = 30; "1 hour" = 60 }
foreach ($label in $PauseChoices.Keys) {
    $item = $pauseMenu.Items.Add("Pause for $label")
    $item.Tag = $PauseChoices[$label]
    $item.Add_Click({ param($s, $e) Set-Protection $false ([int]$s.Tag) })
}

# Stats card.
$y = $y + 72
$stats = Add-Card $form $M $y $CW 254
$lblPeriod = Add-Label $stats 16 12 ($CW - 140) 20 "LAST 24 HOURS" $fontSmall $C.Muted
$lnkReport = Add-Link $stats ($CW - 124) 10 108 20 "Weekly report"
$lnkReport.TextAlign = "TopRight"
$tileW = [int](($CW - 32) / 3)
$Tiles = @{}
$i = 0
foreach ($t in @(
    @{ k = "blocked"; l = "Blocked" },
    @{ k = "threats"; l = "Threats stopped" },
    @{ k = "total";   l = "Lookups" })) {
    $x = 16 + $i * $tileW
    $Tiles[$t.k] = Add-Label $stats $x 32 ($tileW - 4) 32 "-" $fontNum $(if ($t.k -eq "blocked") { $Green } else { $C.Text })
    [void](Add-Label $stats ($x + 2) 64 ($tileW - 4) 18 $t.l $fontSmall $C.Muted)
    $i++
}
$barTrack = Add-Control $stats "Panel" 16 92 ($CW - 32) 8
$barTrack.BackColor = $C.Card
# The filled part is drawn, from the share stored in Tag (0 to 1).
$barTrack.Tag = 0.0
$barTrack.Add_Paint({
    param($s, $e)
    try {
        $g = $e.Graphics; $g.SmoothingMode = "AntiAlias"
        $h = $s.Height - 1
        $track = New-RoundPath 0 0 ($s.Width - 1) $h ($h / 2)
        $g.FillPath((New-Object System.Drawing.SolidBrush $C.Track), $track); $track.Dispose()
        $w = [int](([double]$s.Width - 1) * [double]$s.Tag)
        if ($w -gt 1) {
            $bar = New-RoundPath 0 0 ([Math]::Max($w, $h)) $h ($h / 2)
            $g.FillPath((New-Object System.Drawing.SolidBrush $Green), $bar); $bar.Dispose()
        }
    } catch { }
})
$lblPct = Add-Label $stats 16 102 ($CW - 32) 18 "" $fontSmall $C.Muted

[void](Add-Label $stats 16 130 ($CW - 32) 20 "Most blocked" $fontHead $C.Text)
$TopRows = @()
for ($r = 0; $r -lt 5; $r++) {
    $ry = 154 + $r * 19
    $name  = Add-Label $stats 16 $ry ($CW - 110) 18 "" $font $C.Text
    $count = Add-Label $stats ($CW - 92) $ry 76 18 "" $font $C.Muted
    $count.TextAlign = "TopRight"
    $TopRows += ,@($name, $count)
    # With Ask FierSec installed, click a domain to ask why it was blocked.
    $name.Add_Click({ param($s, $e) if ($script:HasAssistant -and $s.Text -match '^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$') { Open-Assistant "Why was $($s.Text) blocked?" } })
}

# VPN card.
$y = $y + 254 + 12
$LayoutMark = @{ prot = $y }
$vpn = Add-Card $form $M $y $CW 76
$dotVpn = Add-Dot $vpn 16 21
$lblVpn = Add-Label $vpn 34 14 180 24 "VPN" $fontHead $C.Text
$lblTunnel = Add-Label $vpn 34 40 100 20 "" $fontSmall $C.Muted
$lnkSplit = Add-Link $vpn 136 39 96 20 "VPN rules"
$btnVpn = Add-Button $vpn ($CW - 132) 21 116 34 "Connect" $true

# Microsoft Defender card.
$y = $y + 76 + 12
$def = Add-Card $form $M $y $CW 118
$dotDef = Add-Dot $def 16 21
$lblDef = Add-Label $def 34 14 ($CW - 50) 24 "Microsoft Defender" $fontHead $C.Text
$lblDefInfo = Add-Label $def 34 40 ($CW - 50) 18 "" $fontSmall $C.Muted
$lblDefThreats = Add-Label $def 34 58 ($CW - 50) 18 "" $fontSmall $C.Muted
$dbw = [int](($CW - 32 - 16) / 3)
$btnQuick = Add-Button $def 16 80 $dbw 30 "Quick scan"
$btnFull  = Add-Button $def (16 + $dbw + 8) 80 $dbw 30 "Full scan"
$btnDefMore = Add-Button $def (16 + 2 * ($dbw + 8)) 80 $dbw 30 "More  $([char]0x25BE)"

$defMenu = New-Object System.Windows.Forms.ContextMenuStrip
$miDefCheck = $defMenu.Items.Add("Check a file (Defender + VirusTotal)...")
$miDefUpdate = $defMenu.Items.Add("Update virus definitions")
[void]$defMenu.Items.Add("-")
$DefSwitches = [ordered]@{
    cfa     = "Ransomware protection (controlled folder access)"
    pua     = "Block potentially unwanted apps"
    network = "Block dangerous sites in all apps (network protection)"
}
$DefItems = @{}
foreach ($k in $DefSwitches.Keys) {
    $item = New-Object System.Windows.Forms.ToolStripMenuItem $DefSwitches[$k]
    $item.Tag = $k
    $item.Add_Click({ param($s, $e) Set-DefenderSwitch ([string]$s.Tag) (-not $s.Checked) })
    [void]$defMenu.Items.Add($item)
    $DefItems[$k] = $item
}
[void]$defMenu.Items.Add("-")
$miDefHistory = $defMenu.Items.Add("Show threat history")
$miDefOpen = $defMenu.Items.Add("Open Windows Security")

# Security checkup card.
$y = $y + 118 + 12
$LayoutMark.check = $y
$checkupCard = Add-CheckupCard $form $M $y $CW
$y = $y + $checkupCard.Height + 12

# Apps and firewall card (firewall.ps1).
$y = $y + (Add-FirewallCard $form $M $y $CW) + 10

# Liminary Attack Mode: one big red button (attack-ui.ps1).
$btnAttack = Add-Button $form $M $y $CW 36 "Liminary Attack Mode..." $true
Set-ButtonStyle $btnAttack $true $Red
$btnAttack.Font = $fontHead
$y = $y + 36 + 10

# Footer.
$lnkSettings = Add-Link $form $M $y 64 20 "Settings"
$lnkUpdate = Add-Link $form ($M + 70) $y 150 20 "Check for updates"
$lblUpdated = Add-Label $form ($M + 224) $y ($CW - 224) 20 "" $fontSmall $C.Muted
$lblUpdated.TextAlign = "MiddleRight"

# ---------- Sidebar and pages ----------
# Everything above was laid out as one long column. Split it into pages
# with a sidebar, so each part has room and the window isn't a scroll.
$SideW = 156
$Glyph = $null
$installedFonts = @((New-Object System.Drawing.Text.InstalledFontCollection).Families | ForEach-Object { $_.Name })
foreach ($f in "Segoe Fluent Icons", "Segoe MDL2 Assets") { if ($installedFonts -contains $f) { $Glyph = New-Object System.Drawing.Font($f, 11); break } }

$side = New-Object System.Windows.Forms.Panel
$side.Dock = "Left"; $side.Width = $SideW; $side.BackColor = $C.Side
$content = New-Object System.Windows.Forms.Panel
$content.Dock = "Fill"; $content.BackColor = $C.Bg

$Pages = [ordered]@{}
$PageDefs = @(
    @{ Key = "home";  Title = "Overview";        Glyph = [char]0xE80F; Sub = "" },
    @{ Key = "prot";  Title = "Protection";      Glyph = [char]0xEA18; Sub = "VPN and Microsoft Defender" },
    @{ Key = "nord";  Title = "NordVPN";         Glyph = [char]0xE705; Sub = "Use your NordVPN with FierSec's ad blocking" },
    @{ Key = "check"; Title = "Checkup & apps";  Glyph = [char]0xE9D9; Sub = "Security checkup, firewall and app alerts" },
    @{ Key = "about"; Title = "About FierSec";   Glyph = [char]0xE946; Sub = "What FierSec is, your version, and credits" }
)
foreach ($d in $PageDefs) {
    $pg = New-Object System.Windows.Forms.Panel
    $pg.Dock = "Fill"; $pg.AutoScroll = $true; $pg.BackColor = $C.Bg; $pg.Visible = $false
    $content.Controls.Add($pg)
    $Pages[$d.Key] = $pg
    if ($d.Key -ne "home") {
        [void](Add-Label $pg $M 14 $CW 32 $d.Title $fontTitle $C.Text)
        [void](Add-Label $pg ($M + 1) 46 $CW 18 $d.Sub $fontSmall $C.Muted)
    }
}
$PageTop = 76   # where content starts under a page title

# About FierSec page (about-ui.ps1).
. (Join-Path $PSScriptRoot "about-ui.ps1")
Add-AboutPage $Pages.about

# NordVPN page (nordvpn-ui.ps1; uses the About page's text helpers).
. (Join-Path $PSScriptRoot "nordvpn-ui.ps1")
Add-NordPage $Pages.nord

# Move each control to its page, keeping its place within its section.
$footer = @($lnkSettings, $lnkUpdate, $lblUpdated)
foreach ($ctl in @($form.Controls)) {
    if ($ctl -eq $btnAttack -or $footer -contains $ctl) { continue }
    $form.Controls.Remove($ctl)
    if ($ctl.Top -lt $LayoutMark.prot) {
        $Pages.home.Controls.Add($ctl)
    } elseif ($ctl.Top -lt $LayoutMark.check) {
        $ctl.Top = $ctl.Top - $LayoutMark.prot + $PageTop
        $Pages.prot.Controls.Add($ctl)
    } else {
        $ctl.Top = $ctl.Top - $LayoutMark.check + $PageTop
        $Pages.check.Controls.Add($ctl)
    }
}
# A little breathing room at the bottom of each scrolling page.
foreach ($pg in $Pages.Values) {
    $bottom = 0
    foreach ($ctl in $pg.Controls) { $bottom = [Math]::Max($bottom, $ctl.Bottom) }
    [void](Add-Control $pg "Label" 0 ($bottom + 4) 1 $M)
}

# Sidebar: logo, page buttons, then Attack Mode and the footer at the bottom.
$SideArt = @{}
foreach ($k in $Looks.Keys) { $SideArt[$k] = New-ShieldBitmap 30 $Looks[$k].Color $White $Looks[$k].Mark }
$sideLogo = Add-Control $side "PictureBox" 14 16 30 30
$sideLogo.BackColor = [System.Drawing.Color]::Transparent
$sideLogo.Image = $SideArt.unknown
[void](Add-Label $side 50 14 ($SideW - 54) 20 "FierSec" $fontHead $C.Text)
[void](Add-Label $side 51 33 ($SideW - 54) 16 "Genesis" $fontSmall $C.Muted)

$script:NavItems = @{}
$script:CurrentPage = ""
$ny = 66
foreach ($d in $PageDefs) {
    $it = Add-Control $side "Panel" 8 $ny ($SideW - 16) 36
    $it.BackColor = $C.Side
    $it.Cursor = [System.Windows.Forms.Cursors]::Hand
    $script:NavItems[$d.Key] = @{ Panel = $it; Title = $d.Title; Glyph = $d.Glyph; Hover = $false }
    $it.Tag = $d.Key
    $it.Add_Click({ param($s, $e) Show-Page ([string]$s.Tag) })
    $it.Add_MouseEnter({ param($s, $e) $script:NavItems[[string]$s.Tag].Hover = $true; $s.Invalidate() })
    $it.Add_MouseLeave({ param($s, $e) $script:NavItems[[string]$s.Tag].Hover = $false; $s.Invalidate() })
    $it.Add_Paint({
        param($s, $e)
        try {
            $key = [string]$s.Tag; $n = $script:NavItems[$key]
            $g = $e.Graphics; $g.SmoothingMode = "AntiAlias"
            $g.Clear($C.Side)
            $sel = $script:CurrentPage -eq $key
            if ($sel -or $n.Hover) {
                $path = New-RoundPath 0 0 ($s.Width - 1) ($s.Height - 1) 8
                $g.FillPath((New-Object System.Drawing.SolidBrush $(if ($sel) { $C.Select } else { Mix $C.Side $C.Select 0.5 })), $path)
                $path.Dispose()
            }
            if ($sel) {
                $bar = New-RoundPath 0 9 3 ($s.Height - 18) 1.5
                $g.FillPath((New-Object System.Drawing.SolidBrush $Green), $bar); $bar.Dispose()
            }
            $ink = if ($sel) { $C.Text } else { Mix $C.Text $C.Muted 0.5 }
            $tx = 12
            if ($Glyph) {
                $gr = New-Object System.Drawing.Rectangle 10, 0, 22, $s.Height
                [System.Windows.Forms.TextRenderer]::DrawText($g, [string]$n.Glyph, $Glyph, $gr, $ink, [System.Windows.Forms.TextFormatFlags]"HorizontalCenter, VerticalCenter, NoPrefix")
                $tx = 38
            }
            $tr = New-Object System.Drawing.Rectangle $tx, 0, ($s.Width - $tx - 4), $s.Height
            $tf = if ($sel) { $fontHead } else { $font }
            [System.Windows.Forms.TextRenderer]::DrawText($g, $n.Title, $tf, $tr, $ink, [System.Windows.Forms.TextFormatFlags]"Left, VerticalCenter, EndEllipsis, NoPrefix")
        } catch { }
    })
    $ny += 40
}

# Bottom of the sidebar, pinned so it stays visible on short screens.
$sideFoot = New-Object System.Windows.Forms.Panel
$sideFoot.Dock = "Bottom"; $sideFoot.Height = 156; $sideFoot.BackColor = $C.Side
$side.Controls.Add($sideFoot)
$form.Controls.Remove($btnAttack); $sideFoot.Controls.Add($btnAttack)
$btnAttack.SetBounds(10, 0, $SideW - 20, 40)
$btnAttack.Font = $font
foreach ($ctl in $footer) { $form.Controls.Remove($ctl); $sideFoot.Controls.Add($ctl) }
$lnkSettings.SetBounds(12, 52, $SideW - 24, 20)
$lnkUpdate.SetBounds(12, 74, $SideW - 24, 20)
$lnkSize = Add-Link $sideFoot 12 96 ($SideW - 24) 20 "Maximize window"
$lblUpdated.SetBounds(12, 124, $SideW - 24, 18)
$lblUpdated.TextAlign = "MiddleLeft"

$form.Controls.Add($content)
$form.Controls.Add($side)
$content.BringToFront()

function Show-Page([string]$key) {
    if (-not $Pages.Contains($key)) { return }
    $script:CurrentPage = $key
    foreach ($k in @($Pages.Keys)) { $Pages[$k].Visible = ($k -eq $key) }
    foreach ($n in $script:NavItems.Values) { $n.Panel.Invalidate() }
}
Show-Page "home"

# Tall enough for the overview and the sidebar; pages scroll if needed.
$homeBottom = 0
foreach ($ctl in $Pages.home.Controls) { $homeBottom = [Math]::Max($homeBottom, $ctl.Bottom) }
$form.ClientSize = New-Object System.Drawing.Size ($SideW + $W), ([Math]::Max($homeBottom, 66 + 40 * $PageDefs.Count + 164))

# ---------- Standard and maximized window ----------
# The pages are laid out for the standard window. Maximized, the column of
# cards gets wider (up to $MaxColW) and sits in the middle, and everything
# in it keeps its place: wide things stretch, things on the right stay on
# the right, and rows of equal buttons or numbers share the width evenly.
# Positions are saved once the window has been shown at its standard size
# (so after Windows has scaled it for the screen), see Save-Layout.
$MaxColW = 860
$script:LayoutInfo = $null      # control -> how it moves
$script:LayoutParentW = @{}     # panel -> its standard width

function Save-LayoutOf($parent, [int]$pw) {
    $script:LayoutParentW[$parent] = $pw
    $kids = @($parent.Controls)
    # Rows: three or more siblings of the same kind, size and height.
    foreach ($g in ($kids | Group-Object { "$($_.GetType().Name)|$($_.Top)|$($_.Width)|$($_.Height)" } | Where-Object { $_.Count -ge 3 })) {
        $row = @($g.Group | Sort-Object Left)
        for ($i = 0; $i -lt $row.Count; $i++) { $script:LayoutInfo[$row[$i]] = @{ Mode = "row"; L = $row[$i].Left; W = $row[$i].Width; Row = $row; Index = $i } }
    }
    foreach ($k in $kids) {
        if (-not $script:LayoutInfo.ContainsKey($k)) {
            $mode = if ($k.Width -ge 0.45 * $pw) { "stretch" } elseif ($k.Left + $k.Width / 2 -gt $pw / 2) { "right" } else { "left" }
            $script:LayoutInfo[$k] = @{ Mode = $mode; L = $k.Left; W = $k.Width }
        }
        if ($k -is [System.Windows.Forms.Panel] -and $k.Controls.Count) { Save-LayoutOf $k $k.Width }
    }
}

function Set-LayoutOf($parent, [int]$pw, [int]$dx) {
    if (-not $script:LayoutParentW.ContainsKey($parent)) { return }
    $grow = $pw - $script:LayoutParentW[$parent]
    foreach ($k in @($parent.Controls)) {
        $i = $script:LayoutInfo[$k]
        if (-not $i) { continue }   # added later: leave it be
        $l = $i.L; $w = $i.W
        switch ($i.Mode) {
            "right"   { $l = $i.L + $grow }
            "stretch" { $w = $i.W + $grow }
            "row" {
                $first = $script:LayoutInfo[$i.Row[0]]; $last = $script:LayoutInfo[$i.Row[-1]]; $n = $i.Row.Count
                $gap = (($last.L - $first.L) - ($n - 1) * $first.W) / ($n - 1)
                $span = $last.L + $last.W - $first.L + $grow
                $w = [int](($span - $gap * ($n - 1)) / $n)
                $l = [int]($first.L + $i.Index * ($w + $gap))
            }
        }
        $k.SetBounds($l + $dx, $k.Top, [Math]::Max(1, $w), $k.Height)
        if ($script:LayoutParentW.ContainsKey($k)) { Set-LayoutOf $k $k.Width 0 }
    }
}

function Save-Layout {
    if ($script:LayoutInfo) { return }
    $script:LayoutInfo = @{}
    foreach ($pg in $Pages.Values) { Save-LayoutOf $pg $content.ClientSize.Width }
    $script:LayoutStdW = $content.ClientSize.Width
    $script:LayoutScale = [Math]::Max(1.0, $form.CurrentAutoScaleDimensions.Width / 96.0)
}

function Update-Layout {
    if (-not $script:LayoutInfo -or $form.WindowState -eq "Minimized") { return }
    $pw = $script:LayoutStdW; $dx = 0
    if ($form.WindowState -eq "Maximized") {
        $avail = $content.ClientSize.Width - [System.Windows.Forms.SystemInformation]::VerticalScrollBarWidth
        $pw = [int][Math]::Min($avail, ($MaxColW + 2 * $M) * $script:LayoutScale)
        $pw = [Math]::Max($pw, $script:LayoutStdW)
        $dx = [int][Math]::Max(0, ($avail - $pw) / 2)
    }
    $content.SuspendLayout()
    foreach ($pg in $Pages.Values) { Set-LayoutOf $pg $pw $dx }
    $content.ResumeLayout()
    foreach ($pg in $Pages.Values) { $pg.Invalidate($true) }
}

# The sidebar link and the title bar's maximize button do the same thing;
# the choice is remembered for next time.
function Switch-WindowSize {
    $form.WindowState = if ($form.WindowState -eq "Maximized") { "Normal" } else { "Maximized" }
}
$script:LastWindowState = "Normal"
$form.Add_Resize({
    $ws = [string]$form.WindowState
    if ($ws -eq "Minimized") { return }
    $lnkSize.Text = if ($ws -eq "Maximized") { "Standard size" } else { "Maximize window" }
    if ($ws -ne $script:LastWindowState) {
        $script:LastWindowState = $ws
        $want = if ($ws -eq "Maximized") { "Maximized" } else { "Standard" }
        if ($script:Settings.Window -ne $want -and $script:LayoutInfo) {
            $script:Settings.Window = $want
            try { Save-Settings $script:Settings } catch { }
        }
    }
    Update-Layout
})
$lnkSize.Add_LinkClicked({ Switch-WindowSize })

# ---------- Tray ----------
$tray = New-Object System.Windows.Forms.NotifyIcon
$tray.Icon = $Icons.unknown
$tray.Text = $AppName
$tray.Visible = $true

$menu = New-Object System.Windows.Forms.ContextMenuStrip
$miStatus = $menu.Items.Add("Checking...")
$miStatus.Enabled = $false
[void]$menu.Items.Add("-")
$miOpen   = $menu.Items.Add("Open FierSec")
$miOpen.Font = New-Object System.Drawing.Font($miOpen.Font, [System.Drawing.FontStyle]::Bold)
$miAsk    = $menu.Items.Add("Ask FierSec...")
$miAsk.Visible = $false
$miReport = $menu.Items.Add("Weekly report")
$miLists  = $menu.Items.Add("Blocklists...")
$miToggle = $menu.Items.Add("Turn blocking off")
$miPause  = New-Object System.Windows.Forms.ToolStripMenuItem "Pause blocking"
foreach ($label in $PauseChoices.Keys) {
    $item = $miPause.DropDownItems.Add($label)
    $item.Tag = $PauseChoices[$label]
    $item.Add_Click({ param($s, $e) Set-Protection $false ([int]$s.Tag) })
}
[void]$menu.Items.Add($miPause)
$miWifi   = $menu.Items.Add("Wi-Fi login page won't load?")
[void]$menu.Items.Add("-")
$miVpn    = $menu.Items.Add("Connect VPN")
$miScan   = $menu.Items.Add("Quick scan with Defender")
$miCheckup = $menu.Items.Add("Security checkup...")
$miCheck  = $menu.Items.Add("Check a file...")
$miExt    = $menu.Items.Add("Add the browser extension...")
$miAttack = $menu.Items.Add("Liminary Attack Mode...")
$miAttack.ForeColor = $Red
[void]$menu.Items.Add("-")
$miPanel  = $menu.Items.Add("Open AdGuard Home panel")
$miAbout  = $menu.Items.Add("About FierSec")
$miExit   = $menu.Items.Add("Exit")
Add-FirewallMenu $menu $miScan
$tray.ContextMenuStrip = $menu

# ---------- State ----------
$script:State = @{ agh = "unknown"; protection = $null; dnsRouted = $true; pausedMs = 0; vpn = "unknown"; lastAgh = $null; lastVpn = $null; settingsAsked = $false
                   nord = "unknown"; nordDnsOk = $true; nordInfo = $null; lastNord = $null; nordDnsWarned = $false }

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
# $nics: the adapters that are up. NordVPN's is checked on its own (Get-NordState).
function Test-DnsRouted($nics) {
    try {
        foreach ($nic in @($nics) | Where-Object { $_.InterfaceDescription -notmatch "WireGuard|Wintun" -and -not (Test-NordAdapter $_) }) {
            $servers = @((Get-DnsClientServerAddress -InterfaceIndex $nic.ifIndex).ServerAddresses)
            if ($servers -notcontains "127.0.0.1") { return $false }
        }
    } catch { }
    return $true
}

function Format-Count([long]$n) {
    if ($n -ge 1000000) { return ($n / 1000000.0).ToString("0.#") + "M" }
    if ($n -ge 10000)   { return ($n / 1000.0).ToString("0.#") + "k" }
    return $n.ToString("N0")
}

function Format-Left([long]$ms) {
    $t = [TimeSpan]::FromMilliseconds($ms)
    if ($t.TotalHours -ge 1) { return "{0}:{1:00}:{2:00}" -f [int][Math]::Floor($t.TotalHours), $t.Minutes, $t.Seconds }
    return "{0}:{1:00}" -f [int][Math]::Floor($t.TotalMinutes), $t.Seconds
}

function Update-Ui {
    $st = $script:State
    $toggle = "Turn off"; $toggleOn = $true; $pause = $false

    switch ($st.agh) {
        "down" {
            $look = "off"; $title = "Not protected"
            $detail = "The blocking service stopped. Click Start to run it again."
            $toggle = "Start"; $tip = "FierSec: blocking NOT running"; $short = "Not protected: service stopped"
        }
        "auth" {
            $look = "unknown"; $title = "Sign in needed"
            $detail = "Enter the AdGuard Home password in Settings."
            $toggle = "Settings"; $tip = "FierSec: sign in needed"; $short = "Sign in needed"
        }
        "ok" {
            if ($st.protection -and -not $st.dnsRouted) {
                $look = "paused"; $title = "Using normal DNS"
                $detail = "For a Wi-Fi login page, or as a failsafe. FierSec comes back by itself."
                $pause = $true; $tip = "FierSec: normal DNS for now"; $short = "Using normal DNS for now"
            } elseif ($st.protection) {
                $look = "on"; $title = "You're protected"
                $detail = "Ads, trackers, malware and phishing are blocked."
                $pause = $true; $tip = "FierSec: protected"; $short = "Protected"
            } elseif ($st.pausedMs -gt 0) {
                $look = "paused"; $title = "Paused"
                $detail = "Blocking comes back on in $(Format-Left $st.pausedMs)."
                $toggle = "Resume"; $tip = "FierSec: paused"; $short = "Paused, back in $(Format-Left $st.pausedMs)"
            } else {
                $look = "off"; $title = "Blocking is off"
                $detail = "Nothing is being blocked until you turn it back on."
                $toggle = "Turn on"; $tip = "FierSec: blocking OFF"; $short = "Blocking is off"
            }
        }
        default {
            $look = "unknown"; $title = "Checking..."; $detail = ""
            $toggleOn = $false; $tip = $AppName; $short = "Checking..."
        }
    }

    # NordVPN on its own DNS: the blocker is on but skipped.
    if ($look -eq "on" -and $st.nord -eq "on" -and -not $st.nordDnsOk) {
        $look = "paused"; $title = "NordVPN skips blocking"
        $detail = "Nord is using its own DNS. Open the NordVPN page to fix it."
        $tip = "FierSec: NordVPN is skipping blocking"; $short = "NordVPN is skipping blocking"
    }

    # Liminary Attack Mode outranks everything else in the banner and tray.
    $atk = Get-AttackLook
    if ($atk) { $look = "attack"; $title = $atk.Title; $detail = $atk.Detail; $tip = $atk.Tip; $short = $atk.Short }
    $btnAttack.Text = if ($atk) { "Liminary Attack Mode is ON: open" } else { "Liminary Attack Mode..." }
    $miAttack.Text = if ($atk) { "Liminary Attack Mode is ON..." } else { "Liminary Attack Mode..." }

    $hero.Tag = $Looks[$look].Color; $hero.Invalidate()
    if ($sideLogo) { $sideLogo.Image = $SideArt[$look] }
    $heroPic.Image = $HeroArt[$look]
    $lblProt.Text = $title
    $lblProtDetail.Text = $detail
    $btnToggle.Text = $toggle
    $btnToggle.Enabled = $toggleOn
    # "Turn on", "Resume" and "Start" are what you want next, so make them stand out.
    Set-ButtonStyle $btnToggle ($toggle -in "Turn on", "Resume", "Start") $Green
    $btnPause.Enabled = $pause

    $miToggle.Text = switch ($toggle) { "Start" { "Start blocking service" } "Settings" { "Settings..." } "Turn off" { "Turn blocking off" } default { "Turn blocking on" } }
    $miToggle.Enabled = $toggleOn
    $miPause.Enabled = $pause

    # VPN
    switch ($st.vpn) {
        "on"            { $vText = "VPN connected";     $dot = $Green; $vBtn = "Disconnect" }
        "connecting"    { $vText = "VPN connecting..."; $dot = $Amber; $vBtn = "Disconnect" }
        "disconnecting" { $vText = "VPN disconnecting..."; $dot = $Amber; $vBtn = "Connect" }
        default         { $vText = "VPN off";           $dot = $Grey;  $vBtn = "Connect" }
    }
    $lblTunnel.Text = "Tunnel: $($script:Settings.Tunnel)"
    # NordVPN connected instead: FierSec's own VPN waits (vpn-auto.ps1).
    $nordOn = $st.nord -eq "on" -and $st.vpn -notin "on", "connecting"
    if ($nordOn) { $vText = "Protected by NordVPN"; $dot = $Green; $lblTunnel.Text = "FierSec VPN on standby" }
    $lblVpn.Text = $vText
    $dotVpn.Tag = $dot; $dotVpn.Invalidate()
    $btnVpn.Text = $vBtn
    Set-ButtonStyle $btnVpn ($vBtn -eq "Connect") $Blue
    $miVpn.Text = if ($vBtn -eq "Disconnect") { "Disconnect VPN" } else { "Connect VPN" }
    if ($st.vpn -eq "on") { $tip += ", VPN on"; $short += "  $([char]0x00B7)  VPN on" }
    elseif ($nordOn) { $tip += ", NordVPN on"; $short += "  $([char]0x00B7)  NordVPN on" }
    else { $short += "  $([char]0x00B7)  VPN off" }
    try { Update-NordPage } catch { }

    $miStatus.Text = $short
    $form.Icon = $Icons[$look]
    $tray.Icon = $Icons[$look]
    $tray.Text = $tip.Substring(0, [Math]::Min(63, $tip.Length))   # tray tooltip limit
    $lblUpdated.Text = "Updated " + (Get-Date).ToString("t")
}

function Update-Stats {
    try {
        $s = Invoke-Agh GET "stats"
        try { Add-ReportSample $s } catch { }
        $blocked = [long]$s.num_blocked_filtering + [long]$s.num_replaced_safebrowsing + [long]$s.num_replaced_parental
        $total = [long]$s.num_dns_queries
        $pct = if ($total -gt 0) { 100.0 * $blocked / $total } else { 0 }
        $lblPeriod.Text = if ($s.time_units -eq "days") { "STATS PERIOD" } else { "LAST 24 HOURS" }
        $Tiles.blocked.Text = Format-Count $blocked
        $Tiles.threats.Text = Format-Count $s.num_replaced_safebrowsing
        $Tiles.threats.ForeColor = if ([long]$s.num_replaced_safebrowsing -gt 0) { $Red } else { $C.Text }
        $Tiles.total.Text   = Format-Count $total
        $frac = [double]$pct / 100.0
        if ($frac -gt 1) { $frac = 1.0 }
        $barTrack.Tag = $frac; $barTrack.Invalidate()
        $lblPct.Text = "{0:0.#}% of lookups were blocked" -f $pct

        $top = @()
        foreach ($entry in @($s.top_blocked_domains)) {
            foreach ($p in $entry.PSObject.Properties) { $top += ,@($p.Name, [long]$p.Value) }
        }
        for ($r = 0; $r -lt $TopRows.Count; $r++) {
            if ($r -lt $top.Count) {
                $TopRows[$r][0].Text = $top[$r][0]
                $TopRows[$r][1].Text = Format-Count $top[$r][1]
            } else {
                $TopRows[$r][0].Text = if ($r -eq 0) { "Nothing blocked yet." } else { "" }
                $TopRows[$r][1].Text = ""
            }
        }
    } catch {
        foreach ($t in $Tiles.Values) { $t.Text = "-" }
        $barTrack.Tag = 0.0; $barTrack.Invalidate()
        $lblPct.Text = "Stats aren't available right now."
        foreach ($row in $TopRows) { $row[0].Text = ""; $row[1].Text = "" }
    }
}

# -OnClick "report" opens the weekly report and "blocklists" the Blocklists
# window when the notice is clicked;
# otherwise clicking it opens the main window.
function Notify([string]$text, [System.Windows.Forms.ToolTipIcon]$kind = "Warning", [string]$OnClick = "") {
    $script:NotifyClick = $OnClick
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
    $nics = @()
    try { $nics = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq "Up" }) } catch { }
    $st.dnsRouted = Test-DnsRouted $nics
    $st.nordInfo = Get-NordState $nics
    $st.nord = if ($st.nordInfo.Connected) { "on" } elseif ($st.nordInfo.Installed) { "off" } else { "none" }
    $st.nordDnsOk = $st.nordInfo.DnsOk

    # Warn once when protection drops without the user asking for it.
    $now = if ($st.agh -eq "ok") { if ($st.protection) { "on" } else { "off" } } else { $st.agh }
    if ($st.lastAgh -eq "on" -and $now -eq "down") {
        Notify "Blocking stopped running. Your PC isn't protected. Open FierSec to start it again."
        Add-ReportEvent "problem" "The blocking service stopped"
    }
    if ($st.lastAgh -eq "down" -and $now -in "on", "off") { Add-ReportEvent "fixed" "The blocking service is running again" }
    $userActedRecently = ((Get-Date) - $script:VpnActionAt).TotalSeconds -lt 20
    if ($st.lastVpn -eq "on" -and $st.vpn -eq "off" -and -not $userActedRecently) {
        Notify "The VPN disconnected."
        Add-ReportEvent "vpn-drop" "The VPN disconnected"
    }
    if ($st.lastVpn -and $st.lastVpn -ne "on" -and $st.vpn -eq "on") { Add-ReportEvent "vpn-connect" "VPN connected" }
    if ($st.lastNord -and $st.lastNord -ne "on" -and $st.nord -eq "on") { Add-ReportEvent "nord-connect" "NordVPN connected" }
    # Nord on its own DNS skips the blocker. The watchdog usually fixes that
    # within 2 minutes, so only say something if it lasts.
    if ($st.nord -eq "on" -and -not $st.nordDnsOk -and $st.agh -eq "ok" -and $st.protection) {
        if (-not $script:NordDnsBadSince) { $script:NordDnsBadSince = Get-Date }
        if (-not $st.nordDnsWarned -and ((Get-Date) - $script:NordDnsBadSince).TotalMinutes -ge 3) {
            $st.nordDnsWarned = $true
            Notify "NordVPN is using its own DNS, so ads aren't blocked. Click to fix it." "Warning" "nordvpn"
        }
    } else {
        $script:NordDnsBadSince = $null
        if ($st.nord -ne "on") { $st.nordDnsWarned = $false }
    }
    Update-ReportTime $st
    $st.lastAgh = $now; $st.lastVpn = $st.vpn; $st.lastNord = $st.nord

    if ($st.agh -eq "auth" -and -not $st.settingsAsked) {
        $st.settingsAsked = $true
        Show-Settings
        return
    }
    if ($WithStats -and $st.agh -eq "ok") { Update-Stats }
    if ($WithStats -or $script:ScanProc -or ($script:Tick % 10 -eq 0)) { Update-Defender }
    Update-Ui
}

# ---------- Updates (GitHub Releases, installer checked against its SHA-256) ----------
$script:Update = $null          # newer release found, if any
$script:UpdateNotified = ""

function Get-InstalledVersion {
    try { return [version](Get-ItemPropertyValue $UninstallKey "DisplayVersion" -ErrorAction Stop) } catch { return $null }
}

function Invoke-GitHub([string]$url) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $req = [Net.HttpWebRequest]::Create($url)
    $req.UserAgent = "FierSec-Genesis-Updater"
    $req.Accept = "application/vnd.github+json"
    $req.Timeout = 15000
    $resp = $req.GetResponse()
    try { return (New-Object IO.StreamReader($resp.GetResponseStream())).ReadToEnd() } finally { $resp.Close() }
}

function Get-LatestRelease {
    try {
        $r = Invoke-GitHub "https://api.github.com/repos/$UpdateRepo/releases/latest" | ConvertFrom-Json
    } catch {
        # 404 = nothing published yet, which just means there's no update.
        $ex = $_.Exception
        while ($ex -and -not ($ex -is [Net.WebException])) { $ex = $ex.InnerException }
        if ($ex -and $ex.Response -and [int]$ex.Response.StatusCode -eq 404) { return $null }
        throw
    }
    $exe = $r.assets | Where-Object { $_.name -eq "FierSecGenesis-Setup.exe" } | Select-Object -First 1
    $sha = $r.assets | Where-Object { $_.name -eq "FierSecGenesis-Setup.exe.sha256" } | Select-Object -First 1
    if (-not $exe -or -not $sha) { return $null }
    return [pscustomobject]@{
        Version = [version]($r.tag_name.TrimStart("v"))
        ExeUrl  = $exe.browser_download_url
        ShaUrl  = $sha.browser_download_url
    }
}

function Set-UpdateLink {
    if ($script:Update) {
        $lnkUpdate.Text = "Update to $($script:Update.Version)"
        $lnkUpdate.LinkColor = $Green; $lnkUpdate.ActiveLinkColor = $Green
    } else {
        $lnkUpdate.Text = "Check for updates"
        $lnkUpdate.LinkColor = $lnkSettings.LinkColor; $lnkUpdate.ActiveLinkColor = $lnkSettings.LinkColor
    }
}

function Check-Updates([switch]$Manual) {
    $installed = Get-InstalledVersion
    if (-not $installed) {
        if ($Manual) { [void][System.Windows.Forms.MessageBox]::Show("Updates work when FierSec is installed with FierSecGenesis-Setup.exe.", $AppName, "OK", "Information") }
        return
    }
    if ($Manual) { $lnkUpdate.Text = "Checking..."; [System.Windows.Forms.Application]::DoEvents() }
    try {
        $latest = Get-LatestRelease
        if ($latest -and $latest.Version -gt $installed) { $script:Update = $latest } else { $script:Update = $null }
    } catch {
        Set-UpdateLink
        if ($Manual) { [void][System.Windows.Forms.MessageBox]::Show("Couldn't check for updates: $($_.Exception.Message)", $AppName, "OK", "Warning") }
        return
    }
    Set-UpdateLink
    if ($script:Update -and $script:UpdateNotified -ne "$($script:Update.Version)") {
        $script:UpdateNotified = "$($script:Update.Version)"
        Notify "FierSec $($script:Update.Version) is available. Open FierSec and click Update." "Info"
    }
    if ($Manual -and -not $script:Update) {
        [void][System.Windows.Forms.MessageBox]::Show("You have the latest version ($installed).", $AppName, "OK", "Information")
    }
}

function Install-Update {
    $u = $script:Update
    $r = [System.Windows.Forms.MessageBox]::Show(
        "Update FierSec to $($u.Version)?`n`nYour settings are kept and blocking stays on. Windows will ask for permission, then FierSec reopens by itself.",
        $AppName, "YesNo", "Question")
    if ($r -ne "Yes") { return }
    $lnkUpdate.Text = "Downloading..."; $lnkUpdate.Enabled = $false
    [System.Windows.Forms.Application]::DoEvents()
    try {
        $dir = Join-Path $env:TEMP "FierSecUpdate"
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $exe = Join-Path $dir "FierSecGenesis-Setup-$($u.Version).exe"
        $wc = New-Object Net.WebClient
        $wc.Headers["User-Agent"] = "FierSec-Genesis-Updater"
        $wc.DownloadFile($u.ExeUrl, $exe)
        $expected = (($wc.DownloadString($u.ShaUrl)).Trim() -split "\s+")[0].ToLower()
        $actual = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower()
        if ($expected -ne $actual) {
            Remove-Item $exe -Force -ErrorAction SilentlyContinue
            throw "The download didn't match its published checksum, so it wasn't installed."
        }
        # /S = quiet update. The installer closes this app and starts the new one.
        Start-Process -FilePath $exe -ArgumentList "/S" -Verb RunAs
        $lnkUpdate.Text = "Installing..."
    } catch {
        Set-UpdateLink
        if ($_.Exception.Message -match "cancel") { return }   # said no to the Windows prompt
        [void][System.Windows.Forms.MessageBox]::Show("Couldn't update: $($_.Exception.Message)", $AppName, "OK", "Error")
    } finally {
        $lnkUpdate.Enabled = $true
    }
}

# ---------- Microsoft Defender ----------
$MpCmd = Join-Path $env:ProgramFiles "Windows Defender\MpCmdRun.exe"
$script:ScanProc = $null; $script:ScanKind = ""; $script:LastRtp = $null; $script:ThreatsBefore = 0; $script:Tick = 0

function Format-Ago($when) {
    if (-not $when -or ([datetime]$when).Year -lt 2000) { return "never" }
    $d = (Get-Date) - [datetime]$when
    if ($d.TotalMinutes -lt 2) { return "just now" }
    if ($d.TotalHours -lt 1) { return "$([int]$d.TotalMinutes) min ago" }
    if ($d.TotalDays -lt 1) { return "$([int][Math]::Floor($d.TotalHours)) h ago" }
    if ($d.TotalDays -lt 2) { return "yesterday" }
    return "$([int][Math]::Floor($d.TotalDays)) days ago"
}

function Get-ThreatCount {
    try { return @(Get-MpThreatDetection -ErrorAction Stop).Count } catch { return 0 }
}

function Update-Defender {
    $scanning = $false
    if ($script:ScanProc) {
        if ($script:ScanProc.HasExited) {
            $code = $script:ScanProc.ExitCode
            $kind = $script:ScanKind
            $script:ScanProc = $null
            if ($kind -eq "update") {
                if ($code -eq 0) { Notify "Defender's virus definitions are up to date." "Info"; Add-ReportEvent "fixed" "Updated Defender's virus definitions" }
                else { Notify "Defender couldn't update its definitions. Check the internet connection." }
                if (Test-AttackActive) { Write-AttackUserLog "Defender definition update $(if ($code -eq 0) { 'finished' } else { "failed (code $code)" })" "defender" @{ scan = "update"; exitCode = $code } }
            } else {
                $after = Get-ThreatCount
                if ($code -eq 0) { Add-ReportEvent "scan" "Defender $kind scan finished" }
                if (Test-AttackActive) {
                    Write-AttackUserLog "Defender $kind scan $(if ($code -eq 0) { 'finished' } else { "didn't finish (code $code)" }), $([Math]::Max(0, $after - $script:ThreatsBefore)) new threat(s)" "defender" @{ scan = $kind; exitCode = $code; newThreats = [Math]::Max(0, $after - $script:ThreatsBefore) }
                    [void](Write-AttackDefenderFindings)
                }
                if ($after -gt $script:ThreatsBefore) {
                    Notify "Defender $kind scan found $($after - $script:ThreatsBefore) threat(s) and dealt with them. See More > Show threat history."
                } elseif ($code -eq 0) {
                    Notify "Defender $kind scan finished. No threats found." "Info"
                } else {
                    Notify "Defender's $kind scan didn't finish (code $code). Try it from Windows Security."
                }
            }
        } else { $scanning = $true }
    }
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
    } catch {
        $lblDef.Text = "Defender status unavailable"; $dotDef.Tag = $Grey; $dotDef.Invalidate()
        $lblDefInfo.Text = "Windows didn't report Defender's status."
        $lblDefThreats.Text = ""
        foreach ($b in $btnQuick, $btnFull) { $b.Enabled = $false }
        return
    }
    $active = $mp.AMServiceEnabled -and $mp.AntivirusEnabled
    $rtp = [bool]$mp.RealTimeProtectionEnabled
    if (-not $active) {
        $lblDef.Text = "Defender isn't active"; $dot = $Grey
        $lblDefInfo.Text = "Another antivirus may be in charge."
    } elseif (-not $rtp) {
        $lblDef.Text = "Defender real-time protection is OFF"; $dot = $Red
        $lblDefInfo.Text = "Turn it back on in Windows Security."
    } else {
        $lblDef.Text = "Defender is on"; $dot = $Green
        $sigAge = (Get-Date) - [datetime]$mp.AntivirusSignatureLastUpdated
        if ($sigAge.TotalDays -gt 3) { $dot = $Amber }
        $lastScan = @($mp.QuickScanEndTime, $mp.FullScanEndTime) | Where-Object { $_ } | Sort-Object -Descending | Select-Object -First 1
        $lblDefInfo.Text = "Definitions updated $(Format-Ago $mp.AntivirusSignatureLastUpdated)  $([char]0x00B7)  last scan $(Format-Ago $lastScan)"
    }
    if ($scanning) {
        $lblDefInfo.Text = if ($script:ScanKind -eq "update") { "Updating virus definitions..." } else { "$((Get-Culture).TextInfo.ToTitleCase($script:ScanKind)) scan running. You can keep using your PC." }
        $dot = $Blue
    }
    $dotDef.Tag = $dot; $dotDef.Invalidate()
    if ($script:LastRtp -eq $true -and -not $rtp) {
        Notify "Defender real-time protection was turned off."
        Add-ReportEvent "problem" "Defender real-time protection was turned off"
    }
    $script:LastRtp = $rtp

    try {
        $since = (Get-Date).AddDays(-30)
        $recent = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -gt $since })
        if ($recent.Count -eq 0) { $lblDefThreats.Text = "No threats found in the last 30 days."; $lblDefThreats.ForeColor = $C.Muted }
        else { $lblDefThreats.Text = "$($recent.Count) threat(s) found in the last 30 days. See More > Show threat history."; $lblDefThreats.ForeColor = $Red }
    } catch { $lblDefThreats.Text = "" }

    foreach ($b in $btnQuick, $btnFull) { $b.Enabled = $active -and -not $scanning }
    $miScan.Enabled = $active -and -not $scanning
    $miDefUpdate.Enabled = $active -and -not $scanning

    try {
        $pref = Get-MpPreference -ErrorAction Stop
        $DefItems.cfa.Checked     = $pref.EnableControlledFolderAccess -eq 1
        $DefItems.pua.Checked     = $pref.PUAProtection -eq 1
        $DefItems.network.Checked = $pref.EnableNetworkProtection -eq 1
        foreach ($i in $DefItems.Values) { $i.Enabled = $active }
    } catch {
        foreach ($i in $DefItems.Values) { $i.Enabled = $false }
    }
}

# Scans and updates run as your normal user through Defender's own tool,
# in the background, so no Windows prompt is needed.
function Start-DefenderJob([string]$kind, [switch]$NoAsk) {
    if ($script:ScanProc -and -not $script:ScanProc.HasExited) { return }
    if (-not (Test-Path $MpCmd)) {
        [void][System.Windows.Forms.MessageBox]::Show("Couldn't find Defender's scanner on this PC.", $AppName, "OK", "Error"); return
    }
    $args2 = switch ($kind) {
        "quick"  { @("-Scan", "-ScanType", "1") }
        "full"   { @("-Scan", "-ScanType", "2") }
        "update" { @("-SignatureUpdate") }
    }
    # In Liminary Attack Mode only Defender's own connection to Microsoft is open.
    if ($kind -eq "update" -and (Test-AttackActive)) { $args2 += "-MMPC" }
    if ($kind -eq "full" -and -not $NoAsk) {
        $r = [System.Windows.Forms.MessageBox]::Show("A full scan checks every file and can take an hour or more. Your PC stays usable meanwhile. Start it?", $AppName, "YesNo", "Question")
        if ($r -ne "Yes") { return }
    }
    $script:ScanKind = $kind
    $script:ThreatsBefore = Get-ThreatCount
    $script:ScanProc = Start-Process -FilePath $MpCmd -ArgumentList $args2 -WindowStyle Hidden -PassThru
    if ($kind -ne "update") { Notify "Defender $kind scan started. FierSec will tell you when it's done." "Info" }
    if (Test-AttackActive) { Write-AttackUserLog "Defender $(if ($kind -eq 'update') { 'definition update' } else { "$kind scan" }) started" "defender" @{ scan = $kind } }
    Update-Defender
}

function Set-DefenderSwitch([string]$name, [bool]$on) {
    if ($on -and $name -eq "cfa") {
        $r = [System.Windows.Forms.MessageBox]::Show(
            "Turn on ransomware protection?`n`nApps Windows doesn't know can't change files in Documents, Pictures, Videos, Music and Desktop. If one of your apps gets blocked, Windows tells you, and you can allow it in Windows Security > Ransomware protection.",
            $AppName, "YesNo", "Question")
        if ($r -ne "Yes") { return }
    }
    $code = Invoke-Admin "defender-set" "" @("-Setting", $name, "-Value", $(if ($on) { "on" } else { "off" }))
    if ($code -eq 0 -and $on) { Add-ReportEvent "fixed" "Turned on $($DefSwitches[$name].ToLower())" }
    if ($code -ne 0 -and $code -ne -1) {
        [void][System.Windows.Forms.MessageBox]::Show("Windows didn't accept the change. If Tamper Protection or a work policy manages Defender, change it in Windows Security instead.", $AppName, "OK", "Warning")
    }
    Update-Defender
}

# ---------- Weekly report (report.ps1) ----------
. (Join-Path $PSScriptRoot "report.ps1")
Register-NordReport   # nordvpn-ui.ps1

# ---------- Blocklists (blocklists-ui.ps1; facts from blocklists.ps1) ----------
. (Join-Path $PSScriptRoot "blocklists-ui.ps1")

# ---------- Liminary Attack Mode (attack-mode.ps1, its window in attack-ui.ps1) ----------
. (Join-Path $PSScriptRoot "attack-mode.ps1")
. (Join-Path $PSScriptRoot "attack-ui.ps1")
. (Join-Path $PSScriptRoot "attack-timeline.ps1")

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
        "Turn off ad and malware blocking until you turn it back on?`n`nTip: Pause turns it back on by itself.",
        $AppName, "YesNo", "Warning")
    return $r -eq "Yes"
}

function Do-Toggle {
    switch ($script:State.agh) {
        "down" {
            $code = Invoke-Admin "start-adguard"
            if ($code -eq 0) { Add-ReportEvent "fixed" "Restarted the blocking service" }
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
    if ($up -and $script:State.nord -eq "on") {
        $r = [System.Windows.Forms.MessageBox]::Show(
            "NordVPN is already connected, so you're protected.`n`nConnecting FierSec's VPN as well makes the two fight over your connection, and either may stop working. Connect anyway?",
            $AppName, "YesNo", "Warning", "Button2")
        if ($r -ne "Yes") { return }
    }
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
        7  { "The VPN is on, but without your VPN rules, so everything goes through it. Split tunneling needs Windows Firewall on and the VPN server reachable." }
        default { "Couldn't change the VPN. Open the WireGuard app to see its log." }
    }
    if ($msg) { [System.Windows.Forms.MessageBox]::Show($msg, $AppName, "OK", $(if ($code -eq 7) { "Warning" } else { "Error" })) | Out-Null }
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

# ---------- Ask FierSec add-on (optional) ----------
$script:HasAssistant = $false
$TopTip = New-Object System.Windows.Forms.ToolTip
function Update-AssistantEntry {
    $script:HasAssistant = Test-Path $AssistantScript
    $lnkAsk.Visible = $script:HasAssistant
    $miAsk.Visible = $script:HasAssistant
    foreach ($row in $TopRows) {
        $row[0].Cursor = if ($script:HasAssistant) { [System.Windows.Forms.Cursors]::Hand } else { [System.Windows.Forms.Cursors]::Default }
        $TopTip.SetToolTip($row[0], $(if ($script:HasAssistant) { "Ask FierSec why this was blocked" } else { "" }))
    }
}
function Open-Assistant([string]$question = "") {
    if (-not (Test-Path $AssistantScript)) { Update-AssistantEntry; return }
    $argList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", "`"$AssistantScript`"")
    # Only plain text goes on the command line (the question is built here, from a checked domain).
    if ($question -match '^[A-Za-z0-9 .?-]+$') { $argList += @("-Question", "`"$question`"") }
    Start-Process -FilePath "powershell.exe" -ArgumentList $argList -WindowStyle Hidden
}

# The file checker is its own window (FierSec-FileCheck.ps1), the same one
# Explorer's "Check with FierSec" opens. With no path it asks for a file.
function Open-FileCheck([string]$path = "") {
    $argList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", "`"$(Join-Path $PSScriptRoot "FierSec-FileCheck.ps1")`"")
    if ($path) { $argList += @("-Path", "`"$path`"") }
    Start-Process -FilePath "powershell.exe" -ArgumentList $argList -WindowStyle Hidden
}

# Open just above the system tray, like other tray apps.
function Show-Main {
    $area = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
    if ($form.WindowState -ne "Maximized") {
        # On short screens, fit the window and let it scroll.
        if ($form.Height -gt $area.Height - 24) { $form.Height = $area.Height - 24 }
        $form.Location = New-Object System.Drawing.Point ($area.Right - $form.Width - 12), ($area.Bottom - $form.Height - 12)
    }
    $first = -not $script:LayoutInfo
    $form.Show()
    if ($first) {
        # Shown at standard size once, so positions are saved after scaling.
        $form.WindowState = "Normal"
        Save-Layout
        $form.WindowState = if ($script:Settings.Window -eq "Maximized") { "Maximized" } else { "Normal" }
    } elseif ($form.WindowState -eq "Minimized") {
        $form.WindowState = if ($script:Settings.Window -eq "Maximized") { "Maximized" } else { "Normal" }
    }
    $form.Activate()
    Update-AssistantEntry
    Refresh-All -WithStats
}


. (Join-Path $PSScriptRoot "split-dialog.ps1")   # Show-SplitRules
. (Join-Path $PSScriptRoot "browser-extension.ps1")   # Sync-BrowserExtension, Show-BrowserExtensionHelp

function Show-Settings {
    if ($script:InDialog) { return }
    $script:InDialog = $true
    $dlg = New-Object System.Windows.Forms.Form
    $dlg.AutoScaleDimensions = New-Object System.Drawing.SizeF 96, 96
    $dlg.AutoScaleMode = "Dpi"
    $dlg.Text = "$AppName settings"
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

    $dw = 380
    $card = Add-Card $dlg 16 16 ($dw - 32) 262
    $y = 14
    $fields = @{}
    foreach ($f in @(
        @{ k = "User";     l = "AdGuard Home user" },
        @{ k = "Password"; l = "AdGuard Home password" },
        @{ k = "Panel";    l = "Panel address" },
        @{ k = "Tunnel";   l = "WireGuard tunnel name" })) {
        [void](Add-Label $card 16 $y 300 18 $f.l $fontSmall $C.Muted)
        $tb = Add-Control $card "TextBox" 16 ($y + 19) ($dw - 64) 24
        $tb.BorderStyle = "FixedSingle"
        $tb.BackColor = $C.Card; $tb.ForeColor = $C.Text
        $tb.Text = $script:Settings.($f.k)
        if ($f.k -eq "Password") { $tb.UseSystemPasswordChar = $true }
        $fields[$f.k] = $tb
        $y += 54
    }
    [void](Add-Label $card 16 $y ($dw - 64) 30 "Stored encrypted, readable only by your Windows account, and only sent to this PC." $fontSmall $C.Muted)

    $ok = Add-Button $dlg ($dw - 16 - 196) 290 94 32 "Save" $true
    $cancel = Add-Button $dlg ($dw - 16 - 94) 290 94 32 "Cancel"
    $dlg.ClientSize = New-Object System.Drawing.Size $dw, 338
    $dlg.AcceptButton = $ok; $dlg.CancelButton = $cancel
    $ok.DialogResult = "OK"; $cancel.DialogResult = "Cancel"
    if (-not $script:Settings.Password) { $dlg.Add_Shown({ $fields.Password.Focus() }) }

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
$btnPause.Add_Click({ $pauseMenu.Show($btnPause, (New-Object System.Drawing.Point 0, $btnPause.Height)) })
$btnPanel.Add_Click({ Open-Panel })
$btnVpn.Add_Click({ Do-Vpn })
$lnkSettings.Add_LinkClicked({ Show-Settings })
$lnkSplit.Add_LinkClicked({ Show-SplitRules })
$btnQuick.Add_Click({ Start-DefenderJob "quick" })
$btnFull.Add_Click({ Start-DefenderJob "full" })
$btnDefMore.Add_Click({ $defMenu.Show($btnDefMore, (New-Object System.Drawing.Point 0, $btnDefMore.Height)) })
$miDefUpdate.Add_Click({ Start-DefenderJob "update" })
$miDefHistory.Add_Click({ Start-Process "windowsdefender://threathistory/" })
$miDefOpen.Add_Click({ Start-Process "windowsdefender:" })
$miScan.Add_Click({ Start-DefenderJob "quick" })
$miCheckup.Add_Click({ Show-Checkup })
$btnAttack.Add_Click({ Show-AttackWindow })
$miAttack.Add_Click({ Show-AttackWindow })
$miDefCheck.Add_Click({ Open-FileCheck })
$miCheck.Add_Click({ Open-FileCheck })
$miExt.Add_Click({ Show-BrowserExtensionHelp })
# Drop a file on the window to check it.
$form.AllowDrop = $true
$form.Add_DragEnter({
    param($s, $e)
    if ($e.Data.GetDataPresent([System.Windows.Forms.DataFormats]::FileDrop)) { $e.Effect = "Copy" }
})
$form.Add_DragDrop({
    param($s, $e)
    foreach ($f in @($e.Data.GetData([System.Windows.Forms.DataFormats]::FileDrop))) {
        if (Test-Path -LiteralPath $f -PathType Leaf) { Open-FileCheck $f }
    }
})
$lnkUpdate.Add_LinkClicked({ if ($script:Update) { Install-Update } else { Check-Updates -Manual } })
$lnkWifi.Add_LinkClicked({ Do-WifiPause })
$miWifi.Add_Click({ Do-WifiPause })

$miOpen.Add_Click({ Show-Main })
$miAsk.Add_Click({ Open-Assistant })
$lnkAsk.Add_LinkClicked({ Open-Assistant })
$miReport.Add_Click({ Show-ReportWindow })
$miLists.Add_Click({ Show-Blocklists })
$lnkReport.Add_LinkClicked({ Show-ReportWindow })
$tray.Add_BalloonTipClicked({
    if ($script:NotifyClick -eq "report") { Show-ReportWindow -Latest }
    elseif ($script:NotifyClick -eq "blocklists") { Show-Blocklists }
    elseif ($script:NotifyClick -eq "nordvpn") { Show-Page "nord"; Show-Main }
    else { Show-Main }
})
$miToggle.Add_Click({ Do-Toggle })
$miVpn.Add_Click({ Do-Vpn })
$miPanel.Add_Click({ Open-Panel })
$miAbout.Add_Click({ Show-Page "about"; Show-Main })
$miExit.Add_Click({
    $script:Exiting = $true
    try { Save-ReportTime } catch { }
    $tray.Visible = $false
    $form.Close()
    [System.Windows.Forms.Application]::Exit()
})
# One click on the shield opens or hides the window; right-click shows the menu.
$tray.Add_MouseClick({
    param($s, $e)
    if ($e.Button -ne "Left") { return }
    if ($form.Visible -and $form.WindowState -ne "Minimized") { $form.Hide() } else { Show-Main }
})

# Closing the window hides it to the tray; Exit in the tray menu quits.
$form.Add_FormClosing({
    param($sender, $e)
    if (-not $script:Exiting -and $e.CloseReason -eq "UserClosing") { $e.Cancel = $true; $form.Hide() }
})
$form.Add_KeyDown({ param($s, $e) if ($e.KeyCode -eq "Escape") { $form.Hide() } })
$form.KeyPreview = $true

$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = $PollSeconds * 1000
$script:Tick = 0
$timer.Add_Tick({
    if ($script:InDialog) { return }
    $script:Tick++
    # Status every few seconds; stats every 30 seconds, and only while the window is open.
    $withStats = $form.Visible -and ($script:Tick % 10 -eq 0)
    Refresh-All -WithStats:$withStats
    Update-Firewall
    try { Update-AttackMode } catch { }
    # Look for a new version shortly after start, then every 12 hours.
    if ($script:Tick % 14400 -eq 5) { Check-Updates }
    # Security checkup shortly after start, then every 6 hours.
    if ($script:Tick % 7200 -eq 8) { try { Invoke-Checkup -Background | Out-Null } catch { } }
    try { Invoke-ReportTick $script:Tick } catch { }
    try { Invoke-BlocklistTick $script:Tick } catch { }
})

# ---------- Start ----------
$script:VpnActionAt = [datetime]::MinValue
$script:InDialog = $false
$script:Exiting = $false
$script:NotifyClick = ""
try { Initialize-Report (Get-InstalledVersion) } catch { }
try { Update-AboutPage } catch { }
# Opens the window when the app is started again (see "One copy only").
$showTimer = New-Object System.Windows.Forms.Timer
$showTimer.Interval = 300
$showTimer.Add_Tick({ if (-not $script:InDialog -and $script:ShowSignal.WaitOne(0)) { Show-Main } })

Update-AssistantEntry
[void](Sync-BrowserExtension)
if (-not $script:Settings.Password) { Show-Settings }
if ($Background) { Refresh-All -WithStats } else { Show-Main }
Start-FirewallMonitor
Start-AttackMonitor
$timer.Start()
$showTimer.Start()
$ctx = New-Object System.Windows.Forms.ApplicationContext
[System.Windows.Forms.Application]::Run($ctx)
$timer.Stop()
Stop-FirewallMonitor
Stop-AttackMonitor
$tray.Dispose()
$script:Mutex.ReleaseMutex()
