<#
.SYNOPSIS
  FierSec file checker. Looks a file up on VirusTotal, where 70+ antivirus
  engines have scanned it, and says in plain words whether it's safe.

  Privacy: by default only the file's SHA-256 fingerprint is sent, never
  the file. If VirusTotal has never seen the file, you can choose to
  upload it, after a warning: uploaded files can be downloaded by
  VirusTotal's paying customers, so never upload anything personal.

  Needs your own free VirusTotal API key, which is kept encrypted for your
  Windows account (DPAPI) in %APPDATA%\FierSec\virustotal.json.

  Started by "Check with FierSec" when you right-click a file in Explorer,
  or from the FierSec app. To run it by hand:
    powershell -NoProfile -ExecutionPolicy Bypass -File .\FierSec-FileCheck.ps1 -Path C:\path\to\file
  With no -Path it asks which file to check.
#>
[CmdletBinding()]
param([string]$Path = "")

$ErrorActionPreference = "Stop"
$LogFile = Join-Path $env:LOCALAPPDATA "FierSec\filecheck-error.log"

trap {
    $text = "$(Get-Date -Format s) $($_.Exception.Message)`r`n$($_.InvocationInfo.PositionMessage)`r`n$($_.ScriptStackTrace)`r`n"
    try {
        New-Item -ItemType Directory -Path (Split-Path $LogFile) -Force | Out-Null
        Add-Content -Path $LogFile -Value $text
    } catch { }
    try {
        Add-Type -AssemblyName System.Windows.Forms
        [void][System.Windows.Forms.MessageBox]::Show("The FierSec file checker stopped:`n`n$($_.Exception.Message)`n`nDetails were saved to $LogFile", "FierSec Genesis", "OK", "Error")
    } catch { }
    [Environment]::Exit(1)
}
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$script:Native = $null
try {
    $script:Native = Add-Type -Name FierSecCheckNative -Namespace FierSec -PassThru -MemberDefinition @"
[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
[System.Runtime.InteropServices.DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(System.IntPtr hwnd, int attr, ref int value, int size);
public static void DarkTitleBar(System.IntPtr hwnd) { int on = 1; DwmSetWindowAttribute(hwnd, 20, ref on, 4); }
"@
    [void]$script:Native::SetProcessDPIAware()
} catch { }

$AppName  = "FierSec Genesis"
$KeyFile  = Join-Path $env:APPDATA "FierSec\virustotal.json"
$VtApi    = "https://www.virustotal.com/api/v3"
$VtJoin   = "https://www.virustotal.com/gui/join-us"
$MaxUpload = 650MB   # VirusTotal's limit for uploads through the API
$MpCmd    = Join-Path $env:ProgramFiles "Windows Defender\MpCmdRun.exe"

# ---------- API key (encrypted for this Windows user with DPAPI) ----------
function Get-ApiKey {
    if (-not (Test-Path $KeyFile)) { return "" }
    try {
        $saved = Get-Content $KeyFile -Raw | ConvertFrom-Json
        if (-not $saved.ApiKey) { return "" }
        $secure = ConvertTo-SecureString $saved.ApiKey
        return [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
    } catch { return "" }
}

# An empty key is saved as "asked already", so the key prompt only pops up
# by itself once. The VirusTotal key link in the window always works.
function Save-ApiKey([string]$key) {
    New-Item -ItemType Directory -Path (Split-Path $KeyFile) -Force | Out-Null
    $enc = ""
    if ($key) { $enc = ConvertTo-SecureString $key -AsPlainText -Force | ConvertFrom-SecureString }
    [pscustomobject]@{ ApiKey = $enc } | ConvertTo-Json | Set-Content $KeyFile
}

# ---------- Theme and building blocks (same look as the FierSec app) ----------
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
    $C = @{ Bg = (Rgb 17 19 24); Card = (Rgb 28 31 38); Text = (Rgb 243 244 246); Muted = (Rgb 156 163 175); Border = (Rgb 42 46 55); Hover = (Rgb 38 42 51) }
} else {
    $C = @{ Bg = (Rgb 243 244 246); Card = $White; Text = (Rgb 17 24 39); Muted = (Rgb 107 114 128); Border = (Rgb 229 231 235); Hover = (Rgb 243 244 246) }
}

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
        "bang"  { $g.DrawLine($pen, (P 16 9.5), (P 16 17.5)); $g.FillEllipse((New-Object System.Drawing.SolidBrush $ink), [float](14.3 * $s), [float](20.5 * $s), [float](3.4 * $s), [float](3.4 * $s)) }
        "cross" { $g.DrawLine($pen, (P 11.5 11.5), (P 20.5 20.5)); $g.DrawLine($pen, (P 20.5 11.5), (P 11.5 20.5)) }
        default { $g.DrawLine($pen, (P 11.5 16), (P 20.5 16)) }
    }
    $g.Dispose()
    return $bmp
}
# The mark differs by verdict, so it's clear without relying on colour.
$Looks = @{
    clean   = @{ Color = $Green; Mark = "tick" }
    caution = @{ Color = $Amber; Mark = "bang" }
    bad     = @{ Color = $Red;   Mark = "cross" }
    unknown = @{ Color = $Grey;  Mark = "dash" }
    working = @{ Color = $Blue;  Mark = "dash" }
}
$Icons = @{}; $HeroArt = @{}
foreach ($k in $Looks.Keys) {
    $Icons[$k]   = [System.Drawing.Icon]::FromHandle((New-ShieldBitmap 32 $Looks[$k].Color $White $Looks[$k].Mark).GetHicon())
    $HeroArt[$k] = New-ShieldBitmap 52 $White $Looks[$k].Color $Looks[$k].Mark
}

$FontFace = "Segoe UI"
function New-Font([float]$size, [string]$style = "Regular", [string]$face = $FontFace) {
    return New-Object System.Drawing.Font($face, $size, [System.Drawing.FontStyle]$style)
}
$font      = New-Font 9
$fontSmall = New-Font 8.25
$fontTitle = New-Font 15 "Regular" "Segoe UI Semibold"
$fontHead  = New-Font 10.5 "Regular" "Segoe UI Semibold"
$fontMono  = New-Font 8.25 "Regular" "Consolas"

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
function Add-Card($parent, [int]$x, [int]$y, [int]$w, [int]$h) {
    $p = Add-Control $parent "Panel" $x $y $w $h
    $p.BackColor = $C.Card
    $p.Add_Paint({
        param($s, $e)
        $pen = New-Object System.Drawing.Pen $C.Border
        $e.Graphics.DrawRectangle($pen, 0, 0, $s.Width - 1, $s.Height - 1)
        $pen.Dispose()
    })
    return $p
}
function Set-ButtonStyle($b, [bool]$primary, [System.Drawing.Color]$accent) {
    if ($primary) {
        $b.BackColor = $accent; $b.ForeColor = $White
        $b.FlatAppearance.BorderColor = $accent
        $b.FlatAppearance.MouseOverBackColor = [System.Drawing.Color]::FromArgb([Math]::Max(0, $accent.R - 20), [Math]::Max(0, $accent.G - 20), [Math]::Max(0, $accent.B - 20))
    } else {
        $b.BackColor = $C.Card; $b.ForeColor = $C.Text
        $b.FlatAppearance.BorderColor = $C.Border
        $b.FlatAppearance.MouseOverBackColor = $C.Hover
    }
    $b.FlatAppearance.MouseDownBackColor = $b.FlatAppearance.MouseOverBackColor
}
function Add-Button($parent, [int]$x, [int]$y, [int]$w, [int]$h, [string]$text, [bool]$primary = $false) {
    $b = Add-Control $parent "Button" $x $y $w $h $text
    $b.FlatStyle = "Flat"
    $b.Font = $font
    $b.Cursor = [System.Windows.Forms.Cursors]::Hand
    $b.UseVisualStyleBackColor = $false
    Set-ButtonStyle $b $primary $Blue
    return $b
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
function Set-DarkTitleBar($f) {
    if (-not $script:Dark) { return }
    $f.Add_HandleCreated({
        param($s, $e)
        try { if ($script:Native) { $script:Native::DarkTitleBar($s.Handle) } } catch { }
    })
}
function Show-Message([string]$text, [string]$kind = "Information", [string]$buttons = "OK") {
    return [System.Windows.Forms.MessageBox]::Show($script:Form, $text, $AppName, $buttons, $kind)
}

# ---------- Background work ----------
# Hashing a big file and talking to VirusTotal can take a while, so it runs
# in a separate runspace and the window stays responsive. Only one job runs
# at a time. The code below is all the job can see.
$WorkerCode = {
    $ErrorActionPreference = "Stop"
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    Add-Type -AssemblyName System.Web.Extensions

    # Safe lookup in parsed JSON: missing keys give $null instead of an error.
    function V($o, [string[]]$keys) {
        foreach ($k in $keys) {
            if ($o -is [Collections.IDictionary] -and $o.ContainsKey($k)) { $o = $o[$k] } else { return $null }
        }
        return $o
    }

    function Open-Shared([string]$p) {
        # Allow files that another program has open (a download in progress, say).
        return [IO.File]::Open($p, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]"ReadWrite, Delete")
    }

    function Get-Sha256([string]$p) {
        $fs = Open-Shared $p
        try {
            $sha = [Security.Cryptography.SHA256]::Create()
            return (($sha.ComputeHash($fs) | ForEach-Object { $_.ToString("x2") }) -join "")
        } finally { $fs.Dispose() }
    }

    # Returns @{ Code; Data }. Throws only when VirusTotal can't be reached.
    function Invoke-Vt([string]$method, [string]$url, [string]$key, [string]$uploadFile = "") {
        $req = [Net.HttpWebRequest]::Create($url)
        $req.Method = $method
        $req.UserAgent = "FierSec-Genesis"
        $req.Accept = "application/json"
        $req.Headers["x-apikey"] = $key
        $req.Timeout = 30000
        $req.ReadWriteTimeout = 60000
        if ($uploadFile) {
            # Sent under a neutral name, so a personal file name isn't shared.
            $ext = [IO.Path]::GetExtension($uploadFile) -replace '[^A-Za-z0-9.]', ''
            $boundary = "----FierSec" + [Guid]::NewGuid().ToString("N")
            $head = [Text.Encoding]::ASCII.GetBytes("--$boundary`r`nContent-Disposition: form-data; name=`"file`"; filename=`"file$ext`"`r`nContent-Type: application/octet-stream`r`n`r`n")
            $tail = [Text.Encoding]::ASCII.GetBytes("`r`n--$boundary--`r`n")
            $fs = Open-Shared $uploadFile
            try {
                $req.ContentType = "multipart/form-data; boundary=$boundary"
                $req.ContentLength = $head.Length + $fs.Length + $tail.Length
                $req.AllowWriteStreamBuffering = $false
                $req.Timeout = 900000
                $req.ReadWriteTimeout = 900000
                $out = $req.GetRequestStream()
                try {
                    $out.Write($head, 0, $head.Length)
                    $fs.CopyTo($out, 1MB)
                    $out.Write($tail, 0, $tail.Length)
                } finally { $out.Close() }
            } finally { $fs.Dispose() }
        } elseif ($method -eq "POST") {
            $req.ContentLength = 0
        }
        $resp = $null
        try {
            $resp = $req.GetResponse()
        } catch {
            $ex = $_.Exception
            while ($ex -and -not ($ex -is [Net.WebException])) { $ex = $ex.InnerException }
            if ($ex -and $ex.Response) { $resp = $ex.Response }
            else { throw "Couldn't reach VirusTotal. Check the internet connection." }
        }
        try {
            $code = [int]$resp.StatusCode
            $text = (New-Object IO.StreamReader($resp.GetResponseStream())).ReadToEnd()
        } finally { $resp.Close() }
        $data = $null
        if ($text.Trim()) {
            # Not ConvertFrom-Json: VirusTotal reports can hold keys that
            # differ only by case, which Windows PowerShell 5.1 rejects.
            $js = New-Object Web.Script.Serialization.JavaScriptSerializer
            $js.MaxJsonLength = [int]::MaxValue
            try { $data = $js.DeserializeObject($text) } catch { }
        }
        return @{ Code = $code; Data = $data }
    }

    # Turns an error answer into a message the window knows how to explain.
    function Assert-Ok($r) {
        if ($r.Code -ge 200 -and $r.Code -lt 300) { return }
        throw "VT$($r.Code)|$(V $r.Data 'error', 'message')"
    }

    function Get-Report([string]$sha, [string]$key) {
        $r = Invoke-Vt GET "$VtApi/files/$sha" $key
        if ($r.Code -eq 404) { return [pscustomobject]@{ Found = $false } }
        Assert-Ok $r
        $a = V $r.Data "data", "attributes"
        $stats = V $a "last_analysis_stats"
        $n = @{}
        foreach ($k in "malicious", "suspicious", "undetected", "harmless") { $n[$k] = [int](V $stats $k) }
        $hits = @()
        $results = V $a "last_analysis_results"
        if ($results -is [Collections.IDictionary]) {
            foreach ($engine in ($results.Keys | Sort-Object)) {
                $e = $results[$engine]
                $cat = V $e "category"
                if ($cat -in "malicious", "suspicious") {
                    $label = V $e "result"
                    if (-not $label) { $label = $cat }
                    $hits += [pscustomobject]@{ Engine = $engine; Result = $label; Malicious = ($cat -eq "malicious") }
                }
            }
        }
        $date = $null
        $ts = V $a "last_analysis_date"
        if ($ts) { $date = [DateTimeOffset]::FromUnixTimeSeconds([long]$ts).LocalDateTime }
        return [pscustomobject]@{
            Found      = $true
            Malicious  = $n.malicious
            Suspicious = $n.suspicious
            Engines    = $n.malicious + $n.suspicious + $n.undetected + $n.harmless
            Analysed   = $date
            Threat     = V $a "popular_threat_classification", "suggested_threat_label"
            Type       = V $a "type_description"
            Hits       = @($hits | Sort-Object { -not $_.Malicious }, Engine)
        }
    }

    # Uploads the file, waits for VirusTotal to scan it, then gets the report.
    function Send-File([string]$p, [string]$sha, [string]$key) {
        $url = "$VtApi/files"
        if ((Get-Item -LiteralPath $p).Length -gt 32MB) {
            # Files over 32 MB need a one-time upload address.
            $r = Invoke-Vt GET "$VtApi/files/upload_url" $key
            Assert-Ok $r
            $url = V $r.Data "data"
        }
        $r = Invoke-Vt POST $url $key $p
        Assert-Ok $r
        $id = V $r.Data "data", "id"
        $done = $false
        $deadline = (Get-Date).AddMinutes(8)
        while (-not $done -and (Get-Date) -lt $deadline) {
            Start-Sleep -Seconds 20   # free keys allow 4 requests a minute
            $s = Invoke-Vt GET "$VtApi/analyses/$id" $key
            if ($s.Code -eq 429) { continue }
            Assert-Ok $s
            $done = (V $s.Data "data", "attributes", "status") -eq "completed"
        }
        $report = Get-Report $sha $key
        $report | Add-Member -NotePropertyName Pending -NotePropertyValue (-not $done)
        return $report
    }
}

$script:Job = $null
function Start-Work([string]$task, [hashtable]$vars, [scriptblock]$onDone) {
    $rs = [runspacefactory]::CreateRunspace()
    $rs.Open()
    $rs.SessionStateProxy.SetVariable("VtApi", $VtApi)
    foreach ($k in $vars.Keys) { $rs.SessionStateProxy.SetVariable($k, $vars[$k]) }
    $ps = [powershell]::Create()
    $ps.Runspace = $rs
    [void]$ps.AddScript($WorkerCode.ToString() + "`n" + $task)
    $script:Job = @{ Ps = $ps; Rs = $rs; Handle = $ps.BeginInvoke(); OnDone = $onDone }
    $jobTimer.Start()
}

function Complete-Work {
    $j = $script:Job
    if (-not $j -or -not $j.Handle.IsCompleted) { return }
    $jobTimer.Stop()
    $script:Job = $null
    $result = $null; $err = $null
    try {
        $out = $j.Ps.EndInvoke($j.Handle)
        if ($out.Count -gt 0) { $result = $out[$out.Count - 1] }
    } catch {
        $ex = $_.Exception
        while ($ex.InnerException) { $ex = $ex.InnerException }
        $err = $ex.Message
    }
    $j.Ps.Dispose(); $j.Rs.Dispose()
    & $j.OnDone $result $err
}

# ---------- Window ----------
$W = 440; $M = 16; $CW = $W - 2 * $M

$form = New-Object System.Windows.Forms.Form
$script:Form = $form
$form.AutoScaleDimensions = New-Object System.Drawing.SizeF 96, 96
$form.AutoScaleMode = "Dpi"
$form.Text = "Check a file - $AppName"
$form.Icon = $Icons.working
$form.Font = $font
$form.FormBorderStyle = "FixedSingle"
$form.MaximizeBox = $false
$form.StartPosition = "CenterScreen"
$form.BackColor = $C.Bg
$form.ForeColor = $C.Text
$form.AllowDrop = $true
Set-DarkTitleBar $form

$hero = Add-Control $form "Panel" $M $M $CW 96
$hero.BackColor = $Blue
$heroPic = Add-Control $hero "PictureBox" 18 22 52 52
$heroPic.BackColor = [System.Drawing.Color]::Transparent
$heroPic.Image = $HeroArt.working
$lblVerdict = Add-Label $hero 84 14 ($CW - 100) 32 "Checking..." $fontTitle $White
$lblVerdictDetail = Add-Label $hero 86 46 ($CW - 100) 44 "" $font $White

# File details.
$y = $M + 96 + 12
$fileCard = Add-Card $form $M $y $CW 92
$lblName = Add-Label $fileCard 16 12 ($CW - 32) 22 "" $fontHead $C.Text
$lblInfo = Add-Label $fileCard 16 34 ($CW - 32) 18 "" $fontSmall $C.Muted
$txtHash = Add-Control $fileCard "TextBox" 14 60 ($CW - 90) 20
$txtHash.ReadOnly = $true; $txtHash.BorderStyle = "None"
$txtHash.BackColor = $C.Card; $txtHash.ForeColor = $C.Muted; $txtHash.Font = $fontMono
$lnkCopy = Add-Link $fileCard ($CW - 70) 58 56 20 "Copy"
$lnkCopy.TextAlign = "TopRight"

# Microsoft Defender's local scan (nothing leaves the PC).
$y += 92 + 12
$defCard = Add-Card $form $M $y $CW 58
$dotDef = Add-Control $defCard "Panel" 16 15 12 12
$dotDef.BackColor = $C.Card; $dotDef.Tag = $Grey
$dotDef.Add_Paint({
    param($s, $e)
    $e.Graphics.SmoothingMode = "AntiAlias"
    $e.Graphics.FillEllipse((New-Object System.Drawing.SolidBrush $s.Tag), 1, 1, $s.Width - 3, $s.Height - 3)
})
[void](Add-Label $defCard 34 9 ($CW - 50) 22 "Microsoft Defender" $fontHead $C.Text)
$lblDef = Add-Label $defCard 34 31 ($CW - 50) 18 "" $fontSmall $C.Muted

# What the engines said.
$y += 58 + 12
$resCard = Add-Card $form $M $y $CW 168
$lblResHead = Add-Label $resCard 16 12 ($CW - 32) 22 "VirusTotal" $fontHead $C.Text
$lblResSub = Add-Label $resCard 16 34 ($CW - 32) 18 "" $fontSmall $C.Muted
$lblHits = Add-Label $resCard 16 58 ($CW - 32) 100 "" $font $C.Text
$lblHits.AutoEllipsis = $false

# Actions.
$y += 168 + 12
$bw = [int](($CW - 16) / 3)
$btnReport = Add-Button $form $M $y $bw 34 "Full report" $true
$btnUpload = Add-Button $form ($M + $bw + 8) $y $bw 34 "Upload..."
$btnDefender = Add-Button $form ($M + 2 * ($bw + 8)) $y $bw 34 "Scan with Defender"
$y += 34 + 10
$lnkAnother = Add-Link $form $M $y 130 20 "Check another file"
$lnkAgain = Add-Link $form ($M + 136) $y 100 20 "Check again"
$lnkKey = Add-Link $form ($M + $CW - 120) $y 120 20 "VirusTotal key"
$lnkKey.TextAlign = "TopRight"
$form.ClientSize = New-Object System.Drawing.Size $W, ($y + 20 + $M)

$jobTimer = New-Object System.Windows.Forms.Timer
$jobTimer.Interval = 200
$jobTimer.Add_Tick({ Complete-Work })

# ---------- State and display ----------
$script:File = ""; $script:Sha = ""; $script:Report = $null; $script:DefProc = $null
$script:Def = ""      # Defender result for this file: running, clean, threat, error or none
$script:VtKind = ""   # VirusTotal: report, error, nokey, or "" while checking

function Format-Size([long]$b) {
    if ($b -ge 1GB) { return "{0:0.0} GB" -f ($b / 1GB) }
    if ($b -ge 1MB) { return "{0:0.0} MB" -f ($b / 1MB) }
    if ($b -ge 1KB) { return "{0:0} KB" -f ($b / 1KB) }
    return "$b bytes"
}

function Format-Ago($when) {
    if (-not $when) { return "" }
    $d = (Get-Date) - [datetime]$when
    if ($d.TotalHours -lt 1) { return "less than an hour ago" }
    if ($d.TotalDays -lt 1) { return "$([int][Math]::Floor($d.TotalHours)) h ago" }
    if ($d.TotalDays -lt 2) { return "yesterday" }
    if ($d.TotalDays -lt 60) { return "$([int][Math]::Floor($d.TotalDays)) days ago" }
    return "on " + ([datetime]$when).ToString("d")
}

function Set-Verdict([string]$look, [string]$title, [string]$detail) {
    $hero.BackColor = $Looks[$look].Color
    $heroPic.Image = $HeroArt[$look]
    $form.Icon = $Icons[$look]
    $lblVerdict.Text = $title
    $lblVerdictDetail.Text = $detail
}

function Set-Busy([bool]$busy) {
    foreach ($c in $lnkAnother, $lnkAgain, $lnkKey) { $c.Enabled = -not $busy }
    $btnReport.Enabled = (-not $busy) -and [bool]$script:Sha
    if ($busy) { $btnUpload.Enabled = $false }
    $form.AllowDrop = -not $busy
    if ($busy) { $form.Cursor = [System.Windows.Forms.Cursors]::AppStarting } else { $form.Cursor = [System.Windows.Forms.Cursors]::Default }
}

function Show-Report($r) {
    $script:Report = $r
    $script:VtKind = "report"
    $btnReport.Enabled = $true
    $btnUpload.Visible = $true
    $btnUpload.Enabled = -not $r.Found
    Set-ButtonStyle $btnUpload (-not $r.Found) $Blue
    Set-ButtonStyle $btnReport $r.Found $Blue
    if (-not $r.Found) {
        Set-Verdict "unknown" "VirusTotal hasn't seen this file" "No one has uploaded it yet, so there's no verdict. Scan it with Defender, or upload it if it isn't personal."
        $lblResHead.Text = "No report yet"
        $lblResSub.Text = "Only the file's fingerprint was sent. The file itself stayed on this PC."
        $lblHits.Text = "Rare files are often new or home-made programs. That isn't a sign of danger by itself, but be careful with programs from a source you don't trust."
        Update-Combined
        return
    }
    $when = Format-Ago $r.Analysed
    if ($r.Engines -eq 0) {
        Set-Verdict "unknown" "Not scanned yet" "VirusTotal knows this file but hasn't finished scanning it. Try Check again in a minute."
    } elseif ($r.Malicious -ge 3) {
        $what = if ($r.Threat) { " It's identified as $($r.Threat)." } else { "" }
        Set-Verdict "bad" "Dangerous file" "$($r.Malicious) of $($r.Engines) antivirus engines call this file malicious.$what Don't open it; delete it."
    } elseif ($r.Malicious -gt 0 -or $r.Suspicious -gt 0) {
        $n = $r.Malicious + $r.Suspicious
        Set-Verdict "caution" "A few engines flag this file" "$n of $($r.Engines) engines flag it. Often a false alarm for new or little-known apps, but only open it if you trust where it came from."
    } else {
        Set-Verdict "clean" "No engine flagged this file" "$($r.Engines) antivirus engines checked it. That's a good sign, not a guarantee."
    }
    if ($r.Pending) {
        $lblVerdictDetail.Text = "VirusTotal is still scanning the upload. Click Check again in a few minutes for the full result."
    }
    $lblResHead.Text = if ($r.Hits.Count) { "Flagged by $($r.Hits.Count) engine(s)" } else { "Not flagged by any engine" }
    $sub = @()
    if ($r.Type) { $sub += $r.Type }
    if ($when) { $sub += "last scanned $when" }
    $lblResSub.Text = $sub -join "  $([char]0x00B7)  "
    if ($r.Hits.Count) {
        $lines = @($r.Hits | Select-Object -First 6 | ForEach-Object { "$($_.Engine): $($_.Result)" })
        if ($r.Hits.Count -gt 6) { $lines += "and $($r.Hits.Count - 6) more in the full report" }
        $lblHits.Text = $lines -join "`n"
    } else {
        $lblHits.Text = "Every engine that scanned it found nothing."
    }
    if ($r.Analysed -and ((Get-Date) - $r.Analysed).TotalDays -gt 30) {
        $lblHits.Text += "`n`nThis result is over a month old. New threats are found all the time, so the full report on VirusTotal lets you ask for a fresh scan."
    }
    Update-Combined
}

function Show-VtError([string]$err) {
    $script:VtKind = "error"
    $code = ""; $msg = $err
    if ($err -match '^VT(\d+)\|(.*)$') { $code = $Matches[1]; $msg = $Matches[2] }
    switch ($code) {
        "401" {
            Set-Verdict "unknown" "VirusTotal didn't accept the key" "Check the API key: click VirusTotal key below."
            $lblHits.Text = "Copy the key again from your VirusTotal profile (top right, API key)."
        }
        "429" {
            Set-Verdict "unknown" "Too many checks for now" "Free VirusTotal keys allow 4 checks a minute and 500 a day. Wait a minute, then click Check again."
            $lblHits.Text = ""
        }
        default {
            Set-Verdict "unknown" "Couldn't check this file" $(if ($msg) { $msg } else { "VirusTotal answered with an error ($code)." })
            $lblHits.Text = ""
        }
    }
    $lblResHead.Text = "VirusTotal"; $lblResSub.Text = ""
    Update-Combined
}

# Defender's result wins when it found something. Without a VirusTotal
# result, Defender's own result is the verdict.
function Update-Combined {
    $vtVerdict = $script:VtKind -eq "report" -and $script:Report.Found -and $script:Report.Engines -gt 0
    switch ($script:Def) {
        "threat" {
            Set-Verdict "bad" "Defender found a threat" "Microsoft Defender flagged this file and dealt with it, usually by quarantining it. Don't restore it unless you're sure. See Windows Security > Protection history."
        }
        "clean" {
            if ($script:VtKind -eq "nokey") {
                Set-Verdict "clean" "Defender found nothing" "Microsoft Defender scanned it on this PC. Add a free VirusTotal key (below) for a second opinion from 70+ engines."
            } elseif ($script:VtKind -eq "report" -and -not $vtVerdict) {
                $lblVerdictDetail.Text = "Microsoft Defender scanned it and found nothing. VirusTotal has no verdict yet; upload it if it isn't personal."
            }
        }
        "running" {
            if ($script:VtKind -eq "nokey") { Set-Verdict "working" "Scanning..." "Microsoft Defender is scanning this file on this PC." }
        }
    }
}

# ---------- Actions ----------
function Show-KeyDialog {
    $dlg = New-Object System.Windows.Forms.Form
    $dlg.AutoScaleDimensions = New-Object System.Drawing.SizeF 96, 96
    $dlg.AutoScaleMode = "Dpi"
    $dlg.Text = "VirusTotal key - $AppName"
    $dlg.Icon = $Icons.unknown
    $dlg.Font = $font
    $dlg.BackColor = $C.Bg; $dlg.ForeColor = $C.Text
    $dlg.FormBorderStyle = "FixedDialog"
    $dlg.MaximizeBox = $false; $dlg.MinimizeBox = $false
    $dlg.StartPosition = "CenterParent"
    $dlg.ShowInTaskbar = $false
    Set-DarkTitleBar $dlg

    $dw = 420
    $card = Add-Card $dlg 16 16 ($dw - 32) 214
    [void](Add-Label $card 16 12 ($dw - 64) 22 "Your VirusTotal API key" $fontHead $C.Text)
    [void](Add-Label $card 16 36 ($dw - 64) 52 "FierSec checks files against VirusTotal with your own free key. Sign up at VirusTotal, then copy the key from your profile menu (API key)." $font $C.Muted)
    $join = Add-Link $card 16 90 ($dw - 64) 20 "Get a free key at virustotal.com"
    $join.Add_LinkClicked({ Start-Process $VtJoin })
    $tb = Add-Control $card "TextBox" 16 118 ($dw - 64) 24
    $tb.BorderStyle = "FixedSingle"; $tb.BackColor = $C.Card; $tb.ForeColor = $C.Text
    $tb.UseSystemPasswordChar = $true
    $tb.Text = Get-ApiKey
    [void](Add-Label $card 16 150 ($dw - 64) 56 "Stored encrypted, readable only by your Windows account. Only sent to VirusTotal. Free keys allow 4 checks a minute and 500 a day, for personal use." $fontSmall $C.Muted)

    $forget = Add-Link $dlg 16 248 120 20 "Forget key"
    $ok = Add-Button $dlg ($dw - 16 - 196) 242 94 32 "Save" $true
    $cancel = Add-Button $dlg ($dw - 16 - 94) 242 94 32 "Cancel"
    $dlg.ClientSize = New-Object System.Drawing.Size $dw, 290
    $dlg.AcceptButton = $ok; $dlg.CancelButton = $cancel
    $cancel.DialogResult = "Cancel"
    $forget.Add_LinkClicked({ $tb.Text = ""; Save-ApiKey ""; $dlg.DialogResult = "Abort" })
    $ok.Add_Click({
        $k = $tb.Text.Trim()
        if ($k -notmatch '^[0-9a-fA-F]{64}$') {
            [void][System.Windows.Forms.MessageBox]::Show($dlg, "That doesn't look like a VirusTotal API key. It's 64 letters and numbers.", $AppName, "OK", "Warning")
            return
        }
        Save-ApiKey $k
        $dlg.DialogResult = "OK"
    })
    $dlg.Add_Shown({ $tb.Focus() })
    $r = $dlg.ShowDialog($form)
    $dlg.Dispose()
    return $r -eq "OK"
}

function Select-File {
    $ofd = New-Object System.Windows.Forms.OpenFileDialog
    $ofd.Title = "Choose a file to check"
    $ofd.InitialDirectory = Join-Path $env:USERPROFILE "Downloads"
    $ofd.Filter = "All files (*.*)|*.*"
    if ($ofd.ShowDialog($form) -eq "OK") { return $ofd.FileName }
    return ""
}

# Hash the file, then look the hash up. Only the hash leaves this PC.
function Start-Check([string]$p) {
    if (-not $p) { return }
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {
        Set-Verdict "unknown" "Choose a file" "FierSec checks one file at a time, not folders."
        return
    }
    $item = Get-Item -LiteralPath $p
    $script:File = $item.FullName; $script:Sha = ""; $script:Report = $null
    $lblName.Text = $item.Name
    $lblInfo.Text = "$(Format-Size $item.Length)  $([char]0x00B7)  $($item.DirectoryName)"
    $txtHash.Text = ""
    $lblResHead.Text = "VirusTotal"; $lblResSub.Text = ""; $lblHits.Text = ""
    $btnUpload.Enabled = $false; $btnReport.Enabled = $false
    $script:VtKind = ""
    Start-DefenderScan
    Set-Busy $true
    Set-Verdict "working" "Checking..." "Working out the file's fingerprint (SHA-256). The file itself isn't sent."
    Start-Work 'Get-Sha256 $FilePath' @{ FilePath = $script:File } {
        param($sha, $err)
        if ($err) { Set-Busy $false; Set-Verdict "unknown" "Couldn't read this file" $err; return }
        $script:Sha = $sha
        $txtHash.Text = $sha
        Start-Lookup
    }
}

function Start-Lookup {
    if (-not $script:Sha) { return }
    $key = Get-ApiKey
    if (-not $key) {
        $askedBefore = Test-Path $KeyFile
        if ($askedBefore -or -not (Show-KeyDialog)) {
            if (-not (Test-Path $KeyFile)) { Save-ApiKey "" }
            $script:VtKind = "nokey"
            Set-Busy $false
            Set-Verdict "unknown" "Defender only" "No VirusTotal key, so only Microsoft Defender checks this file."
            $lblResHead.Text = "VirusTotal: not set up"
            $lblResSub.Text = ""
            $lblHits.Text = "Click VirusTotal key below to add your free key. Then FierSec also asks 70+ antivirus engines about each file, sending only its fingerprint."
            Update-Combined
            return
        }
        $key = Get-ApiKey
    }
    Set-Busy $true
    $script:VtKind = ""
    Set-Verdict "working" "Checking..." "Asking VirusTotal about this file's fingerprint."
    Start-Work 'Get-Report $Sha $Key' @{ Sha = $script:Sha; Key = $key } {
        param($r, $err)
        Set-Busy $false
        if ($err) { Show-VtError $err } else { Show-Report $r }
    }
}

function Start-Upload {
    if (-not $script:File -or -not $script:Sha) { return }
    $size = (Get-Item -LiteralPath $script:File).Length
    if ($size -gt $MaxUpload) {
        [void](Show-Message "VirusTotal takes files up to 650 MB. Scan this one with Defender instead." "Information"); return
    }
    $r = Show-Message ("Upload this file to VirusTotal?`n`n" +
        "Uploaded files are kept by VirusTotal and can be downloaded by its paying customers and security researchers. " +
        "Never upload documents, photos, spreadsheets or anything else personal or confidential.`n`n" +
        "Programs and installers you downloaded are fine to upload. FierSec sends the file under a neutral name.") "Warning" "YesNo"
    if ($r -ne "Yes") { return }
    Set-Busy $true
    $btnUpload.Enabled = $false
    Set-Verdict "working" "Uploading..." "Sending $(Format-Size $size) to VirusTotal, then waiting for 70+ engines to scan it. This usually takes 1 to 3 minutes."
    Start-Work 'Send-File $FilePath $Sha $Key' @{ FilePath = $script:File; Sha = $script:Sha; Key = (Get-ApiKey) } {
        param($rep, $err)
        Set-Busy $false
        if ($err) { Show-VtError $err; $btnUpload.Enabled = $true } else { Show-Report $rep }
    }
}

# A local second opinion that sends nothing anywhere. Runs as you, no
# prompt, and starts by itself for every file.
function Set-DefLine([System.Drawing.Color]$dot, [string]$text) {
    $dotDef.Tag = $dot; $dotDef.Invalidate()
    $lblDef.Text = $text
}

function Start-DefenderScan {
    if (-not $script:File -or $script:DefProc) { return }
    if (-not (Test-Path $MpCmd)) {
        $script:Def = "none"
        Set-DefLine $Grey "Not available on this PC (another antivirus may be in charge)."
        $btnDefender.Enabled = $false
        return
    }
    $script:Def = "running"
    $script:DefFile = $script:File
    Set-DefLine $Blue "Scanning this file on this PC..."
    try {
        $script:DefProc = Start-Process -FilePath $MpCmd -ArgumentList @("-Scan", "-ScanType", "3", "-File", "`"$($script:File)`"") -WindowStyle Hidden -PassThru
    } catch {
        $script:Def = "error"
        Set-DefLine $Grey "Couldn't start Defender's scanner: $($_.Exception.Message)"
        return
    }
    $btnDefender.Enabled = $false
    $btnDefender.Text = "Scanning..."
    $defTimer.Start()
    Update-Combined
}

$defTimer = New-Object System.Windows.Forms.Timer
$defTimer.Interval = 500
$defTimer.Add_Tick({
    if (-not $script:DefProc -or -not $script:DefProc.HasExited) { return }
    $defTimer.Stop()
    $code = $script:DefProc.ExitCode
    $script:DefProc = $null
    $btnDefender.Text = "Scan with Defender"
    $btnDefender.Enabled = $true
    if ($script:DefFile -ne $script:File) { Start-DefenderScan; return }   # another file was picked meanwhile
    # MpCmdRun: 0 = nothing found, 2 = threat found (and handled).
    switch ($code) {
        0 { $script:Def = "clean";  Set-DefLine $Green "Scanned on this PC just now. No threats found." }
        2 { $script:Def = "threat"; Set-DefLine $Red "Threat found and dealt with. See Windows Security > Protection history." }
        default {
            $script:Def = "error"
            Set-DefLine $Grey "Couldn't finish the scan (code $code). Try Scan with Microsoft Defender in Explorer's menu."
        }
    }
    Update-Combined
})

# ---------- Wire up events ----------
$btnReport.Add_Click({ if ($script:Sha) { Start-Process "https://www.virustotal.com/gui/file/$($script:Sha)" } })
$btnUpload.Add_Click({ Start-Upload })
$btnDefender.Add_Click({ Start-DefenderScan })
$lnkAnother.Add_LinkClicked({ $p = Select-File; if ($p) { Start-Check $p } })
$lnkAgain.Add_LinkClicked({ if ($script:Sha) { Start-Lookup } elseif ($script:File) { Start-Check $script:File } })
$lnkKey.Add_LinkClicked({ if ((Show-KeyDialog) -and $script:Sha) { Start-Lookup } })
$lnkCopy.Add_LinkClicked({ if ($script:Sha) { [System.Windows.Forms.Clipboard]::SetText($script:Sha) } })
$form.Add_DragEnter({
    param($s, $e)
    if ($e.Data.GetDataPresent([System.Windows.Forms.DataFormats]::FileDrop)) { $e.Effect = "Copy" }
})
$form.Add_DragDrop({
    param($s, $e)
    $files = @($e.Data.GetData([System.Windows.Forms.DataFormats]::FileDrop))
    if ($files.Count) { Start-Check $files[0] }
})
$form.Add_KeyDown({ param($s, $e) if ($e.KeyCode -eq "Escape") { $form.Close() } })
$form.KeyPreview = $true

# ---------- Start ----------
$btnUpload.Enabled = $false; $btnReport.Enabled = $false
$btnDefender.Enabled = $false
Set-DefLine $Grey "Scans the file on this PC. Nothing is sent anywhere."
$lblName.Text = "No file chosen"
$lblHits.Text = "Drop a file here, or click Check another file."
Set-Verdict "unknown" "Check a file" "See what 70+ antivirus engines think of it. Only its fingerprint is sent."
$form.Add_Shown({
    $p = $Path
    if (-not $p) { $p = Select-File }
    if ($p) { Start-Check $p }
})
[void]$form.ShowDialog()
if ($script:Job) { try { $script:Job.Ps.Stop() } catch { } }
[Environment]::Exit(0)
