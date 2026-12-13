<#
.SYNOPSIS
  Bridge between the FierSec browser extension and the FierSec app
  (Chrome/Edge/Opera "native messaging"). The browser starts it through
  native-host.cmd, as your normal user, whenever the extension asks
  something, and it exits when the browser closes the pipe.

  The extension can only ask the fixed questions below. It never sees the
  AdGuard Home panel password: this script reads it the same way the tray
  app does (gui.json, encrypted for your Windows account) and talks to
  AdGuard Home on 127.0.0.1 itself.

  Messages are JSON, each sent as a 4-byte little-endian length and then
  UTF-8 text, in both directions. Requests look like
    { "cmd": "status" }
    { "cmd": "pause", "minutes": 5 }       5, 15 or 60; not during Attack Mode
    { "cmd": "resume" }
    { "cmd": "check_host", "host": "example.com" }
    { "cmd": "check_file", "path": "C:\Users\me\Downloads\setup.exe" }
    { "cmd": "open_app" }
  and every answer has "ok": true or "ok": false with "error".
#>

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$SettingsFile = Join-Path $env:APPDATA "FierSec\gui.json"
$LogFile      = Join-Path $env:LOCALAPPDATA "FierSec\native-host.log"
$AttackState  = Join-Path $env:ProgramFiles "FierSec\AttackMode\active.json"
$UninstallKey = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\FierSecGenesis"
$HostManifest = Join-Path $PSScriptRoot "native-host.json"
$PauseChoices = @(5, 15, 60)

function Write-Log([string]$text) {
    try {
        New-Item -ItemType Directory -Path (Split-Path $LogFile) -Force | Out-Null
        if ((Test-Path $LogFile) -and (Get-Item $LogFile).Length -gt 256KB) { Move-Item $LogFile "$LogFile.old" -Force }
        Add-Content -Path $LogFile -Value "$(Get-Date -Format s) $text"
    } catch { }
}

# ---------- Only our own extension may use this ----------
# Chrome-based browsers pass the caller's origin as the first argument.
# The browser already checks allowed_origins in native-host.json; checking
# again here keeps a copied or edited manifest from opening it up.
$caller = if ($args.Count -gt 0) { [string]$args[0] } else { "" }
try {
    $allowed = @((Get-Content $HostManifest -Raw | ConvertFrom-Json).allowed_origins)
} catch { $allowed = @() }
if ($allowed -notcontains $caller) {
    Write-Log "Refused a caller that isn't the FierSec extension: '$caller'"
    exit 1
}

# ---------- Pipe framing ----------
$stdin  = [Console]::OpenStandardInput()
$stdout = [Console]::OpenStandardOutput()

function Read-Exactly([int]$count) {
    $buf = New-Object byte[] $count
    $got = 0
    while ($got -lt $count) {
        $n = $stdin.Read($buf, $got, $count - $got)
        if ($n -le 0) { return $null }
        $got += $n
    }
    return ,$buf
}

function Read-Message {
    $head = Read-Exactly 4
    if ($null -eq $head) { return $null }
    $len = [BitConverter]::ToInt32($head, 0)
    if ($len -le 0 -or $len -gt 64KB) { throw "Message too large ($len bytes)" }
    $body = Read-Exactly $len
    if ($null -eq $body) { return $null }
    return ([Text.Encoding]::UTF8.GetString($body) | ConvertFrom-Json)
}

function Send-Message($obj) {
    $bytes = [Text.Encoding]::UTF8.GetBytes(($obj | ConvertTo-Json -Compress -Depth 5))
    $stdout.Write([BitConverter]::GetBytes([int]$bytes.Length), 0, 4)
    $stdout.Write($bytes, 0, $bytes.Length)
    $stdout.Flush()
}

# ---------- AdGuard Home, the same way the tray app talks to it ----------
function Get-Login {
    if (-not (Test-Path $SettingsFile)) { return $null }
    $saved = Get-Content $SettingsFile -Raw | ConvertFrom-Json
    if (-not $saved.Password) { return $null }
    $secure = ConvertTo-SecureString $saved.Password
    $pass = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
    $panel = if ($saved.Panel) { ([string]$saved.Panel).TrimEnd("/") } else { "http://127.0.0.1:3080" }
    # Never send the password anywhere but this PC.
    if ($panel -notmatch '^https?://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$') { return $null }
    $user = if ($saved.User) { $saved.User } else { "admin" }
    return @{ Panel = $panel; User = $user; Password = $pass }
}

$script:Login = $null
function Invoke-Agh([string]$Method, [string]$Path, $Body = $null) {
    if (-not $script:Login) { $script:Login = Get-Login }
    if (-not $script:Login) { throw [InvalidOperationException]"nologin" }
    $req = [Net.HttpWebRequest]::Create("$($script:Login.Panel)/control/$Path")
    $req.Method = $Method
    $req.Proxy = $null
    $req.Timeout = 4000
    $req.ReadWriteTimeout = 4000
    $pair = "$($script:Login.User):$($script:Login.Password)"
    $req.Headers["Authorization"] = "Basic " + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($pair))
    if ($null -ne $Body) {
        $bytes = [Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Compress))
        $req.ContentType = "application/json"
        $req.ContentLength = $bytes.Length
        $s = $req.GetRequestStream(); $s.Write($bytes, 0, $bytes.Length); $s.Close()
    }
    $resp = $req.GetResponse()
    try {
        $isJson = $resp.ContentType -like "*json*"
        $text = (New-Object IO.StreamReader($resp.GetResponseStream())).ReadToEnd()
    } finally { $resp.Close() }
    if ($isJson -and $text.Trim()) { return $text | ConvertFrom-Json }
}

# "nologin", "auth" (wrong password) or "down" (AdGuard Home not reachable).
function Get-AghProblem($err) {
    if ($err.Exception.Message -eq "nologin") { return "nologin" }
    $ex = $err.Exception
    while ($ex -and -not ($ex -is [Net.WebException])) { $ex = $ex.InnerException }
    if ($ex -and $ex.Response -and [int]$ex.Response.StatusCode -in 401, 403) { return "auth" }
    return "down"
}

function Test-AttackMode { return [bool](Test-Path $AttackState -ErrorAction SilentlyContinue) }

function Get-AppVersion {
    try { return [string](Get-ItemProperty $UninstallKey -ErrorAction Stop).DisplayVersion } catch { return "" }
}

# ---------- Commands ----------
function Get-Status {
    $r = [ordered]@{ ok = $true; app = (Get-AppVersion); attackMode = (Test-AttackMode); agh = "ok" }
    try {
        $st = Invoke-Agh GET "status"
        $r.protection = [bool]$st.protection_enabled
        $r.pausedMs = [long]$st.protection_disabled_duration
        try {
            $stats = Invoke-Agh GET "stats"
            $r.queries = [long]$stats.num_dns_queries
            $r.blocked = [long]$stats.num_blocked_filtering
            $r.threats = [long]$stats.num_replaced_safebrowsing
        } catch { }
    } catch { $r.agh = Get-AghProblem $_ }
    return $r
}

function Set-Pause($req) {
    if (Test-AttackMode) { return @{ ok = $false; error = "Liminary Attack Mode is on, so blocking can't be paused from the browser." } }
    $minutes = [int]$req.minutes
    if ($PauseChoices -notcontains $minutes) { return @{ ok = $false; error = "Pause for 5, 15 or 60 minutes." } }
    Invoke-Agh POST "protection" @{ enabled = $false; duration = $minutes * 60 * 1000 } | Out-Null
    Write-Log "Paused blocking for $minutes minutes from the browser extension"
    return @{ ok = $true }
}

function Set-Resume {
    Invoke-Agh POST "protection" @{ enabled = $true } | Out-Null
    return @{ ok = $true }
}

# Why AdGuard Home blocks a host, if it does: which list, and whether it's
# a threat (malware, phishing, scams) or an ad or tracker.
function Test-Host($req) {
    $name = ([string]$req.host).Trim().TrimEnd(".").ToLowerInvariant()
    if ($name -notmatch '^[a-z0-9]([a-z0-9-]{0,62}\.)*[a-z0-9-]{1,63}$' -or $name.Length -gt 253) {
        return @{ ok = $false; error = "Not a host name." }
    }
    $res = Invoke-Agh GET ("filtering/check_host?name=" + [Uri]::EscapeDataString($name))
    $reason = [string]$res.reason
    $blocked = $reason -in "FilteredBlackList", "FilteredSafeBrowsing", "FilteredParental", "FilteredBlockedService"
    $out = [ordered]@{ ok = $true; host = $name; blocked = $blocked; reason = $reason; kind = "none"; list = "" }
    if (-not $blocked) { return $out }

    $out.kind = "ads"
    if ($reason -eq "FilteredSafeBrowsing") { $out.kind = "threat"; $out.list = "AdGuard safe browsing" }
    elseif ($reason -eq "FilteredParental")  { $out.kind = "other"; $out.list = "Parental control" }
    elseif ($reason -eq "FilteredBlockedService") { $out.kind = "other"; $out.list = "Blocked service: $($res.service_name)" }
    else {
        $ids = @($res.rules | ForEach-Object { $_.filter_list_id })
        if ($ids -contains 0) { $out.kind = "other"; $out.list = "Your own rules" }
        else {
            try {
                $lists = @((Invoke-Agh GET "filtering/status").filters)
                $hit = $lists | Where-Object { $ids -contains $_.id } | Select-Object -First 1
                if ($hit) {
                    $out.list = [string]$hit.name
                    if ("$($hit.name) $($hit.url)" -match 'threat|tif|malware|phish|scam') { $out.kind = "threat" }
                }
            } catch { }
        }
    }
    return $out
}

# Opens the FierSec file checker (Defender, plus VirusTotal by hash if
# you set it up) on a file the browser downloaded. The checker shows its
# own window and never uploads anything unless you choose to there.
function Open-FileCheck($req) {
    $path = [string]$req.path
    if (-not $path -or $path.Contains('"') -or -not [IO.Path]::IsPathRooted($path) -or
        -not (Test-Path -LiteralPath $path -PathType Leaf)) {
        return @{ ok = $false; error = "That download isn't on this PC any more." }
    }
    $checker = Join-Path $PSScriptRoot "FierSec-FileCheck.ps1"
    Start-Process -FilePath "powershell.exe" -WindowStyle Hidden -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", "`"$checker`"", "-Path", "`"$path`"")
    return @{ ok = $true }
}

# Starting the app while it runs just opens the running copy's window.
function Open-App {
    $app = Join-Path $PSScriptRoot "FierSec.ps1"
    Start-Process -FilePath "powershell.exe" -WindowStyle Hidden -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", "`"$app`"")
    return @{ ok = $true }
}

# ---------- Main loop ----------
while ($true) {
    try { $req = Read-Message } catch { Write-Log "Bad message: $($_.Exception.Message)"; break }
    if ($null -eq $req) { break }
    try {
        $answer = switch ([string]$req.cmd) {
            "status"     { Get-Status }
            "pause"      { Set-Pause $req }
            "resume"     { Set-Resume }
            "check_host" { Test-Host $req }
            "check_file" { Open-FileCheck $req }
            "open_app"   { Open-App }
            default      { @{ ok = $false; error = "Unknown request." } }
        }
    } catch {
        $problem = Get-AghProblem $_
        $msg = switch ($problem) {
            "nologin" { "FierSec has no saved panel login for this Windows account. Open the FierSec app and sign in under Settings." }
            "auth"    { "The saved panel password is wrong. Fix it in the FierSec app under Settings." }
            default   { "Couldn't reach FierSec's blocking service." }
        }
        Write-Log "$($req.cmd): $($_.Exception.Message)"
        $answer = @{ ok = $false; error = $msg; agh = $problem }
    }
    Send-Message $answer
}
