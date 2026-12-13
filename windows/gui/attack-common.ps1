<#
.SYNOPSIS
  Shared by both halves of Liminary Attack Mode: the app (attack-mode.ps1,
  runs as you) and the admin actions (attack-admin.ps1, runs elevated).
  Paths, and the rules for what must never be stopped or quarantined.
  Both halves check these rules, so a mistake in the window can't get past
  the admin side.
#>

$AttackRoot     = Join-Path $env:ProgramFiles "FierSec"
$AttackDir      = Join-Path $AttackRoot "AttackMode"           # admins write, your account reads
$AttackState    = Join-Path $AttackDir "active.json"           # exists while Attack Mode is on
$AttackAdminLog = Join-Path $AttackDir "attack-mode.log"
$AttackQIndex   = Join-Path $AttackDir "quarantine.json"
$AttackEventsAdmin = Join-Path $AttackDir "events.jsonl"              # timeline of admin actions, hash-chained
$AttackEventsUser  = Join-Path $env:LOCALAPPDATA "FierSec\attack-events.jsonl"   # timeline of what the app saw and did
$AttackStartupOff = Join-Path $AttackDir "startup-off.json"
$AttackQDir     = Join-Path $AttackRoot "Quarantine"           # admins only, nothing in it can run
$AttackGroup    = "FierSec Attack Mode"                        # Windows Firewall rule group
$AttackExitLnk  = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\End Liminary Attack Mode.lnk"

# Windows, Defender and FierSec can't run without these. Stopping some of
# them crashes Windows on the spot (blue screen), so they're refused
# whatever their file looks like. Names without ".exe", lower case.
$AttackCriticalNames = @(
    "system", "idle", "registry", "secure system", "memory compression", "smss", "csrss", "wininit", "winlogon",
    "services", "lsass", "lsaiso", "svchost", "dwm", "fontdrvhost", "sihost", "wudfhost", "spoolsv",
    "msmpeng", "nissrv", "mpdefendercoreservice", "mpcmdrun", "securityhealthservice", "sgrmbroker",
    "adguardhome", "wireguard"
)

# Native helpers: the full path of any process (even elevated ones), and
# whether Windows marks it critical (ending it would crash the PC).
try {
    Add-Type -Name AttackNative -Namespace FierSec -MemberDefinition @"
[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)] static extern System.IntPtr OpenProcess(int access, bool inherit, int pid);
[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)] static extern bool QueryFullProcessImageName(System.IntPtr h, int flags, System.Text.StringBuilder name, ref int size);
[System.Runtime.InteropServices.DllImport("kernel32.dll")] static extern bool IsProcessCritical(System.IntPtr h, out bool critical);
[System.Runtime.InteropServices.DllImport("kernel32.dll")] static extern bool CloseHandle(System.IntPtr h);
public static string ImagePath(int pid) {
    System.IntPtr h = OpenProcess(0x1000, false, pid);   // PROCESS_QUERY_LIMITED_INFORMATION
    if (h == System.IntPtr.Zero) return null;
    try {
        var sb = new System.Text.StringBuilder(1024); int size = sb.Capacity;
        return QueryFullProcessImageName(h, 0, sb, ref size) ? sb.ToString() : null;
    } finally { CloseHandle(h); }
}
// 1 critical, 0 not, -1 couldn't tell (no access).
public static int Critical(int pid) {
    System.IntPtr h = OpenProcess(0x1000, false, pid);
    if (h == System.IntPtr.Zero) return -1;
    try { bool c; return IsProcessCritical(h, out c) ? (c ? 1 : 0) : -1; } finally { CloseHandle(h); }
}
"@
} catch { }

function Get-AttackImagePath([int]$procId) {
    try { return [FierSec.AttackNative]::ImagePath($procId) } catch { return $null }
}

# Who signed a file: @{ Signed; Publisher; Microsoft }. Cached by path,
# because checking signatures is slow.
$script:AttackSigCache = @{}
function Get-AttackSigner([string]$path) {
    if (-not $path) { return @{ Signed = $false; Publisher = ""; Microsoft = $false } }
    $key = $path.ToLowerInvariant()
    if ($script:AttackSigCache.ContainsKey($key)) { return $script:AttackSigCache[$key] }
    $r = @{ Signed = $false; Publisher = ""; Microsoft = $false }
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
        if ($sig.Status -eq "Valid" -and $sig.SignerCertificate) {
            $r.Signed = $true
            $r.Publisher = $sig.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
            $r.Microsoft = $sig.SignerCertificate.Subject -match 'O=Microsoft Corporation'
        }
    } catch { }
    $script:AttackSigCache[$key] = $r
    return $r
}

# The program a command line starts: the quoted part, or up to ".exe".
function Get-AttackCommandPath([string]$cmd) {
    if (-not $cmd) { return $null }
    $cmd = [Environment]::ExpandEnvironmentVariables($cmd.Trim())
    if ($cmd.StartsWith('"')) { $end = $cmd.IndexOf('"', 1); if ($end -gt 1) { return $cmd.Substring(1, $end - 1) } return $null }
    $m = [regex]::Match($cmd, '^(.+?\.(exe|com|bat|cmd|vbs|js|ps1|scr|dll))(\s|,|$)', "IgnoreCase")
    if ($m.Success) { return $m.Groups[1].Value }
    return ($cmd -split '\s')[0]
}

function Test-AttackUnder([string]$path, [string]$folder) {
    if (-not $path -or -not $folder) { return $false }
    return $path.ToLowerInvariant().StartsWith($folder.TrimEnd('\').ToLowerInvariant() + "\")
}

# Temporary and shared folders, where real programs rarely live.
function Test-AttackRiskyPath([string]$path) {
    if (-not $path) { return $false }
    foreach ($dir in @([IO.Path]::GetTempPath(), (Join-Path $env:USERPROFILE "Downloads"), (Join-Path $env:SystemDrive "Users\Public"),
                       (Join-Path $env:SystemDrive '$Recycle.Bin'), (Join-Path $env:SystemRoot "Temp"))) {
        if (Test-AttackUnder $path $dir) { return $true }
    }
    return [IO.Path]::GetDirectoryName($path) -ieq $env:ProgramData.TrimEnd('\')
}

# ---------- Settings malware likes to change ----------
# FierSec doesn't trust the settings saved when Attack Mode started: they
# may already be the malware's. Instead it compares what's set now with
# what FierSec itself sets up (its DNS, a clean hosts file, no proxy,
# firewall on) and lists every difference. You fix it or keep it.
# $before: active.json, for the firewall rules Attack Mode turned off.
function Get-AttackSettingFindings($before) {
    $out = New-Object System.Collections.ArrayList
    function Add-Finding($key, $title, $detail, $fix, $name = "") {
        [void]$out.Add([pscustomobject]@{ Key = $key; Title = $title; Detail = $detail; Fix = $fix; Name = $name })
    }

    # DNS: every network adapter should ask FierSec (127.0.0.1), unless paused.
    $paused = $false
    try {
        $until = Get-Content (Join-Path $AttackRoot "paused-until.txt") -ErrorAction Stop
        $paused = [datetime]::Parse($until, [Globalization.CultureInfo]::InvariantCulture) -gt (Get-Date)
    } catch { }
    if (-not $paused -and (Test-Path (Join-Path $AttackRoot "watchdog.ps1"))) {
        foreach ($nic in Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Up" -and $_.InterfaceDescription -notmatch "WireGuard|Wintun" }) {
            $servers = @((Get-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ErrorAction SilentlyContinue).ServerAddresses | Where-Object { $_ })
            if ($servers.Count -and $servers -notcontains "127.0.0.1") {
                Add-Finding "dns|$($nic.Name)" "DNS on $($nic.Name) doesn't go through FierSec" "Set to: $($servers -join ', ')" "dns"
            }
        }
    }

    # hosts file: Windows ships it with comments only.
    $hosts = Join-Path $env:SystemRoot "System32\drivers\etc\hosts"
    try {
        $lines = @(Get-Content -LiteralPath $hosts -ErrorAction Stop | ForEach-Object { ($_ -replace '#.*$', '').Trim() } |
            Where-Object { $_ -and $_ -notmatch '^(127\.0\.0\.1|::1)\s+localhost$' })
        if ($lines.Count) {
            $show = ($lines | Select-Object -First 4) -join "; "
            Add-Finding "hosts|$($lines -join '|')" "The hosts file sends $($lines.Count) name(s) to fixed addresses" "$show$(if ($lines.Count -gt 4) { '; ...' })" "hosts"
        }
    } catch { }

    # Proxies, which can read or redirect everything you browse.
    try {
        $is = Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction Stop
        if ($is.ProxyEnable -eq 1 -and $is.ProxyServer) { Add-Finding "proxy|$($is.ProxyServer)" "A proxy is set for your account" "$($is.ProxyServer)" "proxy" }
        if ($is.AutoConfigURL) { Add-Finding "pac|$($is.AutoConfigURL)" "A proxy script is set for your account" "$($is.AutoConfigURL)" "proxy" }
    } catch { }
    try {
        $wh = (& netsh.exe winhttp show proxy) -join " "
        if ($wh -match 'Proxy Server\(s\)\s*:\s*(\S+)') { Add-Finding "winhttp|$($Matches[1])" "A proxy is set for Windows itself (WinHTTP)" $Matches[1] "winhttp" }
    } catch { }

    # Firewall: turned off, or open to everything, before Attack Mode.
    if ($before -and $before.Profiles) {
        foreach ($prop in @($before.Profiles.PSObject.Properties)) {
            if ($prop.Value.Enabled -eq "False") { Add-Finding "fwoff|$($prop.Name)" "Windows Firewall was off for $($prop.Name) networks" "It's turned on when Attack Mode ends." "exit" }
            if ($prop.Value.In -eq "Allow") { Add-Finding "fwin|$($prop.Name)" "Incoming connections were allowed by default on $($prop.Name) networks" "Set back to Block when Attack Mode ends." "exit" }
        }
    }

    # Firewall rules letting a suspicious program through, or opening every port.
    $wasOn = @{}
    if ($before) { foreach ($n in @($before.Rules)) { if ($n) { $wasOn[[string]$n] = $true } } }
    $progs = @{}; $ports = @{}
    foreach ($a in Get-NetFirewallApplicationFilter -PolicyStore PersistentStore -ErrorAction SilentlyContinue) { $progs[$a.InstanceID] = $a.Program }
    foreach ($p in Get-NetFirewallPortFilter -PolicyStore PersistentStore -ErrorAction SilentlyContinue) { $ports[$p.InstanceID] = "$($p.LocalPort)" }
    foreach ($r in Get-NetFirewallRule -PolicyStore PersistentStore -Action Allow -ErrorAction SilentlyContinue) {
        if ($r.Group -eq $AttackGroup) { continue }
        if ("$($r.Enabled)" -ne "True" -and -not $wasOn.ContainsKey($r.Name)) { continue }
        $prog = [string]$progs[$r.InstanceID]
        if ($prog -and $prog -notin "Any", "System") { $prog = [Environment]::ExpandEnvironmentVariables($prog) } else { $prog = "" }
        $why = @()
        if ($prog) {
            if (Test-AttackImpostor $prog) { $why += "pretends to be Windows" }
            if (Test-AttackRiskyPath $prog) { $why += "program in a temporary or shared folder" }
            if ((Test-Path -LiteralPath $prog) -and -not (Get-AttackSigner $prog).Signed -and -not "$($r.Group)".StartsWith("@")) { $why += "program not signed" }
        } elseif ("$($r.Direction)" -eq "Inbound" -and $ports[$r.InstanceID] -in "Any", "" -and -not "$($r.Group)".StartsWith("@")) {
            $why += "lets any program in, on every port"
        }
        if ($why.Count) {
            $what = if ($prog) { $prog } else { "$($r.Direction), all programs" }
            Add-Finding "rule|$($r.Name)" "Firewall rule '$($r.DisplayName)' ($($why -join ', '))" $what "firewall" $r.Name
        }
    }
    return @($out)
}

# ---------- Timeline (hash-chained event log) ----------
# Each line is "<hash><TAB><event as JSON>". The hash covers the previous
# line's hash plus this line's JSON, so editing, removing or reordering a
# line breaks the chain from there on. That shows tampering; it can't stop
# it, and something with Administrator rights could rewrite the whole file.

function Get-AttackTextHash([string]$text) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text))).Replace("-", "").ToLowerInvariant() }
    finally { $sha.Dispose() }
}

$script:AttackLastHash = @{}   # file -> hash of its last line
function Add-AttackEvent([string]$file, [string]$source, [string]$cat, [string]$text, $data = $null, [string]$session = "") {
    try {
        New-Item -ItemType Directory -Path (Split-Path $file) -Force | Out-Null
        $prev = $script:AttackLastHash[$file]
        if (-not $prev) {
            $prev = "0" * 64
            if (Test-Path -LiteralPath $file) {
                $last = Get-Content -LiteralPath $file -Tail 1 -Encoding UTF8
                if ($last -and $last.IndexOf("`t") -eq 64) { $prev = $last.Substring(0, 64) }
            }
        }
        $e = [ordered]@{ at = (Get-Date).ToString("o"); session = $session; source = $source; cat = $cat; text = $text; data = $data; prev = $prev }
        $json = ConvertTo-Json -InputObject $e -Compress -Depth 6
        $hash = Get-AttackTextHash ($prev + $json)
        [IO.File]::AppendAllText($file, "$hash`t$json`r`n", (New-Object Text.UTF8Encoding $false))
        $script:AttackLastHash[$file] = $hash
    } catch { }
}

# All events in a file, each with .Ok (the chain holds up to and including
# it), plus a summary: @{ Events; Count; Broken (line number or 0) }.
function Read-AttackEvents([string]$file) {
    $events = New-Object System.Collections.ArrayList
    $broken = 0
    if (Test-Path -LiteralPath $file) {
        $prev = "0" * 64
        $n = 0
        foreach ($line in [IO.File]::ReadAllLines($file, [Text.Encoding]::UTF8)) {
            if (-not $line.Trim()) { continue }
            $n++
            $tab = $line.IndexOf("`t")
            if ($tab -ne 64) { if (-not $broken) { $broken = $n }; continue }
            $hash = $line.Substring(0, 64); $json = $line.Substring(65)
            $good = (Get-AttackTextHash ($prev + $json)) -eq $hash
            try { $e = $json | ConvertFrom-Json } catch { if (-not $broken) { $broken = $n }; continue }
            if (-not $good -or $e.prev -ne $prev) { if (-not $broken) { $broken = $n } }
            $e | Add-Member NoteProperty Ok (-not $broken) -Force
            $e | Add-Member NoteProperty Hash $hash -Force
            [void]$events.Add($e)
            $prev = $hash
        }
    }
    return @{ Events = $events; Count = $events.Count; Broken = $broken }
}

# ---------- Isolation, as anyone can see it ----------

function Get-AttackOpenRules {
    return @(Get-NetFirewallRule -PolicyStore PersistentStore -Direction Outbound -Action Allow -Enabled True -ErrorAction SilentlyContinue |
        Where-Object { $_.Group -ne $AttackGroup })
}

# What's wrong with the isolation, in words (empty when it's all in place).
function Get-AttackIsolationProblems {
    $problems = @()
    foreach ($p in Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction SilentlyContinue) {
        if ("$($p.Enabled)" -ne "True") { $problems += "Windows Firewall is off for $($p.Name) networks" }
        elseif ("$($p.DefaultOutboundAction)" -ne "Block") { $problems += "Outgoing connections aren't blocked on $($p.Name) networks" }
        elseif ("$($p.AllowInboundRules)" -ne "False") { $problems += "Incoming connections are allowed again on $($p.Name) networks" }
    }
    $open = Get-AttackOpenRules
    if ($open.Count) { $problems += "$($open.Count) firewall rule(s) letting programs out were turned on" }
    return $problems
}

# Windows' own files, Defender, FierSec and WireGuard: never stopped or
# quarantined. A Windows name alone isn't enough (malware often calls
# itself svchost.exe), so the file must also be in the Windows folder.
function Test-AttackProtectedFile([string]$path) {
    if (-not $path) { return $true }
    foreach ($dir in @($AttackRoot, (Join-Path $env:ProgramFiles "WireGuard"), (Join-Path $env:ProgramFiles "Windows Defender"),
                       (Join-Path $env:ProgramData "Microsoft\Windows Defender"))) {
        if (Test-AttackUnder $path $dir) { return $true }
    }
    if (Test-AttackUnder $path $env:SystemRoot) {
        if ([IO.Path]::GetFileNameWithoutExtension($path).ToLowerInvariant() -in $AttackCriticalNames) { return $true }
        if ((Get-AttackSigner $path).Microsoft) { return $true }
    }
    return $false
}

# A Windows program name, running from somewhere Windows never puts it.
function Test-AttackImpostor([string]$path) {
    if (-not $path) { return $false }
    $leaf = [IO.Path]::GetFileNameWithoutExtension($path).ToLowerInvariant()
    return ($leaf -in $AttackCriticalNames -and $leaf -notin "adguardhome", "wireguard", "msmpeng", "nissrv", "mpdefendercoreservice", "mpcmdrun") -and
        -not (Test-AttackUnder $path $env:SystemRoot)
}

# Why a process must not be stopped, in words, or "" if it may be.
# -Strict (the admin side) also refuses when Windows won't say what the
# process is, since an Administrator can normally always ask.
function Get-AttackProtectedReason([int]$procId, [switch]$Strict) {
    if ($procId -le 4) { return "it's part of Windows itself" }
    if ($procId -eq $PID) { return "it's FierSec" }
    $p = Get-Process -Id $procId -ErrorAction SilentlyContinue
    if (-not $p) { return "" }   # already gone
    $crit = -1
    try { $crit = [FierSec.AttackNative]::Critical($procId) } catch { }
    if ($crit -eq 1) { return "Windows marks it as critical, so stopping it would crash the PC" }
    $path = Get-AttackImagePath $procId
    if (-not $path) {
        if ($p.ProcessName.ToLowerInvariant() -in $AttackCriticalNames) { return "Windows, Defender or FierSec needs it" }
        if ($Strict) { return "Windows protects it, so FierSec can't check what it is" }
        return ""
    }
    if (Test-AttackProtectedFile $path) { return "it's part of Windows, Defender or FierSec" }
    # The FierSec app itself (PowerShell running FierSec's scripts).
    if ($p.ProcessName -in "powershell", "pwsh") {
        try {
            $cmd = (Get-CimInstance Win32_Process -Filter "ProcessId = $procId" -ErrorAction Stop).CommandLine
            if ($cmd -like "*\FierSec\Gui\*") { return "it's FierSec" }
        } catch { }
    }
    return ""
}
