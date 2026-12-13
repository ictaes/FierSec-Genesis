<#
  FierSec blocklist checker. Runs as SYSTEM at boot, on network changes and
  every 6 hours (task \FierSec\Blocklists). Signed-in users may also start
  it, which the tray app does after "Update now".

  - Checks that every blocklist AdGuard Home uses really was refreshed. It
    reads the date the list's own maintainer wrote into AdGuard Home's saved
    copy, because AdGuard Home moves its "last updated" time forward even
    when a download fails.
  - Every 12 hours, counts how much each list overlaps the lists above it.
  - If the OISD option is on (oisd-extras.on), downloads OISD Big and keeps
    only the domains the other lists don't already block, in a local list
    file that AdGuard Home loads instead of the whole list.
  - Writes what it found to Status\blocklists.json for the tray app and the
    weekly report.

  Needs no AdGuard Home password. AdGuard Home rereads the extras file at
  its next refresh (every 12 hours, or right away from "Update now").
#>
[CmdletBinding()]
param([switch]$Force)

$ErrorActionPreference = "Stop"
$Dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$common = Join-Path $Dir "common.ps1"
if (Test-Path $common) { . $common }   # copied next to this script; defaults below just in case
if (-not $StatusDir)      { $StatusDir = Join-Path $Dir "Status" }
if (-not $OisdBigUrl)     { $OisdBigUrl = "https://big.oisd.nl" }
if (-not $OisdExtrasFlag) { $OisdExtrasFlag = Join-Path $Dir "oisd-extras.on" }

$AghDir     = Join-Path $Dir "AdGuardHome"
$Config     = Join-Path $AghDir "AdGuardHome.yaml"
$FiltersDir = Join-Path $AghDir "data\filters"
$StatusFile = Join-Path $StatusDir "blocklists.json"
$Log        = Join-Path $Dir "blocklists.log"

$StaleHours    = 48    # a list whose own date is older than this isn't updating
$RebuildHours  = 12    # overlap count and OISD extras
$RetryMinutes  = 60    # after a failed OISD download
$MinOisdRules  = 50000 # a smaller OISD Big means a broken download
$KeepHistory   = 400

function Log($msg) {
    if ((Test-Path $Log) -and (Get-Item $Log).Length -gt 512KB) { Remove-Item $Log -Force }
    Add-Content $Log "$(Get-Date -Format s) $msg"
}

# ---------- AdGuard Home's config (only the parts needed here) ----------
# Returns the enabled and disabled block lists, the update interval and
# the folders AdGuard Home may read local lists from.
function Read-AghConfig {
    $r = [pscustomobject]@{ Filters = @(); Interval = 24; SafeDirs = @() }
    $lines = [IO.File]::ReadAllLines($Config)
    $section = ""; $sub = ""; $cur = $null
    $list = New-Object System.Collections.ArrayList
    foreach ($line in $lines) {
        if ($line -match '^([A-Za-z_]+):') { $section = $Matches[1]; $sub = ""; $cur = $null; continue }
        if ($section -eq "filters") {
            if ($line -match '^\s*-\s+(\w+):\s*(.*)$') { $cur = @{}; [void]$list.Add($cur); $cur[$Matches[1]] = $Matches[2].Trim().Trim('"', "'") }
            elseif ($cur -and $line -match '^\s+(\w+):\s*(.*)$') { $cur[$Matches[1]] = $Matches[2].Trim().Trim('"', "'") }
        } elseif ($section -eq "filtering") {
            if ($line -match '^  (\w+):\s*(.*)$') {
                $sub = $Matches[1]
                if ($sub -eq "filters_update_interval") { $r.Interval = [int]$Matches[2] }
            } elseif ($sub -eq "safe_fs_patterns" -and $line -match '^\s+-\s*(.+)$') {
                $raw = $Matches[1].Trim()
                $pat = if ($raw.StartsWith('"')) { $raw.Trim('"').Replace('\\', '\') } else { $raw.Trim("'") }
                if ($pat.EndsWith("\*") -or $pat.EndsWith("/*")) { $r.SafeDirs += $pat.Substring(0, $pat.Length - 2) }
            }
        }
    }
    $r.Filters = @($list | ForEach-Object {
        [pscustomobject]@{ Id = "$($_.id)"; Name = "$($_.name)"; Url = "$($_.url)"; Enabled = "$($_.enabled)" -eq "true" }
    })
    return $r
}

# ---------- The date a list's maintainer wrote into it ----------
$DateFormats = [string[]]@(
    "d MMM yyyy HH:mm 'UTC'", "dd MMM yyyy HH:mm 'UTC'", "d MMM yyyy HH:mm:ss 'UTC'",
    "yyyy-MM-ddTHH:mm:sszzz", "yyyy-MM-ddTHH:mm:ssZ", "yyyy-MM-ddTHH:mm:ss.fffZ", "yyyy-MM-dd HH:mm:ss")
function Get-ListDate([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    $n = 0
    foreach ($line in [IO.File]::ReadLines($path)) {
        if (++$n -gt 60) { break }
        if ($line -match '^[!#]\s*(Last modified|Updated|TimeUpdated|Date):\s*(.+?)\s*$') {
            $s = $Matches[2] -replace '([+-]\d\d)(\d\d)$', '$1:$2'
            $d = [datetime]::MinValue
            if ([datetime]::TryParseExact($s, $DateFormats, [Globalization.CultureInfo]::InvariantCulture,
                    [Globalization.DateTimeStyles]"AdjustToUniversal, AssumeUniversal", [ref]$d)) { return $d }
        }
        # HaGeZi also writes "Version: 2026.1213.1502.16" (date and UTC time).
        if ($line -match '^[!#]\s*Version:\s*(\d{4})\.(\d{2})(\d{2})\.(\d{2})(\d{2})') {
            try { return (New-Object DateTime ([int]$Matches[1]), ([int]$Matches[2]), ([int]$Matches[3]), ([int]$Matches[4]), ([int]$Matches[5]), 0, ([DateTimeKind]::Utc)) } catch { }
        }
    }
    return $null
}

# ---------- Domains a list blocks ----------
# Plain "block this domain and its subdomains" rules only: ||example.com^,
# hosts lines (0.0.0.0 example.com) and bare domains. Anything with
# modifiers, wildcards or exceptions is left alone.
$DomainRe = [regex]::new('^[a-z0-9]([a-z0-9_.-]*[a-z0-9])?$', "Compiled")
$HostsRe  = [regex]::new('^(?:0\.0\.0\.0|127\.0\.0\.1|::|::1)\s+(\S+)\s*$', "Compiled")
function Get-RuleDomain([string]$line) {
    if ($line.StartsWith("||") -and $line.EndsWith("^")) {
        $d = $line.Substring(2, $line.Length - 3)
    } else {
        $m = $HostsRe.Match($line)
        $d = if ($m.Success) { $m.Groups[1].Value } else { $line }
    }
    $d = $d.ToLowerInvariant()
    if (-not $d.Contains(".") -or -not $DomainRe.IsMatch($d)) { return $null }
    return $d
}

# True if $d or any parent domain of it is in $set.
function Test-Covered([string]$d, $set) {
    while ($true) {
        if ($set.Contains($d)) { return $true }
        $i = $d.IndexOf(".")
        if ($i -lt 0) { return $false }
        $d = $d.Substring($i + 1)
        if (-not $d.Contains(".")) { return $set.Contains($d) }
    }
}

# Domains of one list, in file order.
function Read-ListDomains([string]$path) {
    $out = New-Object System.Collections.Generic.List[string]
    if (-not (Test-Path -LiteralPath $path)) { return ,$out }
    foreach ($line in [IO.File]::ReadLines($path)) {
        if ($line.Length -eq 0 -or $line[0] -eq '!' -or $line[0] -eq '#' -or $line[0] -eq '[') { continue }
        $d = Get-RuleDomain $line.Trim()
        if ($d) { $out.Add($d) }
    }
    return ,$out
}

# ---------- State ----------
function Read-Status {
    if (Test-Path $StatusFile) {
        try { return Get-Content $StatusFile -Raw | ConvertFrom-Json } catch { Log "Status file unreadable, starting a new one" }
    }
    return [pscustomobject]@{}
}
function Get-Prop($o, [string]$name, $default = $null) {
    if ($o -and $o.PSObject.Properties[$name]) { return $o.$name }
    return $default
}
function Format-Utc($d) { if ($d) { return ([datetime]$d).ToUniversalTime().ToString("o") } else { return $null } }

# ---------- Main ----------
if (-not (Test-Path $Config)) { Log "AdGuard Home isn't set up; nothing to check"; return }
if (-not (Test-Path $StatusDir)) {
    New-Item -ItemType Directory -Path $StatusDir -Force | Out-Null
    icacls $StatusDir /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" | Out-Null
}

$now = (Get-Date).ToUniversalTime()
$old = Read-Status
$history = New-Object System.Collections.ArrayList
foreach ($h in @(Get-Prop $old "history" @())) { if ($h) { [void]$history.Add($h) } }
function Add-History([string]$kind, [string]$list, [string]$text) {
    [void]$history.Add([pscustomobject]@{ at = $now.ToString("o"); kind = $kind; list = $list; text = $text })
}

$cfg = Read-AghConfig
$oisdOn = Test-Path $OisdExtrasFlag
$extrasDir = if ($cfg.SafeDirs.Count) { $cfg.SafeDirs[0] } else { Join-Path $AghDir "userfilters" }
$extrasPath = Join-Path $extrasDir "oisd-extras.txt"
$oldLists = @{}
foreach ($l in @(Get-Prop $old "lists" @())) { if ($l) { $oldLists["$($l.url)"] = $l } }

# 1. Did each enabled list really update?
$lists = New-Object System.Collections.ArrayList
foreach ($f in $cfg.Filters) {
    if (-not $f.Enabled) { continue }
    $file = Join-Path $FiltersDir "$($f.Id).txt"
    $date = Get-ListDate $file
    $prev = $oldLists[$f.Url]
    $prevDate = Get-Prop $prev "listDate"
    $stale = $false
    if ($date) {
        $stale = ($now - $date).TotalHours -gt $StaleHours
        if ($prevDate -and $date -gt ([datetime]$prevDate).ToUniversalTime()) {
            Add-History "updated" $f.Name "Updated to the $($date.ToString('d MMM HH:mm')) UTC version"
        }
        if ($stale -and -not (Get-Prop $prev "stale" $false)) {
            Add-History "stale" $f.Name "Not updated since $($date.ToString('d MMM HH:mm')) UTC"
            Log "$($f.Name): not updated since $date"
        } elseif (-not $stale -and (Get-Prop $prev "stale" $false)) {
            Add-History "recovered" $f.Name "Updating again"
        }
    }
    [void]$lists.Add([pscustomobject]@{
        id       = $f.Id
        name     = $f.Name
        url      = $f.Url
        file     = Test-Path -LiteralPath $file
        listDate = Format-Utc $date
        stale    = $stale
        overlap  = Get-Prop $prev "overlap"
        entries  = Get-Prop $prev "entries"
    })
}

# 2. Overlap and OISD extras, every 12 hours (sooner with -Force or after a failure).
$oisd = Get-Prop $old "oisd"
if (-not $oisd) { $oisd = [pscustomobject]@{} }
$lastBuild = Get-Prop $old "builtAt"
$lastTry   = Get-Prop $oisd "triedAt"
$due = $Force -or -not $lastBuild -or ($now - ([datetime]$lastBuild).ToUniversalTime()).TotalHours -ge $RebuildHours
$extrasListed = @($lists | Where-Object { $_.url -eq $extrasPath }).Count -gt 0
if ($oisdOn -and -not (Test-Path $extrasPath)) { $due = $true }
if ($oisdOn -and (Get-Prop $oisd "error") -and $lastTry -and ($now - ([datetime]$lastTry).ToUniversalTime()).TotalMinutes -ge $RetryMinutes) { $due = $true }

if ($due) {
    try {
        # Lists in AdGuard Home's order; each one's overlap is counted
        # against the lists above it. The extras list is left out, since
        # it's built from the others.
        $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        foreach ($l in $lists) {
            if ($l.url -eq $extrasPath) { continue }
            $doms = Read-ListDomains (Join-Path $FiltersDir "$($l.id).txt")
            $dup = 0
            foreach ($d in $doms) { if (Test-Covered $d $seen) { $dup++ } }
            foreach ($d in $doms) { [void]$seen.Add($d) }
            $l.entries = $doms.Count
            $l.overlap = $dup
        }
        Add-Member -InputObject $old -NotePropertyName builtAt -NotePropertyValue $now.ToString("o") -Force

        if ($oisdOn) {
            $oisd = [pscustomobject]@{ triedAt = $now.ToString("o"); error = $null; builtAt = (Get-Prop $oisd "builtAt"); total = (Get-Prop $oisd "total"); kept = (Get-Prop $oisd "kept"); listDate = (Get-Prop $oisd "listDate") }
            $tmp = Join-Path $env:TEMP "fiersec-oisd-$PID.txt"
            try {
                [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
                Invoke-WebRequest $OisdBigUrl -UseBasicParsing -OutFile $tmp -TimeoutSec 120 -UserAgent "FierSec-Genesis"
                $srcDate = Get-ListDate $tmp
                $src = New-Object System.Collections.Generic.List[string]
                foreach ($line in [IO.File]::ReadLines($tmp)) {
                    # Block rules only, so the file can never allow anything.
                    if ($line.StartsWith("||") -and $line.EndsWith("^")) {
                        $d = Get-RuleDomain $line
                        if ($d) { $src.Add($d) }
                    }
                }
                if ($src.Count -lt $MinOisdRules) { throw "OISD Big came back with only $($src.Count) domains" }
                $keep = New-Object System.Collections.Generic.List[string]
                foreach ($d in $src) { if (-not (Test-Covered $d $seen)) { $keep.Add($d) } }

                $dateText = if ($srcDate) { $srcDate.ToString("d MMM yyyy HH:mm 'UTC'", [Globalization.CultureInfo]::InvariantCulture) } else { $now.ToString("d MMM yyyy HH:mm 'UTC'", [Globalization.CultureInfo]::InvariantCulture) }
                $out = New-Object System.Collections.Generic.List[string]
                $out.Add("! Title: OISD Big (extras only)")
                $out.Add("! Description: The OISD Big domains that FierSec's other blocklists don't already block.")
                $out.Add("! Source: $OisdBigUrl")
                $out.Add("! Last modified: $dateText")
                $out.Add("! Entries: $($keep.Count) of $($src.Count)")
                foreach ($d in $keep) { $out.Add("||$d^") }
                New-Item -ItemType Directory -Path $extrasDir -Force | Out-Null
                $part = "$extrasPath.part"
                [IO.File]::WriteAllLines($part, $out, (New-Object Text.UTF8Encoding $false))
                Move-Item -LiteralPath $part -Destination $extrasPath -Force
                $oisd.builtAt = $now.ToString("o"); $oisd.total = $src.Count; $oisd.kept = $keep.Count; $oisd.listDate = Format-Utc $srcDate
                Log "OISD extras: kept $($keep.Count) of $($src.Count)"
            } catch {
                $oisd.error = $_.Exception.Message -replace '[\r\n]+', ' '
                Log "OISD extras failed: $($oisd.error)"
                if (-not (Get-Prop (Get-Prop $old "oisd") "error")) { Add-History "stale" "OISD Big (extras only)" "Couldn't download OISD Big; keeping the last copy" }
            } finally {
                Remove-Item $tmp -Force -ErrorAction SilentlyContinue
            }
        }
    } catch {
        Log "Overlap count failed: $($_.Exception.Message)"
    }
}
if (-not $oisdOn) { $oisd = [pscustomobject]@{} }
Add-Member -InputObject $oisd -NotePropertyName enabled -NotePropertyValue $oisdOn -Force
Add-Member -InputObject $oisd -NotePropertyName path -NotePropertyValue $extrasPath -Force
Add-Member -InputObject $oisd -NotePropertyName listed -NotePropertyValue $extrasListed -Force

while ($history.Count -gt $KeepHistory) { $history.RemoveAt(0) }
$status = [pscustomobject]@{
    checkedAt   = $now.ToString("o")
    builtAt     = Get-Prop $old "builtAt"
    interval    = $cfg.Interval
    staleHours  = $StaleHours
    lists       = @($lists)
    oisd        = $oisd
    history     = @($history)
}
$tmpStatus = "$StatusFile.part"
$status | ConvertTo-Json -Depth 5 | Set-Content -Path $tmpStatus -Encoding UTF8
Move-Item -LiteralPath $tmpStatus -Destination $StatusFile -Force
