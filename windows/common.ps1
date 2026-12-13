# Shared helpers for the FierSec install scripts.

$FierSecDir = Join-Path $env:ProgramFiles "FierSec"

function Say($msg) { Write-Host "[FierSec] $msg" -ForegroundColor Cyan }

function Assert-Admin {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Run this script in PowerShell as Administrator."
    }
}

# Only Administrators and SYSTEM may change files in $path, since scripts
# there run as SYSTEM.
function Protect-Folder($path) {
    icacls $path /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" | Out-Null
}

# Registers a scheduled task that runs $script as SYSTEM at boot, on every
# network connect or disconnect, and optionally every $repeatMinutes.
function Register-FierSecTask([string]$name, [string]$script, [int]$repeatMinutes = 0) {
    $esc = [Security.SecurityElement]
    $query = '<QueryList><Query Id="0" Path="Microsoft-Windows-NetworkProfile/Operational">' +
             '<Select Path="Microsoft-Windows-NetworkProfile/Operational">' +
             '*[System[(EventID=10000 or EventID=10001)]]</Select></Query></QueryList>'
    $repeat = ""
    if ($repeatMinutes -gt 0) {
        $repeat = "<TimeTrigger><Repetition><Interval>PT${repeatMinutes}M</Interval>" +
                  "<StopAtDurationEnd>false</StopAtDurationEnd></Repetition>" +
                  "<StartBoundary>2026-01-01T00:00:00</StartBoundary><Enabled>true</Enabled></TimeTrigger>"
    }
    $cmdArgs = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$script`""
    $xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>FierSec Genesis: $($esc::Escape($name))</Description></RegistrationInfo>
  <Triggers>
    <BootTrigger><Enabled>true</Enabled><Delay>PT30S</Delay></BootTrigger>
    <EventTrigger><Enabled>true</Enabled><Delay>PT5S</Delay>
      <Subscription>$($esc::Escape($query))</Subscription>
    </EventTrigger>
    $repeat
  </Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec><Command>powershell.exe</Command><Arguments>$($esc::Escape($cmdArgs))</Arguments></Exec>
  </Actions>
</Task>
"@
    Register-ScheduledTask -TaskName $name -TaskPath "\FierSec\" -Xml $xml -Force | Out-Null
}

# ---------- Blocklists ----------
# HaGeZi Multi Pro covers ads and trackers on its own (HaGeZi advises one
# Multi tier, not several overlapping lists). Threat Intelligence Feeds adds
# malware, phishing and scam domains. The Medium version covers active
# threats in about 1 GB of RAM; the full list needs about 2 GB.
$DefaultBlocklists = [ordered]@{
    "HaGeZi Pro"                 = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt"
    "HaGeZi Threat Intelligence" = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.medium.txt"
    # Blocks other encrypted DNS servers, so apps can't skip FierSec.
    "HaGeZi Encrypted DNS"       = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/doh.txt"
}
# Older defaults that HaGeZi Pro now covers. Removed on update so the same
# domains aren't loaded twice. They can be added back in the panel.
$RetiredBlocklists = @(
    "https://big.oisd.nl"
    "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.txt"   # full TIF, replaced by the Medium version
    "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt"   # AdGuard DNS filter
    "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"    # its older address
)

# Adds any missing default blocklist and removes the retired ones.
# $Invoke is a scriptblock taking (method, path, body) that calls the
# AdGuard Home API. Returns the number of changes made.
function Sync-Blocklists([scriptblock]$Invoke) {
    $status = & $Invoke "Get" "filtering/status" $null
    $have = @($status.filters | ForEach-Object { $_.url })
    $changes = 0
    foreach ($name in $DefaultBlocklists.Keys) {
        $url = $DefaultBlocklists[$name]
        if ($have -contains $url) { continue }
        try { & $Invoke "Post" "filtering/add_url" @{ name = $name; url = $url; whitelist = $false } | Out-Null; $changes++ }
        catch { Write-Warning "Could not add blocklist '$name'. Add it later in the panel." }
    }
    foreach ($url in $RetiredBlocklists) {
        if ($have -notcontains $url) { continue }
        try { & $Invoke "Post" "filtering/remove_url" @{ url = $url; whitelist = $false } | Out-Null; $changes++ }
        catch { Write-Warning "Could not remove the old blocklist $url." }
    }
    return $changes
}
