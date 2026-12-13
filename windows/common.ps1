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
