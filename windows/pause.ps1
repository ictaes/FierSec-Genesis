<#
.SYNOPSIS
  Pauses FierSec for a few minutes, for example to log in to hotel or cafe
  Wi-Fi, whose login pages don't work with encrypted DNS. Filtering turns
  back on by itself.

.EXAMPLE
  # In PowerShell as Administrator:
  powershell -ExecutionPolicy Bypass -File .\pause.ps1 -Minutes 5
#>
param([int]$Minutes = 5)
$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Assert-Admin

$until = (Get-Date).AddMinutes($Minutes)
Set-Content (Join-Path $FierSecDir "paused-until.txt") $until.ToString("o", [Globalization.CultureInfo]::InvariantCulture)
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $FierSecDir "watchdog.ps1")
Say "Paused until $($until.ToShortTimeString()). Filtering comes back on by itself."
