<#
.SYNOPSIS
  Ends Liminary Attack Mode without the FierSec app, for when the app
  won't open. Started by Start menu > "End Liminary Attack Mode", which
  only exists while Attack Mode is on. Asks first, then shows a Windows
  (UAC) prompt and brings the network back as it was.
#>
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Windows.Forms
$title = "FierSec Genesis"
$admin = Join-Path $PSScriptRoot "fiersec-admin.ps1"

$r = [System.Windows.Forms.MessageBox]::Show(
    "End Liminary Attack Mode and bring the network back?`n`nOnly do this once Defender's scans come back clean, or you've decided to reset Windows. Ransomware protection stays on.",
    $title, "YesNo", "Warning")
if ($r -ne "Yes") { exit 0 }

try {
    $p = Start-Process -FilePath "powershell.exe" -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", "`"$admin`"", "-Action", "attack-off", "-Value", "on")
    $code = $p.ExitCode
} catch {
    exit 0   # the Windows prompt was declined
}
$msg = switch ($code) {
    0  { "Liminary Attack Mode is off. The network is back as it was." }
    11 { "Liminary Attack Mode wasn't on." }
    default { "FierSec couldn't put everything back (code $code). Details are in C:\Program Files\FierSec\AttackMode\attack-mode.log. As a last resort, open Windows Security > Firewall & network protection > Restore firewalls to default." }
}
$icon = if ($code -in 0, 11) { "Information" } else { "Error" }
[void][System.Windows.Forms.MessageBox]::Show($msg, $title, "OK", $icon)
