<#
.SYNOPSIS
  Installs the FierSec tray app for this PC: copies it to
  Program Files\FierSec\Gui (only Administrators can change it there),
  adds a Start menu shortcut, and starts it when you sign in.

.EXAMPLE
  # In PowerShell as Administrator, after install.ps1:
  powershell -ExecutionPolicy Bypass -File .\install-gui.ps1
  # Don't start it at sign-in:
  powershell -ExecutionPolicy Bypass -File .\install-gui.ps1 -NoAutostart
#>
[CmdletBinding()]
param([switch]$NoAutostart)

$ErrorActionPreference = "Stop"
function Say($msg) { Write-Host "[FierSec] $msg" -ForegroundColor Cyan }

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script in PowerShell as Administrator."
}

$Source  = Join-Path $PSScriptRoot "gui"
$Target  = Join-Path $env:ProgramFiles "FierSec\Gui"
$Name    = "FierSec Genesis.lnk"
$Menu    = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\$Name"
$Startup = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\StartUp\$Name"

# Stop a running copy so its files can be replaced.
Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" |
    Where-Object { $_.CommandLine -like "*FierSec\Gui\FierSec.ps1*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

Say "Copying the app to $Target"
New-Item -ItemType Directory -Path $Target -Force | Out-Null
Copy-Item (Join-Path $Source "*.ps1"), (Join-Path $Source "*.ico"), (Join-Path $Source "*.cmd"), (Join-Path $Source "*.json") $Target -Force
# The browser extension. The installer ships it in gui\Extension; in a copy
# of the repo it's the extension folder at the top.
$ExtSource = Join-Path $Source "Extension"
if (-not (Test-Path $ExtSource)) { $ExtSource = Join-Path $PSScriptRoot "..\extension" }
$ExtTarget = Join-Path $Target "Extension"
if (Test-Path $ExtSource) {
    Remove-Item $ExtTarget -Recurse -Force -ErrorAction SilentlyContinue
    Copy-Item $ExtSource $ExtTarget -Recurse -Force
}
# Only Administrators can change these files (fiersec-admin.ps1 runs with
# Administrator rights). Your account may read and run them. install.ps1
# locks the FierSec folder to Administrators, so allow reading this one.
icacls $Target /grant "*S-1-5-32-545:(OI)(CI)RX" | Out-Null
# Browsers write the extension's compiled blocking rules into its
# _metadata folder when they load it, and refuse to load it if they can't.
# That folder holds no code, so your account may write there.
if (Test-Path $ExtTarget) {
    $meta = Join-Path $ExtTarget "_metadata"
    New-Item -ItemType Directory -Path $meta -Force | Out-Null
    icacls $meta /grant "*S-1-5-32-545:(OI)(CI)M" | Out-Null
}

function New-Shortcut($path, [string]$extra = "") {
    $shell = New-Object -ComObject WScript.Shell
    $lnk = $shell.CreateShortcut($path)
    $lnk.TargetPath = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
    $lnk.Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$Target\FierSec.ps1`"$extra"
    $lnk.WorkingDirectory = $Target
    $lnk.IconLocation = "$Target\fiersec.ico,0"
    $lnk.Description = "FierSec Genesis: blocking and VPN status"
    $lnk.WindowStyle = 7   # minimized, so no console window flashes up
    $lnk.Save()
}

New-Shortcut $Menu
Say "Added FierSec Genesis to the Start menu"

# "Check with FierSec" when you right-click any file in Explorer (on
# Windows 11 it's under "Show more options"). For every user of this PC.
# The key name has a literal *, so use .NET rather than the registry drive.
$ps = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
$verb = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey('SOFTWARE\Classes\*\shell\FierSecCheck')
$verb.SetValue("MUIVerb", "Check with FierSec")
$verb.SetValue("Icon", "$Target\fiersec.ico")
$cmd = $verb.CreateSubKey("command")
$cmd.SetValue("", "`"$ps`" -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$Target\FierSec-FileCheck.ps1`" -Path `"%1`"")
$cmd.Close(); $verb.Close()
Say "Added Check with FierSec to the right-click menu for files"

# "Open in Windows Sandbox", only on editions that have Windows Sandbox
# (Pro, Enterprise, Education). If it's turned off, the script offers to
# turn it on. Home editions don't get the entry at all.
$sandboxKey = 'SOFTWARE\Classes\*\shell\FierSecSandbox'
$edition = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion").EditionID
if ($edition -notmatch '^Core') {
    $verb = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($sandboxKey)
    $verb.SetValue("MUIVerb", "Open in Windows Sandbox")
    $verb.SetValue("Icon", "$Target\fiersec.ico")
    $cmd = $verb.CreateSubKey("command")
    $cmd.SetValue("", "`"$ps`" -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$Target\FierSec-Sandbox.ps1`" -Path `"%1`"")
    $cmd.Close(); $verb.Close()
    Say "Added Open in Windows Sandbox to the right-click menu for files"
} else {
    try { [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKeyTree($sandboxKey, $false) } catch { }
}

# Lets the FierSec browser extension talk to the app (native messaging).
# Chrome and Opera read Chrome's key; Edge reads its own. The manifest only
# allows FierSec's extension id, and native-host.ps1 checks it again.
$hostManifest = Join-Path $Target "native-host.json"
foreach ($browserKey in 'SOFTWARE\Google\Chrome\NativeMessagingHosts\com.fiersec.genesis',
                        'SOFTWARE\Microsoft\Edge\NativeMessagingHosts\com.fiersec.genesis') {
    $k = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($browserKey)
    $k.SetValue("", $hostManifest)
    $k.Close()
}
Say "Connected the FierSec browser extension (load it from $ExtTarget)"

if ($NoAutostart) {
    Remove-Item $Startup -ErrorAction SilentlyContinue
} else {
    New-Shortcut $Startup " -Background"
    Say "FierSec Genesis will start when you sign in"
}

# Start it as your normal user (not as Administrator) through Explorer.
Start-Process explorer.exe -ArgumentList "`"$Menu`""
Say "Done. Look for the shield in the system tray (you may need to click the ^ arrow)."
