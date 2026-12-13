<#
.SYNOPSIS
  Opens a file in Windows Sandbox: a throwaway Windows desktop that is
  wiped when you close it. Use it to try a program you aren't sure about.

  Safety settings: the file is copied into the sandbox read-only (your
  other files aren't shared), there's no internet inside unless you tick
  the box, and clipboard, printers, microphone, camera and graphics
  acceleration are off.

  Windows Sandbox comes with Windows 10/11 Pro, Enterprise and Education
  (not Home). If it's turned off, this offers to turn it on (Windows
  prompt, then a restart).

  Started by "Open in Windows Sandbox" when you right-click a file in
  Explorer. To run it by hand:
    powershell -NoProfile -ExecutionPolicy Bypass -File .\FierSec-Sandbox.ps1 -Path C:\path\to\file
#>
[CmdletBinding()]
param([string]$Path = "")

$ErrorActionPreference = "Stop"
$LogFile = Join-Path $env:LOCALAPPDATA "FierSec\sandbox-error.log"
trap {
    $text = "$(Get-Date -Format s) $($_.Exception.Message)`r`n$($_.InvocationInfo.PositionMessage)`r`n"
    try {
        New-Item -ItemType Directory -Path (Split-Path $LogFile) -Force | Out-Null
        Add-Content -Path $LogFile -Value $text
    } catch { }
    try { [void][System.Windows.Forms.MessageBox]::Show("Couldn't open the sandbox:`n`n$($_.Exception.Message)", "FierSec Genesis", "OK", "Error") } catch { }
    exit 1
}
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$AppName    = "FierSec Genesis"
$SandboxExe = Join-Path $env:SystemRoot "System32\WindowsSandbox.exe"
$StageRoot  = Join-Path $env:LOCALAPPDATA "FierSec\Sandbox"
$InnerName  = "FierSec-file"   # the folder's name on the sandbox's desktop
$InnerPath  = "C:\Users\WDAGUtilityAccount\Desktop\$InnerName"

function Say([string]$text, [string]$kind = "Information", [string]$buttons = "OK") {
    return [System.Windows.Forms.MessageBox]::Show($text, $AppName, $buttons, $kind)
}

# ---------- Is Windows Sandbox available? ----------
if (-not (Test-Path $SandboxExe)) {
    $edition = ""
    try { $edition = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion").EditionID } catch { }
    if ($edition -match '^Core') {
        [void](Say "Windows Sandbox needs Windows Pro, Enterprise or Education. This PC has Windows Home.`n`nTo check a file without running it, right-click it and choose Check with FierSec.")
        exit 0
    }
    $r = Say ("Windows Sandbox is part of your Windows, but it's turned off.`n`n" +
        "Turn it on now? Windows asks for permission, then you restart the PC. " +
        "It also needs virtualization switched on in the PC's firmware (BIOS), which it usually is.") "Question" "YesNo"
    if ($r -ne "Yes") { exit 0 }
    $cmd = "try { Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -All -NoRestart -ErrorAction Stop | Out-Null; exit 0 } catch { exit 5 }"
    try {
        $p = Start-Process -FilePath "powershell.exe" -ArgumentList @("-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", "`"$cmd`"") -Verb RunAs -Wait -PassThru -WindowStyle Hidden
    } catch { exit 0 }   # said no to the Windows prompt
    if ($p.ExitCode -eq 0) {
        [void](Say "Windows Sandbox is turned on. Restart your PC to finish, then right-click the file again.")
    } else {
        [void](Say ("Windows couldn't turn on Windows Sandbox.`n`n" +
            "Try it in Settings > System > Optional features > More Windows features, and check that virtualization is on in the PC's firmware (BIOS).") "Warning")
    }
    exit 0
}

# ---------- Which file? ----------
if (-not $Path) {
    $ofd = New-Object System.Windows.Forms.OpenFileDialog
    $ofd.Title = "Choose a file to open in Windows Sandbox"
    $ofd.InitialDirectory = Join-Path $env:USERPROFILE "Downloads"
    if ($ofd.ShowDialog() -ne "OK") { exit 0 }
    $Path = $ofd.FileName
}
if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
    [void](Say "Choose a file, not a folder." "Warning"); exit 0
}
$file = Get-Item -LiteralPath $Path

# Windows runs only one sandbox at a time.
if (Get-Process -Name "WindowsSandbox", "WindowsSandboxClient", "WindowsSandboxRemoteSession" -ErrorAction SilentlyContinue) {
    [void](Say "A Windows Sandbox is already open. Close it first (everything in it is erased), then try again." "Warning"); exit 0
}

# ---------- Ask, with internet off by default ----------
$dark = $false
try { $dark = (Get-ItemPropertyValue "HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize" "AppsUseLightTheme") -eq 0 } catch { }
$bg   = if ($dark) { [System.Drawing.Color]::FromArgb(17, 19, 24) } else { [System.Drawing.Color]::FromArgb(243, 244, 246) }
$fg   = if ($dark) { [System.Drawing.Color]::FromArgb(243, 244, 246) } else { [System.Drawing.Color]::FromArgb(17, 24, 39) }
$mute = if ($dark) { [System.Drawing.Color]::FromArgb(156, 163, 175) } else { [System.Drawing.Color]::FromArgb(107, 114, 128) }

$dlg = New-Object System.Windows.Forms.Form
$dlg.AutoScaleDimensions = New-Object System.Drawing.SizeF 96, 96
$dlg.AutoScaleMode = "Dpi"
$dlg.Text = "Open in Windows Sandbox - $AppName"
$dlg.Font = New-Object System.Drawing.Font("Segoe UI", 9)
$dlg.BackColor = $bg; $dlg.ForeColor = $fg
$dlg.FormBorderStyle = "FixedDialog"
$dlg.MaximizeBox = $false; $dlg.MinimizeBox = $false
$dlg.StartPosition = "CenterScreen"
$dlg.TopMost = $true
$dlg.ClientSize = New-Object System.Drawing.Size 420, 246
try { $dlg.Icon = New-Object System.Drawing.Icon (Join-Path $PSScriptRoot "fiersec.ico") } catch { }

function Add-Text([int]$y, [int]$h, [string]$text, $font, $color) {
    $l = New-Object System.Windows.Forms.Label
    $l.Location = New-Object System.Drawing.Point 16, $y
    $l.Size = New-Object System.Drawing.Size 388, $h
    $l.Text = $text; $l.ForeColor = $color
    if ($font) { $l.Font = $font }
    $dlg.Controls.Add($l)
}
Add-Text 14 24 $file.Name (New-Object System.Drawing.Font("Segoe UI Semibold", 10.5)) $fg
Add-Text 40 64 ("It opens in a throwaway Windows desktop. Whatever it does there is erased when you close the sandbox. " +
    "It gets a read-only copy of this one file, and can't see your other files.") $null $fg
$chk = New-Object System.Windows.Forms.CheckBox
$chk.Location = New-Object System.Drawing.Point 16, 110
$chk.Size = New-Object System.Drawing.Size 388, 22
$chk.Text = "Allow internet inside the sandbox"
$dlg.Controls.Add($chk)
Add-Text 134 48 ("Leave this off unless the program needs it, like an installer that downloads more. " +
    "With internet on, malware could reach your home network and other devices on it.") $null $mute

$ok = New-Object System.Windows.Forms.Button
$ok.Text = "Open"; $ok.DialogResult = "OK"
$ok.Location = New-Object System.Drawing.Point 214, 198; $ok.Size = New-Object System.Drawing.Size 92, 32
$cancel = New-Object System.Windows.Forms.Button
$cancel.Text = "Cancel"; $cancel.DialogResult = "Cancel"
$cancel.Location = New-Object System.Drawing.Point 312, 198; $cancel.Size = New-Object System.Drawing.Size 92, 32
foreach ($b in $ok, $cancel) { $b.FlatStyle = "System"; $dlg.Controls.Add($b) }
$dlg.AcceptButton = $ok; $dlg.CancelButton = $cancel
if ($dlg.ShowDialog() -ne "OK") { exit 0 }
$network = $chk.Checked
$dlg.Dispose()

# ---------- Copy the file into its own folder and start the sandbox ----------
New-Item -ItemType Directory -Path $StageRoot -Force | Out-Null
# Tidy copies from earlier runs (a day old or more; skips any still in use).
Get-ChildItem $StageRoot -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-1) } |
    ForEach-Object { Remove-Item $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }

$run = Join-Path $StageRoot (Get-Date -Format "yyyyMMdd-HHmmss")
$share = Join-Path $run $InnerName
New-Item -ItemType Directory -Path $share -Force | Out-Null
Copy-Item -LiteralPath $file.FullName -Destination $share

function X([string]$s) { return [Security.SecurityElement]::Escape($s) }
$wsb = @"
<Configuration>
  <Networking>$(if ($network) { "Enable" } else { "Disable" })</Networking>
  <VGpu>Disable</VGpu>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <PrinterRedirection>Disable</PrinterRedirection>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <ProtectedClient>Enable</ProtectedClient>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$(X $share)</HostFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>explorer.exe $(X $InnerPath)</Command>
  </LogonCommand>
</Configuration>
"@
$wsbFile = Join-Path $run "FierSec.wsb"
Set-Content -Path $wsbFile -Value $wsb -Encoding UTF8
Start-Process -FilePath $SandboxExe -ArgumentList "`"$wsbFile`""
