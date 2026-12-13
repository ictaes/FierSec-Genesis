<#
.SYNOPSIS
  Run by the FierSec Genesis installer (FierSecGenesis-Setup.exe), as
  Administrator. First install: sets up blocking with a new random
  AdGuard Home password, saves that password for the tray app, and shows
  it once. Upgrade: refreshes the scripts and the tray app, and keeps
  your settings.
#>
[CmdletBinding()]
param([switch]$NoAutostart)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Assert-Admin
Add-Type -AssemblyName System.Windows.Forms, System.Drawing

$Config = Join-Path $FierSecDir "AdGuardHome\AdGuardHome.yaml"

function Show-Password([string]$password) {
    $f = New-Object System.Windows.Forms.Form
    $f.Text = "FierSec Genesis"
    $f.Font = New-Object System.Drawing.Font("Segoe UI", 9)
    $f.FormBorderStyle = "FixedDialog"; $f.MaximizeBox = $false; $f.MinimizeBox = $false
    $f.StartPosition = "CenterScreen"; $f.TopMost = $true
    $f.ClientSize = New-Object System.Drawing.Size 420, 170
    $l = New-Object System.Windows.Forms.Label
    $l.Location = New-Object System.Drawing.Point 16, 14; $l.Size = New-Object System.Drawing.Size 388, 54
    $l.Text = "Blocking is on. This is your AdGuard Home panel password (user: admin). The FierSec app already knows it. Save it in your password manager; it won't be shown again."
    $t = New-Object System.Windows.Forms.TextBox
    $t.Location = New-Object System.Drawing.Point 16, 76; $t.Size = New-Object System.Drawing.Size 388, 26
    $t.ReadOnly = $true; $t.Text = $password
    $t.Font = New-Object System.Drawing.Font("Consolas", 11)
    $b = New-Object System.Windows.Forms.Button
    $b.Location = New-Object System.Drawing.Point 314, 124; $b.Size = New-Object System.Drawing.Size 90, 30
    $b.Text = "Done"; $b.DialogResult = "OK"
    $f.Controls.AddRange(@($l, $t, $b)); $f.AcceptButton = $b
    $f.Add_Shown({ $t.SelectAll(); $t.Focus() })
    [void]$f.ShowDialog()
}

try {
    if (-not (Test-Path $Config)) {
        Say "Setting up blocking"
        $bytes = New-Object byte[] 18
        [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
        $password = [Convert]::ToBase64String($bytes)

        & (Join-Path $PSScriptRoot "install.ps1") -AdminPassword $password -PackageDir (Join-Path $PSScriptRoot "packages")

        # Save it for the tray app, encrypted for the Windows account that
        # ran the installer (the same format the app writes).
        $dir = Join-Path $env:APPDATA "FierSec"
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        [pscustomobject]@{
            Panel    = "http://127.0.0.1:3080"
            User     = "admin"
            Password = (ConvertTo-SecureString $password -AsPlainText -Force | ConvertFrom-SecureString)
            Tunnel   = "FierSec"
        } | ConvertTo-Json | Set-Content (Join-Path $dir "gui.json")
        Show-Password $password
    } else {
        Say "Blocking is already set up; updating FierSec's scripts"
        Copy-Item (Join-Path $PSScriptRoot "watchdog.ps1") $FierSecDir -Force
        $vpnDir = Join-Path $FierSecDir "VPN"
        if (Test-Path (Join-Path $vpnDir "vpn-auto.ps1")) { Copy-Item (Join-Path $PSScriptRoot "vpn-auto.ps1") $vpnDir -Force }
    }

    Say "Installing the FierSec app"
    & (Join-Path $PSScriptRoot "install-gui.ps1") -NoAutostart:$NoAutostart
    exit 0
} catch {
    $msg = $_.Exception.Message
    Write-Host "[FierSec] Setup failed: $msg" -ForegroundColor Red
    [void][System.Windows.Forms.MessageBox]::Show("Setup couldn't finish:`n`n$msg", "FierSec Genesis", "OK", "Error")
    exit 1
}
