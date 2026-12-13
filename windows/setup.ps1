<#
.SYNOPSIS
  Run by the FierSec Genesis installer (FierSecGenesis-Setup.exe), as
  Administrator. First install: sets up blocking with a new random
  AdGuard Home password, saves that password for the tray app, and shows
  it once. Upgrade: refreshes the scripts and the tray app, and keeps
  your settings.
#>
[CmdletBinding()]
param(
    [switch]$NoAutostart,
    # The installer reads this back: line 1 is OK or ERROR, line 2 is the
    # new panel password (first install) or the error. This script shows
    # no windows itself, since the installer runs it hidden.
    [string]$ResultFile = ""
)

$ErrorActionPreference = "Stop"

function Write-Result([string]$status, [string]$detail) {
    if ($ResultFile) { Set-Content -Path $ResultFile -Value @($status, $detail) -Encoding ASCII }
}

try {
    . (Join-Path $PSScriptRoot "common.ps1")
    Assert-Admin
    $Config = Join-Path $FierSecDir "AdGuardHome\AdGuardHome.yaml"
    $password = ""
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
    } else {
        Say "Blocking is already set up; updating FierSec's scripts"
        Copy-Item (Join-Path $PSScriptRoot "watchdog.ps1") $FierSecDir -Force
        $vpnDir = Join-Path $FierSecDir "VPN"
        if (Test-Path (Join-Path $vpnDir "vpn-auto.ps1")) {
            Copy-Item (Join-Path $PSScriptRoot "vpn-auto.ps1"), (Join-Path $PSScriptRoot "vpn-split.ps1") $vpnDir -Force
        }
    }

    Say "Installing the FierSec app"
    & (Join-Path $PSScriptRoot "install-gui.ps1") -NoAutostart:$NoAutostart
    Write-Result "OK" $password
    exit 0
} catch {
    $msg = $_.Exception.Message -replace "[\r\n]+", " "
    Write-Host "[FierSec] Setup failed: $msg" -ForegroundColor Red
    Write-Result "ERROR" $msg
    exit 1
}
