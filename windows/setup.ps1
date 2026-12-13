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

# Brings an existing install's blocklists up to the current defaults (and
# makes AdGuard Home refresh them every 12 hours), using
# the panel password the tray app saved. The password is encrypted for the
# Windows account that installed FierSec, so this is skipped (with a note)
# when a different account runs the update. Never fails the update.
function Update-Blocklists {
    try {
        $gui = Join-Path $env:APPDATA "FierSec\gui.json"
        if (-not (Test-Path $gui)) { Say "Skipping the blocklist update: no saved panel login for this account"; return }
        $saved = Get-Content $gui -Raw | ConvertFrom-Json
        if (-not $saved.Password) { Say "Skipping the blocklist update: no saved panel password"; return }
        $secure = ConvertTo-SecureString $saved.Password
        $pass = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
        $panel = if ($saved.Panel) { $saved.Panel.TrimEnd("/") } else { "http://127.0.0.1:3080" }
        $user = if ($saved.User) { $saved.User } else { "admin" }
        $auth = @{ Authorization = "Basic " + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("${user}:${pass}")) }
        $changes = Sync-Blocklists {
            param($m, $p, $b)
            $json = if ($null -ne $b) { $b | ConvertTo-Json -Depth 5 } else { $null }
            Invoke-RestMethod "$panel/control/$p" -Method $m -Headers $auth -ContentType "application/json" -Body $json -TimeoutSec 30
        }
        Say "Blocklists checked ($changes changed)"
    } catch {
        Write-Warning "Couldn't update the blocklists: $($_.Exception.Message). Change them in the panel under Filters > DNS blocklists."
    }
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
        Copy-Item (Join-Path $PSScriptRoot "common.ps1") $FierSecDir -Force
        Install-BlocklistTask $PSScriptRoot
        Update-Blocklists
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
