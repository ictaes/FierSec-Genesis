<#
.SYNOPSIS
  Security checkup fixes that need Administrator rights. The FierSec tray
  app runs this through one UAC prompt, with one or more fixes, so the app
  itself never runs as Administrator.

  -Fix takes a comma-separated list of:
    firewall          Turn Windows Firewall on for every network type.
    defender-rtp      Turn on Defender real-time protection.
    pua               Block potentially unwanted apps (Defender).
    netprot           Block dangerous sites in all apps (Defender network protection).
    smartscreen       Turn SmartScreen for apps and files back on (warn).
    uac               Set User Account Control to the Windows default.
    rdp-off           Turn off Remote Desktop and its firewall rules.
    smb1-off          Remove the old SMBv1 protocol (restart to finish).
    guest-off         Turn off the Guest account.
    remoteassist-off  Turn off Remote Assistance invitations.
    bitlocker-resume  Resume BitLocker on the system drive.

  Exit code: 0 all done, 4 bad input, otherwise the number of fixes that
  failed plus 10. Writes each failure to %ProgramData%\FierSec\checkup-fix.log.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Fix)

$ErrorActionPreference = "Stop"
$Allowed = "firewall", "defender-rtp", "pua", "netprot", "smartscreen", "uac", "rdp-off", "smb1-off", "guest-off", "remoteassist-off", "bitlocker-resume"
$ids = @($Fix -split "," | ForEach-Object { $_.Trim() } | Where-Object { $_ })
if ($ids.Count -eq 0) { exit 4 }
foreach ($id in $ids) { if ($id -notin $Allowed) { exit 4 } }

$LogFile = Join-Path $env:ProgramData "FierSec\checkup-fix.log"
function Write-FixLog([string]$text) {
    try {
        New-Item -ItemType Directory -Path (Split-Path $LogFile) -Force | Out-Null
        Add-Content -Path $LogFile -Value "$(Get-Date -Format s) $text"
    } catch { }
}

function Set-Dword([string]$path, [string]$name, [int]$value) {
    if (-not (Test-Path $path)) { New-Item $path -Force | Out-Null }
    Set-ItemProperty -Path $path -Name $name -Value $value -Type DWord
}

$failed = 0
foreach ($id in $ids) {
    try {
        switch ($id) {
            "firewall" {
                Set-Service -Name "MpsSvc" -StartupType Automatic -ErrorAction SilentlyContinue
                Start-Service -Name "MpsSvc"
                Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True
            }
            "defender-rtp" {
                Set-MpPreference -DisableRealtimeMonitoring $false
                Start-Sleep -Seconds 2
                if (-not (Get-MpComputerStatus).RealTimeProtectionEnabled) { throw "Defender didn't accept it (a policy may manage it)." }
            }
            "pua" {
                Set-MpPreference -PUAProtection Enabled
                if ((Get-MpPreference).PUAProtection -ne 1) { throw "Defender didn't accept it." }
            }
            "netprot" {
                Set-MpPreference -EnableNetworkProtection Enabled
                if ((Get-MpPreference).EnableNetworkProtection -ne 1) { throw "Defender didn't accept it." }
            }
            "smartscreen" {
                Set-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer" "SmartScreenEnabled" "Warn" -Type String
            }
            "uac" {
                $k = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
                Set-Dword $k "EnableLUA" 1
                Set-Dword $k "ConsentPromptBehaviorAdmin" 5   # Windows default: ask for consent for non-Windows apps
                Set-Dword $k "PromptOnSecureDesktop" 1
            }
            "rdp-off" {
                Set-Dword "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" "fDenyTSConnections" 1
                # "@FirewallAPI.dll,-28752" is the Remote Desktop rule group in every language.
                Get-NetFirewallRule -Group "@FirewallAPI.dll,-28752" -ErrorAction SilentlyContinue | Disable-NetFirewallRule
            }
            "smb1-off" {
                try { Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -Confirm:$false } catch { }
                $f = Get-WindowsOptionalFeature -Online -FeatureName "SMB1Protocol" -ErrorAction SilentlyContinue
                if ($f -and $f.State -ne "Disabled") {
                    Disable-WindowsOptionalFeature -Online -FeatureName "SMB1Protocol" -NoRestart | Out-Null
                }
                # Belt and braces for the client driver, in case the feature isn't listed.
                if (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10") {
                    Set-Dword "HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10" "Start" 4
                }
            }
            "guest-off" {
                Get-LocalUser | Where-Object { $_.SID.Value -like "*-501" } | Disable-LocalUser
            }
            "remoteassist-off" {
                Set-Dword "HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance" "fAllowToGetHelp" 0
            }
            "bitlocker-resume" {
                Resume-BitLocker -MountPoint $env:SystemDrive | Out-Null
            }
        }
        Write-FixLog "fixed $id"
    } catch {
        $failed++
        Write-FixLog "FAILED $id : $($_.Exception.Message)"
    }
}
if ($failed -gt 0) { exit (10 + $failed) }
exit 0
