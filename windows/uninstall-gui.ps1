<#
.SYNOPSIS
  Removes the FierSec tray app. Leaves blocking (AdGuard Home) and the VPN
  as they are; use uninstall.ps1 for those.

.EXAMPLE
  # In PowerShell as Administrator:
  powershell -ExecutionPolicy Bypass -File .\uninstall-gui.ps1
#>
$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script in PowerShell as Administrator."
}

Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" |
    Where-Object { $_.CommandLine -like "*FierSec\Gui\FierSec.ps1*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

$name = "FierSec Genesis.lnk"
Remove-Item (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\$name") -ErrorAction SilentlyContinue
Remove-Item (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\StartUp\$name") -ErrorAction SilentlyContinue
# "Check with FierSec" in Explorer's right-click menu
try { [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKeyTree('SOFTWARE\Classes\*\shell\FierSecCheck', $false) } catch { }
try { [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKeyTree('SOFTWARE\Classes\*\shell\FierSecSandbox', $false) } catch { }
Remove-Item (Join-Path $env:ProgramFiles "FierSec\Gui") -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "[FierSec] Tray app removed. Your saved settings are in $env:APPDATA\FierSec (delete that folder to forget the password)." -ForegroundColor Cyan
