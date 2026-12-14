<#
.SYNOPSIS
  Keeps the browser extension where browsers can load it. Dot-sourced by
  FierSec.ps1, which runs as your normal user.

  The installer puts the extension in Program Files\FierSec\Gui\Extension,
  but Chromium browsers (Opera, Chrome, Edge) save compiled blocking rules
  inside an unpacked extension's folder, and refuse to load it ("ads.json:
  Internal error while parsing rules") when they can't write there. So the
  app keeps a copy in %LOCALAPPDATA%\FierSec\Extension and that's the
  folder you load. Each time the app starts it brings the copy up to date
  with the installed version; the browser picks the changes up when it
  restarts or when you click the extension's reload arrow.
#>

$ExtInstalled = Join-Path $PSScriptRoot "Extension"
$ExtUserCopy  = Join-Path $env:LOCALAPPDATA "FierSec\Extension"

# Mirrors the installed extension into your copy. The browser's own
# _metadata folder is left out of the mirror, and removed after an update
# so the browser compiles the new rules. Never throws.
function Sync-BrowserExtension {
    if (-not (Test-Path (Join-Path $ExtInstalled "manifest.json"))) { return $false }
    try {
        New-Item -ItemType Directory -Path $ExtUserCopy -Force | Out-Null
        & robocopy.exe $ExtInstalled $ExtUserCopy /MIR /XD _metadata /R:1 /W:1 /NJH /NJS /NP /NFL /NDL | Out-Null
        $code = $LASTEXITCODE
        if ($code -ge 8) { return $false }
        if ($code -band 3) {   # files were copied or removed
            Remove-Item (Join-Path $ExtUserCopy "_metadata") -Recurse -Force -ErrorAction SilentlyContinue
        }
        return $true
    } catch { return $false }
}

# Opens your copy in Explorer, puts its path on the clipboard and says how
# to add it to the browser.
function Show-BrowserExtensionHelp {
    if (-not (Sync-BrowserExtension)) {
        [System.Windows.Forms.MessageBox]::Show("The browser extension isn't installed with this version of FierSec. Update FierSec, then try again.", $AppName, "OK", "Warning") | Out-Null
        return
    }
    try { [System.Windows.Forms.Clipboard]::SetText($ExtUserCopy) } catch { }
    Start-Process explorer.exe -ArgumentList "`"$ExtUserCopy`""
    $text = "To add the FierSec extension to your browser:`n`n" +
            "1. Go to opera://extensions (or chrome://extensions, edge://extensions).`n" +
            "2. Turn on Developer mode.`n" +
            "3. Click Load unpacked and choose this folder (its path is on your clipboard):`n   $ExtUserCopy`n" +
            "4. Restart the browser once.`n`n" +
            "If you added it from Program Files before, remove that copy first."
    [System.Windows.Forms.MessageBox]::Show($text, $AppName, "OK", "Information") | Out-Null
}
