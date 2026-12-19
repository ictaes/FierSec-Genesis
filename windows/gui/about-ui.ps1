<#
.SYNOPSIS
  The About FierSec page in the main window's sidebar: what FierSec is,
  what it does, the version you have, and the open source projects it's
  built on. Dot-sourced by FierSec.ps1, which calls Add-AboutPage while it
  builds the window and Update-AboutPage once the app has started.
#>

$AboutRepoUrl = "https://github.com/$UpdateRepo"

$AboutFeatures = @(
    "Blocks ads, trackers, malware and phishing in every app, with AdGuard Home running on your PC.",
    "Encrypted DNS, so your internet provider and public Wi-Fi can't see or change your lookups.",
    "A WireGuard VPN for public Wi-Fi, with auto-connect, a kill switch and VPN rules.",
    "Works alongside NordVPN if you use it, and keeps your ad blocking on while it's connected.",
    "Microsoft Defender at a glance: scans, definitions, threats and protection switches.",
    "A security checkup with one-click fixes, and a per-app firewall that asks about new apps.",
    "Check any file with Defender and VirusTotal from the right-click menu.",
    "Liminary Attack Mode isolates and helps clean up a PC that's already infected.",
    "A browser extension, a weekly report, and the optional Ask FierSec assistant."
)

$AboutPromises = @(
    "Everything runs on your own PC. There's no FierSec account, no cloud service and no telemetry.",
    "FierSec is about safety, not anonymity. It stops bad sites and protects you on public Wi-Fi, but doesn't hide who you are from the sites you visit.",
    "FierSec isn't an antivirus. It works alongside Microsoft Defender, which keeps doing the virus scanning."
)

# Name, link, license, what FierSec uses it for.
$AboutCredits = @(
    @("AdGuard Home", "https://github.com/AdguardTeam/AdGuardHome", "GPL-3.0", "DNS filtering and encrypted DNS"),
    @("WireGuard", "https://www.wireguard.com/", "MIT, GPL-2.0", "The VPN, through WireGuard for Windows, wireguard-tools and wireguard-go"),
    @("HaGeZi DNS blocklists", "https://github.com/hagezi/dns-blocklists", "GPL-3.0", "Ad, tracker, threat and encrypted DNS lists"),
    @("Quad9", "https://quad9.net/", "", "Encrypted DNS resolver"),
    @("Cloudflare 1.1.1.1", "https://1.1.1.1/", "", "Encrypted DNS resolver"),
    @("VirusTotal", "https://www.virustotal.com/", "", "File reputation lookups"),
    @("llama.cpp and Qwen3", "https://github.com/ggml-org/llama.cpp", "MIT, Apache-2.0", "The Ask FierSec add-on"),
    @("NSIS", "https://nsis.sourceforge.io/", "zlib", "The Windows installer")
)

# Sizes in this window are laid out at 100% and scaled by Windows, but text
# is measured at the screen's real scale, so measure and scale back.
$script:AboutScale = 1.0
try {
    $dc = [System.Drawing.Graphics]::FromHwnd([IntPtr]::Zero)
    $script:AboutScale = [Math]::Max(1.0, $dc.DpiX / 96.0)
    $dc.Dispose()
} catch { }

# A label that wraps to $w and is exactly as tall as its text.
function Add-AboutText($parent, [int]$x, [int]$y, [int]$w, [string]$text, $fnt = $font, $color = $C.Text) {
    $flags = [System.Windows.Forms.TextFormatFlags]"WordBreak, NoPrefix, TextBoxControl"
    $sz = [System.Windows.Forms.TextRenderer]::MeasureText($text, $fnt, (New-Object System.Drawing.Size ([int]($w * $script:AboutScale)), 0), $flags)
    $h = [int][Math]::Ceiling($sz.Height / $script:AboutScale) + 2
    $l = Add-Label $parent $x $y $w $h $text $fnt $color
    $l.AutoEllipsis = $false
    $l.UseMnemonic = $false
    return $l
}

# Bulleted lines; returns the y under the last one.
function Add-AboutList($parent, [int]$y, [int]$w, [string[]]$lines) {
    foreach ($line in $lines) {
        [void](Add-Label $parent 16 $y 14 18 ([string][char]0x2022) $font $Green)
        $l = Add-AboutText $parent 30 $y ($w - 46) $line
        $y = $l.Bottom + 6
    }
    return $y
}

function Add-AboutPage($page) {
    $script:AboutUi = @{}
    $y = $PageTop

    # Who we are, and which version this is.
    $id = Add-Card $page $M $y $CW 100
    $pic = Add-Control $id "PictureBox" 16 16 48 48
    $pic.BackColor = [System.Drawing.Color]::Transparent
    $pic.Image = New-ShieldBitmap 48 $Green $White "tick"
    [void](Add-Label $id 76 12 ($CW - 92) 30 "FierSec Genesis" $fontTitle $C.Text)
    $script:AboutUi.Version = Add-Label $id 78 42 ($CW - 94) 18 "Version -" $fontSmall $C.Muted
    $tag = Add-AboutText $id 16 76 ($CW - 32) "Safety for your Windows PC in one app: ad, tracker, malware and phishing blocking, encrypted DNS, a VPN for public Wi-Fi, Microsoft Defender controls and a firewall that watches your apps."
    $ly = $tag.Bottom + 10
    $lx = 16
    foreach ($l in @(
        @("FierSec on GitHub", $AboutRepoUrl),
        @("What's new", "$AboutRepoUrl/releases"),
        @("Report a problem", "$AboutRepoUrl/issues"))) {
        $lnk = Add-Link $id $lx $ly 10 20 $l[0]
        $lnk.AutoSize = $true
        $lnk.Tag = $l[1]
        $lnk.Add_LinkClicked({ param($s, $e) Start-Process ([string]$s.Tag) })
        $lx += [int][Math]::Ceiling($lnk.PreferredWidth / $script:AboutScale) + 14
    }
    $id.Height = $ly + 20 + 14
    $y = $id.Bottom + 12

    # What it does.
    $feat = Add-Card $page $M $y $CW 100
    [void](Add-Label $feat 16 12 ($CW - 32) 22 "What FierSec does" $fontHead $C.Text)
    $feat.Height = (Add-AboutList $feat 40 $CW $AboutFeatures) + 8
    $y = $feat.Bottom + 12

    # What it is and isn't.
    $know = Add-Card $page $M $y $CW 100
    [void](Add-Label $know 16 12 ($CW - 32) 22 "Good to know" $fontHead $C.Text)
    $know.Height = (Add-AboutList $know 40 $CW $AboutPromises) + 8
    $y = $know.Bottom + 12

    # Credits.
    $cred = Add-Card $page $M $y $CW 100
    [void](Add-Label $cred 16 12 ($CW - 32) 22 "Built on open source" $fontHead $C.Text)
    $cy = 40
    foreach ($cr in $AboutCredits) {
        $name = Add-Link $cred 16 $cy ($CW - 140) 20 $cr[0]
        $name.Tag = $cr[1]
        $name.Add_LinkClicked({ param($s, $e) Start-Process ([string]$s.Tag) })
        if ($cr[2]) {
            $lic = Add-Label $cred ($CW - 136) ($cy + 1) 120 18 $cr[2] $fontSmall $C.Muted
            $lic.TextAlign = "TopRight"
        }
        $what = Add-AboutText $cred 16 ($cy + 20) ($CW - 32) $cr[3] $fontSmall $C.Muted
        $cy = $what.Bottom + 8
    }
    $cred.Height = $cy + 6
    $y = $cred.Bottom + 10

    [void](Add-AboutText $page ($M + 2) $y ($CW - 4) "Microsoft Defender, Windows Firewall and Windows Sandbox are part of Windows. FierSec isn't affiliated with any of these projects or companies." $fontSmall $C.Muted)
}

# Fills in the version, once the app can read it.
function Update-AboutPage {
    if (-not $script:AboutUi) { return }
    $v = Get-InstalledVersion
    $script:AboutUi.Version.Text = if ($v) { "Version $v" } else { "Version unknown (not installed with the setup program)" }
}
