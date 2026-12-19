<#
.SYNOPSIS
  NordVPN support: FierSec spots when the NordVPN app is connected and works
  alongside it. Dot-sourced by FierSec.ps1, which calls Add-NordPage while
  it builds the window, Get-NordState on every status check and
  Update-NordPage from Update-Ui.

  How the two work together:
  - While Nord is connected, FierSec's own VPN stays off (vpn-auto.ps1 skips
    auto-connect and turns the FierSec tunnel off), so the two tunnels and
    kill switches don't fight. Nord's kill switch covers you instead.
  - Nord's app gives its tunnel adapter Nord's own DNS, which skips the ad
    blocker. The watchdog points every adapter, Nord's included, back at
    127.0.0.1 within a couple of minutes; "Fix now" does it at once
    (fiersec-admin.ps1 nord-dns). This page shows whether it worked and how
    to make it stick in Nord's own settings.
  - Time on Nord shows in the weekly report.
#>

$NordExe = Join-Path $env:ProgramFiles "NordVPN\NordVPN.exe"
$NordDownload = "https://nordvpn.com/download/windows/"

# NordLynx (Nord's WireGuard) and OpenVPN (TAP-NordVPN) adapters. The same
# rule is in vpn-auto.ps1, fiersec-admin.ps1 and the watchdog's callers.
function Test-NordAdapter($nic) {
    return "$($nic.Name) $($nic.InterfaceDescription)" -match "NordLynx|NordVPN"
}

# $nics: the adapters that are up (Refresh-All reads them once for this and
# Test-DnsRouted). Returns installed / connected / protocol / DNS.
function Get-NordState($nics) {
    $r = @{ Installed = $false; Connected = $false; Protocol = ""; Adapter = ""; Dns = @(); DnsOk = $true }
    $r.Installed = [bool](Get-Service -Name "nordvpn-service" -ErrorAction SilentlyContinue) -or (Test-Path $NordExe)
    foreach ($nic in @($nics)) {
        if (-not (Test-NordAdapter $nic)) { continue }
        $r.Installed = $true
        $r.Connected = $true
        $r.Adapter = $nic.Name
        $r.Protocol = if ("$($nic.Name) $($nic.InterfaceDescription)" -match "NordLynx") { "NordLynx" } else { "OpenVPN" }
        try { $r.Dns = @((Get-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ErrorAction Stop).ServerAddresses | Where-Object { $_ }) } catch { }
        # No DNS of its own on the tunnel means Windows uses the others, which are FierSec's.
        if ($r.Dns.Count -and $r.Dns -notcontains "127.0.0.1") { $r.DnsOk = $false }
        break
    }
    return $r
}

function Open-Nord {
    if (Test-Path $NordExe) { Start-Process $NordExe } else { Start-Process $NordDownload }
}

function Do-NordFix {
    $code = Invoke-Admin "nord-dns"
    $msg = switch ($code) {
        0  { $null }
        -1 { $null }
        6  { "NordVPN isn't connected right now. Connect it, then try again." }
        7  { "The blocking service isn't running, so FierSec left Nord's DNS alone. Start blocking on the Overview page first." }
        default { "Couldn't change Nord's DNS. Try again in a minute; the watchdog also does this by itself." }
    }
    if ($msg) { [System.Windows.Forms.MessageBox]::Show($msg, $AppName, "OK", "Warning") | Out-Null }
    Refresh-All
}

function Add-NordPage($page) {
    $script:NordUi = @{}
    $y = $PageTop

    # Is Nord there and connected?
    $st = Add-Card $page $M $y $CW 76
    $script:NordUi.Dot = Add-Dot $st 16 21
    $script:NordUi.Title = Add-Label $st 34 14 ($CW - 180) 24 "Checking..." $fontHead $C.Text
    $script:NordUi.Info = Add-Label $st 34 40 ($CW - 180) 20 "" $fontSmall $C.Muted
    $script:NordUi.Open = Add-Button $st ($CW - 132) 21 116 34 "Open NordVPN"
    $script:NordUi.Open.Add_Click({ Open-Nord })
    $y = $st.Bottom + 12

    # Ad blocking through Nord.
    $dns = Add-Card $page $M $y $CW 100
    $script:NordUi.DnsDot = Add-Dot $dns 16 21
    $script:NordUi.DnsTitle = Add-Label $dns 34 14 ($CW - 180) 24 "Ad blocking with Nord" $fontHead $C.Text
    $script:NordUi.DnsInfo = Add-Label $dns 34 40 ($CW - 180) 20 "" $fontSmall $C.Muted
    $script:NordUi.Fix = Add-Button $dns ($CW - 132) 21 116 34 "Fix now" $true
    $script:NordUi.Fix.Add_Click({ Do-NordFix })
    [void](Add-Label $dns 16 72 ($CW - 32) 20 "Keep ads blocked while Nord is on" $font $C.Text)
    $steps = @(
        "Click Fix now. FierSec points Nord's connection at your blocker. It also does this by itself, within 2 minutes, every time Nord connects.",
        "To make it stick, open NordVPN's Settings, turn on Custom DNS and add 127.0.0.1. If Nord won't take that address, skip this step.",
        "If you use Nord's Threat Protection Lite, turn it off. It swaps in Nord's own DNS, which skips FierSec's blocklists. Full Threat Protection is fine to keep."
    )
    $sy = 96
    $n = 1
    foreach ($s in $steps) {
        [void](Add-Label $dns 16 $sy 16 18 "$n." $font $Green)
        $l = Add-AboutText $dns 34 $sy ($CW - 50) $s $fontSmall $C.Muted
        $sy = $l.Bottom + 6
        $n++
    }
    $copy = Add-Button $dns 16 ($sy + 2) 150 30 "Copy 127.0.0.1"
    $copy.Add_Click({ try { [System.Windows.Forms.Clipboard]::SetText("127.0.0.1"); Notify "Copied 127.0.0.1. Paste it into NordVPN's Custom DNS." "Info" } catch { } })
    $dns.Height = $copy.Bottom + 14
    $y = $dns.Bottom + 12

    # What changes while Nord is connected.
    $how = Add-Card $page $M $y $CW 100
    [void](Add-Label $how 16 12 ($CW - 32) 22 "How FierSec works with Nord" $fontHead $C.Text)
    $how.Height = (Add-AboutList $how 40 $CW @(
        "While Nord is connected, FierSec's own VPN stays off and auto-connect waits, so the two don't fight. Nord's kill switch protects you instead of FierSec's.",
        "Ad, tracker and dangerous-site blocking, Microsoft Defender, the firewall and Attack Mode keep working as usual.",
        "FierSec only reads which network adapters are connected. It never signs in to Nord or reads your Nord account.",
        "Time on Nord shows up in your weekly report."
    )) + 8
    $y = $how.Bottom + 10

    [void](Add-AboutText $page ($M + 2) $y ($CW - 4) "NordVPN is a product of Nord Security. FierSec isn't affiliated with it." $fontSmall $C.Muted)
}

function Update-NordPage {
    if (-not $script:NordUi) { return }
    $n = $script:State.nordInfo
    if (-not $n) { return }
    $ui = $script:NordUi
    if ($n.Connected) {
        $ui.Title.Text = "Protected by NordVPN"
        $ui.Info.Text = "Connected with $($n.Protocol). FierSec's VPN is on standby."
        $ui.Dot.Tag = $Green
        $ui.Open.Text = "Open NordVPN"
    } elseif ($n.Installed) {
        $ui.Title.Text = "NordVPN isn't connected"
        $ui.Info.Text = "FierSec's own VPN works as usual until you connect Nord."
        $ui.Dot.Tag = $Grey
        $ui.Open.Text = "Open NordVPN"
    } else {
        $ui.Title.Text = "NordVPN isn't installed"
        $ui.Info.Text = "Install the NordVPN app and FierSec spots it by itself."
        $ui.Dot.Tag = $Grey
        $ui.Open.Text = "Get NordVPN"
    }
    $ui.Dot.Invalidate()

    $blocking = $script:State.agh -eq "ok" -and $script:State.protection
    if (-not $n.Connected) {
        $ui.DnsInfo.Text = "Connect Nord to check."
        $ui.DnsDot.Tag = $Grey
        $ui.Fix.Enabled = $false
    } elseif (-not $blocking) {
        $ui.DnsInfo.Text = "Blocking is off in FierSec right now."
        $ui.DnsDot.Tag = $Grey
        $ui.Fix.Enabled = $false
    } elseif ($n.DnsOk) {
        $ui.DnsInfo.Text = "Working: Nord's connection uses your blocker."
        $ui.DnsDot.Tag = $Green
        $ui.Fix.Enabled = $false
    } else {
        $ui.DnsInfo.Text = "Nord is using its own DNS, so ads get through."
        $ui.DnsDot.Tag = $Amber
        $ui.Fix.Enabled = $true
    }
    $ui.DnsDot.Invalidate()
}

# Weekly report: how long Nord was connected (counted in report.ps1's
# Update-ReportTime as "nord"). Left out for weeks Nord wasn't used.
# Called once report.ps1 is loaded.
function Register-NordReport {
    Register-ReportSection {
        param($from, $to)
        $d = Get-ReportData
        $h0 = Get-ReportHour $from; $h1 = Get-ReportHour $to
        $seen = 0.0; $nord = 0.0
        foreach ($k in $d.hours.Keys) {
            $h = [long]$k
            if ($h -lt $h0 -or $h -gt $h1) { continue }
            if ($d.hours[$k].seen) { $seen += [double]$d.hours[$k].seen }
            if ($d.hours[$k].nord) { $nord += [double]$d.hours[$k].nord }
        }
        if ($nord -lt 60) { return $null }
        $connects = @($d.events | Where-Object { $_.kind -eq "nord-connect" -and [datetime]$_.at -ge $from -and [datetime]$_.at -le $to }).Count
        $share = if ($seen -gt 0) { "  ({0:0}% of the time)" -f (100.0 * $nord / $seen) } else { "" }
        return @{ Title = "NordVPN"; Rows = @(
            (New-ReportRow "Connected for" "$(Format-Duration $nord)$share" "good"),
            (New-ReportRow "Times connected" $connects)
        ); Note = "" }
    }
}
