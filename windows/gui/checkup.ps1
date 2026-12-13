<#
.SYNOPSIS
  FierSec security checkup: looks at how safely Windows is set up and gives
  one score from 0 to 100.

  Dot-source it, then call Get-SecurityCheckup. It has no window code, so
  other parts of FierSec (a weekly report, for example) can reuse it.
  Everything here runs as your normal user and only reads settings. Fixes
  that need Administrator rights are in checkup-fix.ps1.

  Each check is an object with:
    Id, Title, Group  what it is
    Status            pass | warn | fail | na (na = doesn't apply, not scored)
    Detail            one line, in plain words
    Weight            how much it counts towards the score
    Fix               $null, or @{ Kind; Label; Arg; Confirm; Restart }
                        Kind admin  = run checkup-fix.ps1 -Fix <Arg> (UAC prompt)
                        Kind user   = change a setting for this user, no prompt
                        Kind open   = open a Windows settings page (Arg = URI)
                        Kind action = ask the app to do it (Arg = action name)
#>

# Last day of security updates for each Windows release, Home and Pro.
# Enterprise and Education get 12 months more. Source:
# https://learn.microsoft.com/lifecycle/products/windows-11-home-and-pro
$CheckupWindowsEnd = [ordered]@{
    "19045" = @{ Name = "Windows 10 22H2"; End = "2025-10-14"; EsuEnd = "2026-10-13" }
    "22000" = @{ Name = "Windows 11 21H2"; End = "2023-10-10" }
    "22621" = @{ Name = "Windows 11 22H2"; End = "2024-10-08" }
    "22631" = @{ Name = "Windows 11 23H2"; End = "2025-11-11" }
    "26100" = @{ Name = "Windows 11 24H2"; End = "2026-10-13" }
    "26200" = @{ Name = "Windows 11 25H2"; End = "2027-10-12" }
}

function Get-CheckupReg([string]$path, [string]$name) {
    try { return Get-ItemPropertyValue -Path $path -Name $name -ErrorAction Stop } catch { return $null }
}

function New-CheckupItem([string]$id, [string]$group, [string]$title, [int]$weight) {
    return [pscustomobject]@{ Id = $id; Group = $group; Title = $title; Status = "na"; Detail = ""; Weight = $weight; Fix = $null }
}

function New-CheckupFix([string]$kind, [string]$arg, [string]$label = "Fix", [string]$confirm = "", [bool]$restart = $false) {
    return @{ Kind = $kind; Arg = $arg; Label = $label; Confirm = $confirm; Restart = $restart }
}

# ---------- Windows itself ----------
function Test-CheckupWindowsVersion {
    $chk = New-CheckupItem "winver" "Windows" "Windows version gets security updates" 15
    $cv = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    $build = [int](Get-CheckupReg $cv "CurrentBuildNumber")
    $edition = [string](Get-CheckupReg $cv "EditionID")
    if ($edition -match "EnterpriseS") {
        $chk.Status = "na"; $chk.Detail = "LTSC editions follow their own, longer support dates."
        return $chk
    }
    $known = $null
    if ($CheckupWindowsEnd.Contains("$build")) { $known = $CheckupWindowsEnd["$build"] }
    if (-not $known) {
        $newest = [int](@($CheckupWindowsEnd.Keys)[-1])
        if ($build -gt $newest) { $chk.Status = "pass"; $chk.Detail = "Windows build $build is newer than this list, so it's still supported." }
        else { $chk.Status = "fail"; $chk.Detail = "Windows build $build no longer gets security updates. Update Windows." }
        $chk.Fix = New-CheckupFix "open" "ms-settings:windowsupdate" "Open"
        return $chk
    }
    $end = [datetime]$known.End
    if ($edition -match "Enterprise|Education") { $end = $end.AddYears(1) }
    $left = ($end - (Get-Date)).TotalDays
    if ($build -lt 22000) {
        # Windows 10: only safe while enrolled in Extended Security Updates.
        $esu = [datetime]$known.EsuEnd
        if ((Get-Date) -lt $esu) {
            $chk.Status = "warn"; $chk.Detail = "Windows 10 only gets updates through Extended Security Updates, until $($esu.ToString('d MMM yyyy')). Plan to move to Windows 11."
        } else {
            $chk.Status = "fail"; $chk.Detail = "Windows 10 stopped getting security updates. Upgrade to Windows 11 if this PC can run it."
        }
        $chk.Fix = New-CheckupFix "open" "ms-settings:windowsupdate" "Open"
    } elseif ($left -lt 0) {
        $chk.Status = "fail"; $chk.Detail = "$($known.Name) stopped getting security updates on $($end.ToString('d MMM yyyy')). Install the newest Windows 11 version from Windows Update."
        $chk.Fix = New-CheckupFix "open" "ms-settings:windowsupdate" "Open"
    } elseif ($left -lt 60) {
        $chk.Status = "warn"; $chk.Detail = "$($known.Name) stops getting updates on $($end.ToString('d MMM yyyy')). Install the newer version soon."
        $chk.Fix = New-CheckupFix "open" "ms-settings:windowsupdate" "Open"
    } else {
        $chk.Status = "pass"; $chk.Detail = "$($known.Name) gets updates until $($end.ToString('d MMM yyyy'))."
    }
    return $chk
}

function Get-CheckupLastPatch {
    $last = $null
    # Windows Update history, leaving out Defender definitions, which come daily.
    try {
        $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
        $n = $searcher.GetTotalHistoryCount()
        if ($n -gt 0) {
            foreach ($h in $searcher.QueryHistory(0, [Math]::Min($n, 100))) {
                if ($h.Operation -ne 1 -or $h.ResultCode -notin 2, 3) { continue }
                if ($h.Title -match "Security Intelligence|Definition Update|Defender|KB2267602|Malicious Software Removal") { continue }
                $d = ([datetime]$h.Date).ToLocalTime()
                if (-not $last -or $d -gt $last) { $last = $d }
            }
        }
    } catch { }
    try {
        foreach ($hf in Get-HotFix -ErrorAction Stop) {
            if ($hf.InstalledOn -and (-not $last -or $hf.InstalledOn -gt $last)) { $last = [datetime]$hf.InstalledOn }
        }
    } catch { }
    return $last
}

function Test-CheckupWindowsUpdate {
    $chk = New-CheckupItem "updates" "Windows" "Windows updates are installed" 15
    $chk.Fix = New-CheckupFix "open" "ms-settings:windowsupdate" "Open"
    $last = Get-CheckupLastPatch
    $pausedUntil = Get-CheckupReg "HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings" "PauseUpdatesExpiryTime"
    $paused = $false
    if ($pausedUntil) { try { $paused = ([datetime]$pausedUntil) -gt (Get-Date) } catch { } }
    $reboot = Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"

    if (-not $last) {
        $chk.Status = "warn"; $chk.Detail = "Couldn't tell when updates were last installed. Check Windows Update."
    } else {
        $days = [int]((Get-Date) - $last).TotalDays
        $when = if ($days -le 1) { "in the last day" } else { "$days days ago" }
        if ($days -le 40) { $chk.Status = "pass"; $chk.Detail = "Last update installed $when." }
        elseif ($days -le 70) { $chk.Status = "warn"; $chk.Detail = "Last update installed $when. Windows may be behind." }
        else { $chk.Status = "fail"; $chk.Detail = "Last update installed $when. This PC is missing security fixes." }
    }
    if ($paused) {
        if ($chk.Status -eq "pass") { $chk.Status = "warn" }
        $chk.Detail += " Updates are paused."
    }
    if ($reboot) {
        if ($chk.Status -eq "pass") { $chk.Status = "warn" }
        $chk.Detail += " Restart to finish installing updates."
    }
    if ($chk.Status -eq "pass") { $chk.Fix = $null }
    return $chk
}

function Test-CheckupSecureBoot {
    $chk = New-CheckupItem "secureboot" "Windows" "Secure Boot is on" 4
    $v = Get-CheckupReg "HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State" "UEFISecureBootEnabled"
    if ($null -eq $v) { $chk.Status = "na"; $chk.Detail = "This PC starts in legacy BIOS mode, so Secure Boot isn't available." }
    elseif ($v -eq 1) { $chk.Status = "pass"; $chk.Detail = "Only trusted software can load while the PC starts." }
    else { $chk.Status = "warn"; $chk.Detail = "Turn it on in your PC's firmware (UEFI) settings. Look up your PC maker's steps." }
    return $chk
}

function Test-CheckupMemoryIntegrity {
    $chk = New-CheckupItem "hvci" "Windows" "Memory integrity is on" 4
    $v = Get-CheckupReg "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" "Enabled"
    if ($v -eq 1) { $chk.Status = "pass"; $chk.Detail = "Stops malicious drivers from taking over Windows." }
    else {
        $chk.Status = "warn"; $chk.Detail = "Stops malicious drivers. Windows checks your drivers before turning it on."
        $chk.Fix = New-CheckupFix "open" "windowsdefender://coreisolation" "Open"
    }
    return $chk
}

# ---------- Protection ----------
function Test-CheckupFirewall {
    $chk = New-CheckupItem "firewall" "Protection" "Windows Firewall is on" 15
    $off = @()
    try {
        foreach ($p in Get-NetFirewallProfile -ErrorAction Stop) { if ("$($p.Enabled)" -eq "False") { $off += $p.Name } }
    } catch {
        # Fallback: the same settings in the registry, which any user can read.
        $base = "HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
        foreach ($p in @(@{ k = "DomainProfile"; n = "Domain" }, @{ k = "StandardProfile"; n = "Private" }, @{ k = "PublicProfile"; n = "Public" })) {
            $pol = Get-CheckupReg "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$($p.k)" "EnableFirewall"
            $v = if ($null -ne $pol) { $pol } else { Get-CheckupReg "$base\$($p.k)" "EnableFirewall" }
            if ($v -eq 0) { $off += $p.n }
        }
    }
    $svc = Get-Service -Name "MpsSvc" -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -ne "Running") { $off = @("all (the firewall service is stopped)") }
    if ($off.Count -eq 0) { $chk.Status = "pass"; $chk.Detail = "On for public, private and work networks." }
    else {
        $chk.Status = "fail"; $chk.Detail = "Off for: $($off -join ', ') networks. Other devices can reach this PC."
        $chk.Fix = New-CheckupFix "admin" "firewall"
    }
    return $chk
}

function Test-CheckupDefender {
    $items = @()
    $rtp = New-CheckupItem "defender" "Protection" "Microsoft Defender real-time protection is on" 20
    $sigs = New-CheckupItem "defender-defs" "Protection" "Virus definitions are up to date" 6
    $tamper = New-CheckupItem "tamper" "Protection" "Tamper Protection is on" 5
    $pua = New-CheckupItem "pua" "Protection" "Potentially unwanted apps are blocked" 3
    $net = New-CheckupItem "netprot" "Protection" "Dangerous sites are blocked in all apps" 3
    $items = @($rtp, $sigs, $tamper, $pua, $net)
    try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch { $mp = $null }
    if (-not $mp -or -not ($mp.AMServiceEnabled -and $mp.AntivirusEnabled)) {
        # Another antivirus is in charge (or Windows didn't say). Don't score Defender.
        $rtp.Detail = if ($mp) { "Defender is off, so another antivirus should be protecting this PC." } else { "Windows didn't report Defender's status." }
        if (-not $mp) { $rtp.Status = "warn"; $rtp.Fix = New-CheckupFix "open" "windowsdefender:" "Open" }
        foreach ($i in $sigs, $tamper, $pua, $net) { $i.Detail = "Only applies while Defender is the antivirus." }
        return $items
    }
    if ($mp.RealTimeProtectionEnabled) { $rtp.Status = "pass"; $rtp.Detail = "Files are checked as you open and download them." }
    else { $rtp.Status = "fail"; $rtp.Detail = "Files aren't being checked for viruses."; $rtp.Fix = New-CheckupFix "admin" "defender-rtp" "Turn on" }

    $age = ((Get-Date) - [datetime]$mp.AntivirusSignatureLastUpdated).TotalDays
    $ageText = if ($age -lt 1) { "today" } else { "$([int][Math]::Floor($age)) days ago" }
    if ($age -le 3) { $sigs.Status = "pass" } elseif ($age -le 7) { $sigs.Status = "warn" } else { $sigs.Status = "fail" }
    $sigs.Detail = "Last updated $ageText."
    if ($sigs.Status -ne "pass") { $sigs.Fix = New-CheckupFix "action" "defender-update" "Update" }

    if ($mp.IsTamperProtected) { $tamper.Status = "pass"; $tamper.Detail = "Malware can't quietly switch Defender off." }
    else { $tamper.Status = "fail"; $tamper.Detail = "Malware could switch Defender off. Only you can turn this on, in Windows Security."; $tamper.Fix = New-CheckupFix "open" "windowsdefender://threatsettings" "Open" }

    try { $pref = Get-MpPreference -ErrorAction Stop } catch { $pref = $null }
    if ($pref) {
        if ($pref.PUAProtection -eq 1) { $pua.Status = "pass"; $pua.Detail = "Adware, bundled toolbars and fake cleaners are blocked." }
        else { $pua.Status = "warn"; $pua.Detail = "Adware, bundled toolbars and fake cleaners can install."; $pua.Fix = New-CheckupFix "admin" "pua" "Turn on" }
        if ($pref.EnableNetworkProtection -eq 1) { $net.Status = "pass"; $net.Detail = "Defender blocks known scam and malware sites in every app." }
        else { $net.Status = "warn"; $net.Detail = "Defender only blocks bad sites in Edge."; $net.Fix = New-CheckupFix "admin" "netprot" "Turn on" }
    }
    return $items
}

function Test-CheckupSmartScreen {
    $chk = New-CheckupItem "smartscreen" "Protection" "SmartScreen checks apps and files" 8
    $policy = Get-CheckupReg "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" "EnableSmartScreen"
    $explorer = Get-CheckupReg "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer" "SmartScreenEnabled"
    $store = Get-CheckupReg "HKCU:\Software\Microsoft\Windows\CurrentVersion\AppHost" "EnableWebContentEvaluation"
    if ($policy -eq 0) {
        $chk.Status = "fail"; $chk.Detail = "Turned off by a policy on this PC. Ask whoever manages it, or remove the policy."
    } elseif ("$explorer" -eq "Off") {
        $chk.Status = "fail"; $chk.Detail = "Unknown downloaded apps run without a warning."
        $chk.Fix = New-CheckupFix "admin" "smartscreen"
    } elseif ($store -eq 0) {
        $chk.Status = "warn"; $chk.Detail = "On for downloads, but off for web content in Store apps."
        $chk.Fix = New-CheckupFix "user" "smartscreen-apps"
    } else {
        $chk.Status = "pass"; $chk.Detail = "Windows warns before running unknown or unsafe downloads."
    }
    return $chk
}

function Test-CheckupBitLocker {
    $chk = New-CheckupItem "bitlocker" "Protection" "The system drive is encrypted" 8
    $drive = $env:SystemDrive
    $isHomeEdition = [string](Get-CheckupReg "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" "EditionID") -match "Core"
    $page = if ($isHomeEdition) { "ms-settings:deviceencryption" } else { "control.exe /name Microsoft.BitLockerDriveEncryption" }
    $v = $null
    try { $v = (New-Object -ComObject Shell.Application).NameSpace("$drive\").Self.ExtendedProperty("System.Volume.BitLockerProtection") } catch { }
    switch ([string]$v) {
        { $_ -in "1", "6" } { $chk.Status = "pass"; $chk.Detail = "If this PC is lost or stolen, its files can't be read." }
        "3" { $chk.Status = "pass"; $chk.Detail = "Encrypting now. It keeps going in the background." }
        "5" { $chk.Status = "warn"; $chk.Detail = "Encryption is paused (suspended), often after an update."; $chk.Fix = New-CheckupFix "admin" "bitlocker-resume" "Resume" }
        "8" { $chk.Status = "warn"; $chk.Detail = "Encryption is waiting to finish. Sign in with a Microsoft account or turn it on in Settings."; $chk.Fix = New-CheckupFix "open" $page "Open" }
        { $_ -in "2", "4" } {
            $chk.Status = "fail"; $chk.Detail = "Anyone with this PC (or its drive) can read your files. Save the recovery key somewhere safe when you turn it on."
            $chk.Fix = New-CheckupFix "open" $page "Open"
        }
        default { $chk.Status = "na"; $chk.Detail = "Drive encryption isn't available on this PC or edition of Windows." }
    }
    return $chk
}

# ---------- Risky settings ----------
function Test-CheckupUac {
    $chk = New-CheckupItem "uac" "Settings" "User Account Control asks before changes" 10
    $k = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    $lua = Get-CheckupReg $k "EnableLUA"
    $consent = Get-CheckupReg $k "ConsentPromptBehaviorAdmin"
    $secure = Get-CheckupReg $k "PromptOnSecureDesktop"
    if ($lua -eq 0) {
        $chk.Status = "fail"; $chk.Detail = "UAC is off, so every app runs with full control of Windows."
        $chk.Fix = New-CheckupFix "admin" "uac" "Fix" "" $true
    } elseif ($consent -eq 0) {
        $chk.Status = "fail"; $chk.Detail = "Set to never notify, so apps get Administrator rights without asking."
        $chk.Fix = New-CheckupFix "admin" "uac"
    } elseif ($secure -eq 0) {
        $chk.Status = "warn"; $chk.Detail = "Prompts don't dim the screen, so other apps could click them."
        $chk.Fix = New-CheckupFix "admin" "uac"
    } else {
        $chk.Status = "pass"; $chk.Detail = "Apps must ask before making changes to Windows."
    }
    return $chk
}

function Test-CheckupRdp {
    $chk = New-CheckupItem "rdp" "Settings" "Remote Desktop is off" 6
    $deny = Get-CheckupReg "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" "fDenyTSConnections"
    $nla = Get-CheckupReg "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" "UserAuthentication"
    if ($null -eq $deny -or $deny -eq 1) { $chk.Status = "pass"; $chk.Detail = "Nobody can sign in to this PC over the network." }
    else {
        $chk.Status = if ($nla -eq 0) { "fail" } else { "warn" }
        $chk.Detail = "Others on the network can try to sign in to this PC." + $(if ($nla -eq 0) { " It doesn't even need a password check first." } else { "" })
        $chk.Fix = New-CheckupFix "admin" "rdp-off" "Turn off" "Turn off Remote Desktop?`n`nIf you connect to this PC from another computer, that will stop working until you turn it back on in Settings > System > Remote Desktop."
    }
    return $chk
}

function Test-CheckupSmb1 {
    $chk = New-CheckupItem "smb1" "Settings" "Old SMBv1 file sharing is off" 6
    $on = @()
    $client = Get-CheckupReg "HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10" "Start"
    if ($null -ne $client -and $client -ne 4) { $on += "client" }
    $server = Get-CheckupReg "HKLM:\SYSTEM\CurrentControlSet\Services\srv" "Start"
    $serverFlag = Get-CheckupReg "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" "SMB1"
    if ($null -ne $server -and $server -ne 4 -and $serverFlag -ne 0) { $on += "server" }
    if ($on.Count -eq 0) { $chk.Status = "pass"; $chk.Detail = "The protocol WannaCry spread through isn't installed." }
    else {
        $chk.Status = "fail"; $chk.Detail = "SMBv1 ($($on -join ' and ')) is on. WannaCry ransomware spread through it."
        $chk.Fix = New-CheckupFix "admin" "smb1-off" "Turn off" "Turn off SMBv1?`n`nVery old network drives and printers (from before about 2012) may stop working. Windows needs a restart to finish." $true
    }
    return $chk
}

function Test-CheckupGuest {
    $chk = New-CheckupItem "guest" "Settings" "The Guest account is off" 3
    try {
        $g = Get-CimInstance Win32_UserAccount -Filter "LocalAccount = True AND SID LIKE '%-501'" -ErrorAction Stop | Select-Object -First 1
        if (-not $g -or $g.Disabled) { $chk.Status = "pass"; $chk.Detail = "Nobody can use this PC without a password." }
        else { $chk.Status = "fail"; $chk.Detail = "Anyone can sign in as Guest without a password."; $chk.Fix = New-CheckupFix "admin" "guest-off" "Turn off" }
    } catch { $chk.Status = "na"; $chk.Detail = "Couldn't read the accounts on this PC." }
    return $chk
}

function Test-CheckupRemoteAssistance {
    $chk = New-CheckupItem "remoteassist" "Settings" "Remote Assistance invitations are off" 2
    $v = Get-CheckupReg "HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance" "fAllowToGetHelp"
    if ($v -eq 1) {
        $chk.Status = "warn"; $chk.Detail = "Lets someone you invite control this PC. Scammers ask people to do this."
        $chk.Fix = New-CheckupFix "admin" "remoteassist-off" "Turn off"
    } else { $chk.Status = "pass"; $chk.Detail = "Nobody can be invited to control this PC." }
    return $chk
}

function Test-CheckupFileExtensions {
    $chk = New-CheckupItem "fileext" "Settings" "File extensions are shown" 3
    $v = Get-CheckupReg "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "HideFileExt"
    if ($v -eq 0) { $chk.Status = "pass"; $chk.Detail = "You can tell 'invoice.pdf' apart from 'invoice.pdf.exe'." }
    else {
        $chk.Status = "warn"; $chk.Detail = "A program called 'invoice.pdf.exe' shows up as 'invoice.pdf'."
        $chk.Fix = New-CheckupFix "user" "show-ext" "Show"
    }
    return $chk
}

function Test-CheckupAutoplay {
    $chk = New-CheckupItem "autoplay" "Settings" "AutoPlay is off for USB drives and discs" 2
    $user = Get-CheckupReg "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers" "DisableAutoplay"
    $pol = Get-CheckupReg "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" "NoDriveTypeAutoRun"
    if ($user -eq 1 -or $pol -eq 255) { $chk.Status = "pass"; $chk.Detail = "Plugging in a drive doesn't start anything by itself." }
    else {
        $chk.Status = "warn"; $chk.Detail = "Plugging in a USB drive can pop up actions that run its files."
        $chk.Fix = New-CheckupFix "user" "autoplay-off" "Turn off"
    }
    return $chk
}

# ---------- Score ----------
function Get-CheckupScore($checks) {
    $total = 0.0; $got = 0.0
    foreach ($chk in $checks) {
        if ($chk.Status -eq "na") { continue }
        $total += $chk.Weight
        if ($chk.Status -eq "pass") { $got += $chk.Weight } elseif ($chk.Status -eq "warn") { $got += $chk.Weight / 2.0 }
    }
    if ($total -le 0) { return 0 }
    return [int][Math]::Round(100.0 * $got / $total)
}

function Get-CheckupGrade([int]$score) {
    if ($score -ge 90) { return "Excellent" }
    if ($score -ge 75) { return "Good" }
    if ($score -ge 50) { return "Needs work" }
    return "At risk"
}

# Runs every check. A check that breaks counts as "na" rather than stopping the rest.
function Get-SecurityCheckup {
    $checks = @()
    foreach ($t in "Test-CheckupWindowsVersion", "Test-CheckupWindowsUpdate", "Test-CheckupFirewall", "Test-CheckupDefender",
                   "Test-CheckupSmartScreen", "Test-CheckupBitLocker", "Test-CheckupUac", "Test-CheckupRdp", "Test-CheckupSmb1",
                   "Test-CheckupSecureBoot", "Test-CheckupMemoryIntegrity", "Test-CheckupGuest", "Test-CheckupRemoteAssistance",
                   "Test-CheckupFileExtensions", "Test-CheckupAutoplay") {
        try { $checks += @(& $t) } catch { }
    }
    $score = Get-CheckupScore $checks
    $order = @{ fail = 0; warn = 1; pass = 2; na = 3 }
    $sorted = @($checks | Sort-Object @{ Expression = { $order[$_.Status] } }, @{ Expression = { -$_.Weight } })
    return [pscustomobject]@{
        Score  = $score
        Grade  = Get-CheckupGrade $score
        Checks = $sorted
        Issues = @($sorted | Where-Object { $_.Status -in "fail", "warn" }).Count
        At     = Get-Date
    }
}

# Changes that only touch this user's own settings, so no UAC prompt.
function Invoke-CheckupUserFix([string]$id) {
    switch ($id) {
        "show-ext" {
            Set-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "HideFileExt" 0 -Type DWord
        }
        "autoplay-off" {
            $k = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers"
            if (-not (Test-Path $k)) { New-Item $k -Force | Out-Null }
            Set-ItemProperty $k "DisableAutoplay" 1 -Type DWord
        }
        "smartscreen-apps" {
            $k = "HKCU:\Software\Microsoft\Windows\CurrentVersion\AppHost"
            if (-not (Test-Path $k)) { New-Item $k -Force | Out-Null }
            Set-ItemProperty $k "EnableWebContentEvaluation" 1 -Type DWord
        }
        default { throw "Unknown fix: $id" }
    }
}
