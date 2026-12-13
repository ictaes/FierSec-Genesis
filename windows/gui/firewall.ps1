<#
.SYNOPSIS
  Per-app firewall and new-app alerts for the FierSec tray app.
  Dot-sourced by FierSec.ps1, which calls:
    Add-FirewallCard    to put the "Apps and firewall" card in the window
    Add-FirewallMenu    to add the tray menu item
    Start-FirewallMonitor / Stop-FirewallMonitor   at start and exit
    Update-Firewall     on every timer tick (cheap; the scan runs in the background)

  How it works:
  - A background runspace lists the TCP connections every few seconds
    (Get-NetTCPConnection works without Administrator rights), groups them
    by program, and checks each new program's digital signature.
  - Blocking adds Windows Firewall rules (group "FierSec Apps", one inbound
    and one outbound rule per program) through fiersec-admin.ps1, so each
    block or unblock shows a UAC prompt, like the other admin actions.
  - The first time a program FierSec hasn't seen goes online, a small
    pop-up asks Allow or Block. This is an alert, not a gate: the program
    is already connected by the time it shows. What you choose sticks.

  Your choices live in %APPDATA%\FierSec\apps.json. The firewall rules are
  the source of truth for what's blocked.
#>

$FwGroup      = "FierSec Apps"
$FwStoreFile  = Join-Path $env:APPDATA "FierSec\apps.json"
$FwScanSecs   = 5

# Programs Windows or FierSec can't work without. fiersec-admin.ps1 refuses
# these too; this copy only greys out the Block button.
$FwProtected = @("svchost.exe", "lsass.exe", "services.exe", "wininit.exe", "winlogon.exe", "csrss.exe", "smss.exe",
                 "msmpeng.exe", "nissrv.exe", "mpdefendercoreservice.exe", "adguardhome.exe", "wireguard.exe")

# Full program paths, even for elevated programs (Get-Process can't read
# those without Administrator rights).
try {
    Add-Type -Name FwNative -Namespace FierSec -MemberDefinition @"
[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)] static extern System.IntPtr OpenProcess(int access, bool inherit, int pid);
[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)] static extern bool QueryFullProcessImageName(System.IntPtr h, int flags, System.Text.StringBuilder name, ref int size);
[System.Runtime.InteropServices.DllImport("kernel32.dll")] static extern bool CloseHandle(System.IntPtr h);
public static string ImagePath(int pid) {
    System.IntPtr h = OpenProcess(0x1000, false, pid);   // PROCESS_QUERY_LIMITED_INFORMATION
    if (h == System.IntPtr.Zero) return null;
    try {
        var sb = new System.Text.StringBuilder(1024); int size = sb.Capacity;
        return QueryFullProcessImageName(h, 0, sb, ref size) ? sb.ToString() : null;
    } finally { CloseHandle(h); }
}
"@
} catch { }

# A pop-up that appears on top without taking the keyboard, so a key you
# were typing can't click Allow or Block by accident.
try {
    Add-Type -ReferencedAssemblies System.Windows.Forms, System.Drawing -TypeDefinition @"
namespace FierSec {
    public class QuietForm : System.Windows.Forms.Form {
        protected override bool ShowWithoutActivation { get { return true; } }
        protected override System.Windows.Forms.CreateParams CreateParams {
            get { var p = base.CreateParams; p.ExStyle |= 0x8; return p; }   // WS_EX_TOPMOST
        }
    }
}
"@
} catch { }

# ---------- Background scan (runs in its own runspace, never touches the UI) ----------
$FwScanScript = {
    param($shared)
    $info = @{}     # path -> @{ Name; Publisher; Signed }
    function Get-Info([string]$path) {
        if ($info.ContainsKey($path)) { return $info[$path] }
        $name = [IO.Path]::GetFileNameWithoutExtension($path)
        $publisher = ""; $signed = $false
        try {
            $v = [Diagnostics.FileVersionInfo]::GetVersionInfo($path)
            if ($v.FileDescription -and $v.FileDescription.Trim()) { $name = $v.FileDescription.Trim() }
        } catch { }
        try {
            $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
            if ($sig.Status -eq "Valid" -and $sig.SignerCertificate) {
                $signed = $true
                $publisher = $sig.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
            }
        } catch { }
        $info[$path] = @{ Name = $name; Publisher = $publisher; Signed = $signed }
        return $info[$path]
    }
    function Test-Local([string]$ip) {
        return $ip -match '^(127\.|0\.0\.0\.0$|::1$|::$|::ffff:127\.)' -or $ip -eq ""
    }

    $lastRules = [datetime]::MinValue
    while (-not $shared.Stop) {
        # Firewall rules and profiles: at start, after a change, then once a minute.
        if ($shared.RulesDirty -or ((Get-Date) - $lastRules).TotalSeconds -ge 60) {
            $shared.RulesDirty = $false
            $lastRules = Get-Date
            try {
                $blocked = @{}
                foreach ($r in Get-NetFirewallRule -Group $shared.Group -ErrorAction Stop) {
                    if ($r.Description -and $r.Action -eq "Block" -and $r.Enabled -eq "True") { $blocked[$r.Description.ToLowerInvariant()] = $true }
                }
                $shared.Blocked = $blocked
                $shared.RulesOk = $true
            } catch { $shared.RulesOk = $false }
            try {
                $off = @(Get-NetFirewallProfile -ErrorAction Stop | Where-Object { -not $_.Enabled } | ForEach-Object { $_.Name })
                $shared.ProfilesOff = $off
            } catch { $shared.ProfilesOff = $null }
        }

        try {
            $procs = @{}
            foreach ($p in Get-Process) { $procs[[int]$p.Id] = $p }
            $apps = @{}
            foreach ($conn in Get-NetTCPConnection -State Established, SynSent -ErrorAction SilentlyContinue) {
                $procId = [int]$conn.OwningProcess
                if ($procId -le 4 -or (Test-Local $conn.RemoteAddress)) { continue }
                $path = $null
                try { $path = [FierSec.FwNative]::ImagePath($procId) } catch { }
                if (-not $path -and $procs[$procId]) { try { $path = $procs[$procId].Path } catch { } }
                if ($path) {
                    $key = $path.ToLowerInvariant()
                } elseif ($procs[$procId]) {
                    $key = "name:" + $procs[$procId].ProcessName.ToLowerInvariant()
                } else { continue }
                if (-not $apps.ContainsKey($key)) {
                    $meta = if ($path) { Get-Info $path } else { @{ Name = $procs[$procId].ProcessName; Publisher = ""; Signed = $false } }
                    $apps[$key] = [pscustomobject]@{
                        Key = $key; Path = $path; Name = $meta.Name; Publisher = $meta.Publisher; Signed = $meta.Signed
                        Count = 0; Remotes = New-Object System.Collections.Generic.List[string]; Pids = @{}
                    }
                }
                $a = $apps[$key]
                $a.Count++
                $a.Pids[$procId] = $true
                $remote = if ($conn.RemoteAddress -match ':') { "[$($conn.RemoteAddress)]:$($conn.RemotePort)" } else { "$($conn.RemoteAddress):$($conn.RemotePort)" }
                if ($a.Remotes.Count -lt 5 -and -not $a.Remotes.Contains($remote)) { $a.Remotes.Add($remote) }
            }
            $shared.Apps = @($apps.Values)
            $shared.Error = $null
            $shared.At = Get-Date
        } catch {
            $shared.Error = $_.Exception.Message
        }
        for ($i = 0; $i -lt $shared.Interval * 10 -and -not $shared.Stop; $i++) { Start-Sleep -Milliseconds 100 }
    }
}

$script:Fw = [hashtable]::Synchronized(@{
    Stop = $false; Interval = $FwScanSecs; Group = $FwGroup; RulesDirty = $true
    Apps = $null; At = $null; Error = $null; Blocked = @{}; RulesOk = $false; ProfilesOff = $null
})
$script:FwPs = $null
$script:FwSeenAt = $null
$script:FwOnline = @()          # latest scan, for the window
$script:FwAlerts = New-Object System.Collections.Queue
$script:FwPopup = $null
$script:FwWindow = $null
$script:FwList = $null

function Start-FirewallMonitor {
    try {
        $rs = [runspacefactory]::CreateRunspace()
        $rs.Open()
        $script:FwPs = [powershell]::Create()
        $script:FwPs.Runspace = $rs
        [void]$script:FwPs.AddScript($FwScanScript.ToString()).AddArgument($script:Fw)
        [void]$script:FwPs.BeginInvoke()
    } catch {
        $script:Fw.Error = $_.Exception.Message
    }
}

function Stop-FirewallMonitor {
    $script:Fw.Stop = $true
    if ($script:FwPs) {
        try { $script:FwPs.Stop(); $script:FwPs.Runspace.Close(); $script:FwPs.Dispose() } catch { }
    }
}

# ---------- Your choices (apps.json) ----------
function Read-FwStore {
    $store = [pscustomobject]@{ AlertsOn = $true; Apps = @{} }
    if (Test-Path $FwStoreFile) {
        try {
            $saved = Get-Content $FwStoreFile -Raw | ConvertFrom-Json
            if ($null -ne $saved.AlertsOn) { $store.AlertsOn = [bool]$saved.AlertsOn }
            foreach ($prop in $saved.Apps.PSObject.Properties) { $store.Apps[$prop.Name] = $prop.Value }
        } catch { }
        $store | Add-Member NoteProperty Fresh $false
    } else {
        $store | Add-Member NoteProperty Fresh $true   # first run: learn what's already online, quietly
    }
    return $store
}

function Save-FwStore {
    try {
        New-Item -ItemType Directory -Path (Split-Path $FwStoreFile) -Force | Out-Null
        [pscustomobject]@{ AlertsOn = $script:FwStore.AlertsOn; Apps = $script:FwStore.Apps } |
            ConvertTo-Json -Depth 4 | Set-Content $FwStoreFile
    } catch { }
}

$script:FwStore = Read-FwStore

function Test-FwProtected([string]$path) {
    if (-not $path) { return $true }
    return ([IO.Path]::GetFileName($path).ToLowerInvariant()) -in $FwProtected
}

function Test-FwBlocked([string]$path) {
    if (-not $path) { return $false }
    return [bool]$script:Fw.Blocked[$path.ToLowerInvariant()]
}

# What to call an app's state, in words.
function Get-FwStatus([string]$path) {
    if (Test-FwBlocked $path) { return "Blocked" }
    if (-not $path) { return "System" }
    $rec = $script:FwStore.Apps[$path.ToLowerInvariant()]
    if ($rec -and $rec.Decision -eq "allowed") { return "Allowed" }
    if ($rec -and $rec.Decision -eq "new") { return "New" }
    return "Known"
}

function Set-FwDecision([string]$path, [string]$decision, $app = $null) {
    $key = $path.ToLowerInvariant()
    $rec = $script:FwStore.Apps[$key]
    if (-not $rec) {
        $rec = [pscustomobject]@{ Path = $path; Name = ""; Publisher = ""; FirstSeen = (Get-Date).ToString("o"); Decision = $decision }
        $script:FwStore.Apps[$key] = $rec
    }
    $rec.Decision = $decision
    if ($app) { $rec.Name = $app.Name; $rec.Publisher = $app.Publisher }
    Save-FwStore
}

# ---------- Block and allow (UAC prompt each time) ----------
function Block-FwApp([string]$path, [string]$name) {
    if (Test-FwProtected $path) {
        [void][System.Windows.Forms.MessageBox]::Show("$name is part of Windows or FierSec, so FierSec won't block it. Blocking it could cut off your internet or your protection.", $AppName, "OK", "Information")
        return $false
    }
    $leaf = [IO.Path]::GetFileName($path).ToLowerInvariant()
    if ($leaf -in "powershell.exe", "pwsh.exe") {
        $r = [System.Windows.Forms.MessageBox]::Show("Block PowerShell from the internet?`n`nThis is a good hardening step, but FierSec uses PowerShell to check for its own updates, so you'd need to update by downloading the installer yourself.", $AppName, "YesNo", "Warning")
        if ($r -ne "Yes") { return $false }
    }
    $code = Invoke-Admin "app-block" "" @("-Program", "`"$path`"")
    if ($code -eq -1) { return $false }
    if ($code -ne 0) {
        $why = if ($code -eq 8) { "Windows or FierSec needs this program, so it can't be blocked." } else { "Windows Firewall didn't accept the rule." }
        [void][System.Windows.Forms.MessageBox]::Show("Couldn't block $($name): $why", $AppName, "OK", "Error")
        return $false
    }
    $script:Fw.Blocked[$path.ToLowerInvariant()] = $true
    $script:Fw.RulesDirty = $true
    Set-FwDecision $path "blocked"

    # New connections are blocked now; ones already open can carry on until
    # the program reconnects, so offer to close it.
    $running = @(Get-Process -ErrorAction SilentlyContinue | Where-Object {
        $pp = $null; try { $pp = [FierSec.FwNative]::ImagePath($_.Id) } catch { }
        $pp -and $pp -eq $path })
    if ($running.Count -gt 0) {
        $r = [System.Windows.Forms.MessageBox]::Show("$name is blocked from the internet.`n`nIt's still running, and connections it already has open can keep going until it restarts. Close it now?", $AppName, "YesNo", "Question")
        if ($r -eq "Yes") {
            foreach ($proc in $running) { try { $proc.CloseMainWindow() | Out-Null } catch { } }
            Start-Sleep -Milliseconds 1500
            foreach ($proc in $running) { try { if (-not $proc.HasExited) { $proc.Kill() } } catch { } }
        }
    } else {
        Notify "$name is blocked from the internet." "Info"
    }
    return $true
}

function Allow-FwApp([string]$path, [string]$name, $app = $null) {
    if (Test-FwBlocked $path) {
        $code = Invoke-Admin "app-unblock" "" @("-Program", "`"$path`"")
        if ($code -eq -1) { return $false }
        if ($code -ne 0) {
            [void][System.Windows.Forms.MessageBox]::Show("Couldn't unblock $($name). You can remove the rule in Windows Defender Firewall > Advanced settings (group '$FwGroup').", $AppName, "OK", "Error")
            return $false
        }
        $script:Fw.Blocked.Remove($path.ToLowerInvariant())
        $script:Fw.RulesDirty = $true
    }
    Set-FwDecision $path "allowed" $app
    return $true
}

# ---------- Each new scan ----------
function Update-Firewall {
    $at = $script:Fw.At
    if (-not $at -or $at -eq $script:FwSeenAt) { return }
    $script:FwSeenAt = $at
    $script:FwOnline = @($script:Fw.Apps)

    $fresh = @()
    foreach ($app in $script:FwOnline) {
        if (-not $app.Path) { continue }
        $key = $app.Path.ToLowerInvariant()
        if ($script:FwStore.Apps.ContainsKey($key)) { continue }
        # With alerts off, new apps are just noted, not flagged for review.
        $decision = if ($script:FwStore.Fresh -or -not $script:FwStore.AlertsOn) { "known" } else { "new" }
        $script:FwStore.Apps[$key] = [pscustomobject]@{ Path = $app.Path; Name = $app.Name; Publisher = $app.Publisher; FirstSeen = (Get-Date).ToString("o"); Decision = $decision }
        if ($decision -eq "new") { $fresh += $app }
    }
    if ($script:FwStore.Fresh) {
        $script:FwStore.Fresh = $false
        Save-FwStore
        if ($script:FwOnline.Count -gt 0) {
            Notify "FierSec now watches which apps go online. Apps online right now were noted as known; you'll be asked about new ones." "Info"
        }
    } elseif ($fresh.Count -gt 0) {
        Save-FwStore
        foreach ($app in $fresh) { $script:FwAlerts.Enqueue($app) }
    }
    # A burst (like right after an update) gets one summary instead of a pile of pop-ups.
    if ($script:FwAlerts.Count -gt 3) {
        $n = $script:FwAlerts.Count
        $script:FwAlerts.Clear()
        Notify "$n new apps went online. Open FierSec > Apps to review them."
    }
    if (-not $script:FwPopup -and $script:FwAlerts.Count -gt 0) { Show-FwAlert ($script:FwAlerts.Dequeue()) }

    Update-FwCard
    if ($script:FwWindow -and $script:FwWindow.Visible) { Fill-FwList }
}

# ---------- Card in the main window ----------
function Add-FirewallCard($parent, [int]$left, [int]$top, [int]$width) {
    $card = Add-Card $parent $left $top $width 76
    $script:FwDot = Add-Dot $card 16 21
    $script:FwTitle = Add-Label $card 34 14 ($width - 180) 24 "Apps and firewall" $fontHead $C.Text
    $script:FwInfo = Add-Label $card 34 40 ($width - 180) 20 "Checking which apps are online..." $fontSmall $C.Muted
    $script:FwBtn = Add-Button $card ($width - 132) 21 116 34 "Apps"
    $script:FwBtn.Add_Click({ if ($script:FwBtn.Text -eq "Turn on") { Enable-FwFirewall } else { Show-FwWindow } })
    return 76
}

function Update-FwCard {
    if (-not $script:FwInfo) { return }
    $online = $script:FwOnline.Count
    $blocked = $script:Fw.Blocked.Count
    $new = @($script:FwStore.Apps.Values | Where-Object { $_.Decision -eq "new" }).Count
    $off = $script:Fw.ProfilesOff
    if ($off -and $off.Count -gt 0) {
        $script:FwTitle.Text = "Windows Firewall is off"
        $script:FwInfo.Text = "Blocks don't work while it's off ($($off -join ', '))."
        $dot = $Red
        $script:FwBtn.Text = "Turn on"
    } else {
        $script:FwTitle.Text = "Apps and firewall"
        $parts = @("$online online", "$blocked blocked")
        if ($new -gt 0) { $parts += "$new new to review" }
        $script:FwInfo.Text = $parts -join "  $([char]0x00B7)  "
        $dot = if ($new -gt 0) { $Amber } elseif ($script:Fw.Error) { $Grey } else { $Green }
        $script:FwBtn.Text = "Apps"
    }
    Set-ButtonStyle $script:FwBtn ($script:FwBtn.Text -eq "Turn on") $Green
    $script:FwDot.Tag = $dot; $script:FwDot.Invalidate()
}

function Add-FirewallMenu($trayMenu, $after) {
    $item = New-Object System.Windows.Forms.ToolStripMenuItem "Apps using the internet..."
    $item.Add_Click({ Show-FwWindow })
    $trayMenu.Items.Insert($trayMenu.Items.IndexOf($after) + 1, $item)
}

# ---------- Apps window ----------
function Enable-FwFirewall {
    $code = Invoke-Admin "firewall-on"
    if ($code -ne 0 -and $code -ne -1) {
        [void][System.Windows.Forms.MessageBox]::Show("Couldn't turn Windows Firewall on. If another security app or a work policy manages it, turn it on there.", $AppName, "OK", "Error")
    }
    $script:Fw.RulesDirty = $true
}

function Show-FwWindow {
    if ($script:FwWindow -and -not $script:FwWindow.IsDisposed) {
        $script:FwWindow.Show(); $script:FwWindow.Activate(); Fill-FwList; return
    }

    $win = New-Object System.Windows.Forms.Form
    $win.AutoScaleDimensions = New-Object System.Drawing.SizeF 96, 96
    $win.AutoScaleMode = "Dpi"
    $win.Text = "Apps using the internet - $AppName"
    $win.Icon = $form.Icon
    $win.Font = $font
    $win.BackColor = $C.Bg
    $win.ForeColor = $C.Text
    $win.StartPosition = "CenterScreen"
    $win.ClientSize = New-Object System.Drawing.Size 720, 470
    $win.MinimumSize = New-Object System.Drawing.Size 560, 360
    Set-DarkTitleBar $win

    $intro = Add-Label $win 16 12 688 36 "Apps with an internet connection right now, plus any you've blocked. Blocking adds a Windows Firewall rule, so Windows asks for permission each time." $fontSmall $C.Muted
    $intro.Anchor = "Top, Left, Right"

    $list = Add-Control $win "ListView" 16 52 688 330
    $list.View = "Details"
    $list.FullRowSelect = $true
    $list.MultiSelect = $false
    $list.HideSelection = $false
    $list.BorderStyle = "FixedSingle"
    $list.BackColor = $C.Card; $list.ForeColor = $C.Text
    $list.Anchor = "Top, Bottom, Left, Right"
    foreach ($col in @(@("App", 190), @("Status", 70), @("Connections", 80), @("Publisher", 150), @("Talking to", 180))) {
        [void]$list.Columns.Add($col[0], $col[1])
    }
    $script:FwList = $list

    $by = 394
    $script:FwBlockBtn = Add-Button $win 16 $by 96 32 "Block" $true
    Set-ButtonStyle $script:FwBlockBtn $true $Red
    $script:FwAllowBtn = Add-Button $win 120 $by 96 32 "Allow"
    $script:FwShowBtn  = Add-Button $win 224 $by 110 32 "Show file"
    foreach ($b in $script:FwBlockBtn, $script:FwAllowBtn, $script:FwShowBtn) { $b.Anchor = "Bottom, Left" }
    $unblockAll = Add-Link $win 560 ($by + 7) 144 20 "Unblock all"
    $unblockAll.TextAlign = "TopRight"
    $unblockAll.Anchor = "Bottom, Right"

    $script:FwAlertBox = Add-Control $win "CheckBox" 16 ($by + 42) 420 22 "Alert me the first time a new app goes online"
    $script:FwAlertBox.Checked = $script:FwStore.AlertsOn
    $script:FwAlertBox.Anchor = "Bottom, Left"
    $script:FwAlertBox.Add_CheckedChanged({ $script:FwStore.AlertsOn = $script:FwAlertBox.Checked; Save-FwStore })
    $script:FwNote = Add-Label $win 440 ($by + 44) 264 20 "" $fontSmall $C.Muted
    $script:FwNote.TextAlign = "TopRight"
    $script:FwNote.Anchor = "Bottom, Right"

    $list.Add_SelectedIndexChanged({ Update-FwButtons })
    $script:FwBlockBtn.Add_Click({
        $row = Get-FwSelected; if (-not $row) { return }
        if (Block-FwApp $row.Path $row.Name) { Fill-FwList }
    })
    $script:FwAllowBtn.Add_Click({
        $row = Get-FwSelected; if (-not $row) { return }
        if (Allow-FwApp $row.Path $row.Name $row) { Fill-FwList }
    })
    $script:FwShowBtn.Add_Click({
        $row = Get-FwSelected
        if ($row -and $row.Path -and (Test-Path -LiteralPath $row.Path)) { Start-Process explorer.exe "/select,`"$($row.Path)`"" }
    })
    $unblockAll.Add_LinkClicked({
        if ($script:Fw.Blocked.Count -eq 0) { return }
        $r = [System.Windows.Forms.MessageBox]::Show("Remove all $($script:Fw.Blocked.Count) FierSec app blocks?", $AppName, "YesNo", "Question")
        if ($r -ne "Yes") { return }
        $code = Invoke-Admin "app-unblock-all"
        if ($code -eq 0) {
            foreach ($k in @($script:Fw.Blocked.Keys)) {
                $rec = $script:FwStore.Apps[$k]; if ($rec -and $rec.Decision -eq "blocked") { $rec.Decision = "allowed" }
            }
            Save-FwStore
            $script:Fw.Blocked = @{}
            $script:Fw.RulesDirty = $true
            Fill-FwList
        } elseif ($code -ne -1) {
            [void][System.Windows.Forms.MessageBox]::Show("Couldn't remove the blocks.", $AppName, "OK", "Error")
        }
    })
    $win.Add_FormClosed({ $script:FwWindow = $null; $script:FwList = $null })

    $script:FwWindow = $win
    Fill-FwList
    $win.Show()
}

# Rows: online now, then blocked, then new apps waiting for a decision.
function Fill-FwList {
    $list = $script:FwList
    if (-not $list) { return }
    $keep = $null
    if ($list.SelectedItems.Count -gt 0) { $keep = $list.SelectedItems[0].Tag.Key }

    $rows = [ordered]@{}
    foreach ($app in $script:FwOnline | Sort-Object Name) { $rows[$app.Key] = $app }
    foreach ($rec in $script:FwStore.Apps.Values) {
        if (-not $rec.Path) { continue }
        $key = $rec.Path.ToLowerInvariant()
        if ($rows.Contains($key)) { continue }
        if ((Test-FwBlocked $rec.Path) -or $rec.Decision -eq "new") {
            $rows[$key] = [pscustomobject]@{ Key = $key; Path = $rec.Path; Name = $(if ($rec.Name) { $rec.Name } else { [IO.Path]::GetFileName($rec.Path) })
                Publisher = $rec.Publisher; Signed = [bool]$rec.Publisher; Count = 0; Remotes = @() }
        }
    }
    # Blocked apps whose rules exist but aren't in apps.json (made on another account, say).
    foreach ($key in @($script:Fw.Blocked.Keys)) {
        if (-not $rows.Contains($key)) {
            $rows[$key] = [pscustomobject]@{ Key = $key; Path = $key; Name = [IO.Path]::GetFileName($key); Publisher = ""; Signed = $false; Count = 0; Remotes = @() }
        }
    }

    $list.BeginUpdate()
    $list.Items.Clear()
    foreach ($row in $rows.Values) {
        $status = Get-FwStatus $row.Path
        $item = New-Object System.Windows.Forms.ListViewItem ([string]$row.Name)
        [void]$item.SubItems.Add($status)
        [void]$item.SubItems.Add($(if ($row.Count -gt 0) { [string]$row.Count } else { "-" }))
        $pub = if ($row.Publisher) { $row.Publisher } elseif ($row.Path) { "Not signed" } else { "Windows" }
        [void]$item.SubItems.Add($pub)
        [void]$item.SubItems.Add((@($row.Remotes) -join ", "))
        $item.ToolTipText = if ($row.Path) { $row.Path } else { "A Windows process FierSec can't see the path of." }
        $item.Tag = $row
        $item.UseItemStyleForSubItems = $false
        switch ($status) {
            "Blocked" { $item.SubItems[1].ForeColor = $Red }
            "New"     { $item.SubItems[1].ForeColor = $Amber }
            "Allowed" { $item.SubItems[1].ForeColor = $Green }
            default   { $item.SubItems[1].ForeColor = $C.Muted }
        }
        if ($pub -eq "Not signed") { $item.SubItems[3].ForeColor = $Amber }
        foreach ($i in 0, 2, 4) { $item.SubItems[$i].ForeColor = $C.Text }
        if ($status -eq "Blocked") { $item.SubItems[0].ForeColor = $C.Muted }
        [void]$list.Items.Add($item)
        if ($keep -and $row.Key -eq $keep) { $item.Selected = $true }
    }
    $list.ShowItemToolTips = $true
    $list.EndUpdate()

    $script:FwNote.Text = if ($script:Fw.Error) { "Couldn't list connections: $($script:Fw.Error)" }
        elseif (-not $script:Fw.RulesOk) { "Couldn't read firewall rules yet." }
        else { "Updated " + (Get-Date).ToString("T") }
    Update-FwButtons
}

function Get-FwSelected {
    if (-not $script:FwList -or $script:FwList.SelectedItems.Count -eq 0) { return $null }
    return $script:FwList.SelectedItems[0].Tag
}

function Update-FwButtons {
    $row = Get-FwSelected
    $has = [bool]($row -and $row.Path)
    $blocked = $has -and (Test-FwBlocked $row.Path)
    $script:FwBlockBtn.Enabled = $has -and -not $blocked -and -not (Test-FwProtected $row.Path)
    $script:FwAllowBtn.Enabled = $has -and ($blocked -or (Get-FwStatus $row.Path) -ne "Allowed")
    $script:FwAllowBtn.Text = if ($blocked) { "Unblock" } else { "Allow" }
    $script:FwShowBtn.Enabled = $has
}

# ---------- New-app pop-up ----------
function Show-FwAlert($app) {
    try { $pop = New-Object FierSec.QuietForm } catch { $pop = New-Object System.Windows.Forms.Form; $pop.TopMost = $true }
    $pop.AutoScaleDimensions = New-Object System.Drawing.SizeF 96, 96
    $pop.AutoScaleMode = "Dpi"
    $pop.FormBorderStyle = "FixedToolWindow"
    $pop.Text = "New app online - FierSec"
    $pop.ShowInTaskbar = $false
    $pop.StartPosition = "Manual"
    $pop.BackColor = $C.Card
    $pop.ForeColor = $C.Text
    $pop.Font = $font
    $pop.ClientSize = New-Object System.Drawing.Size 360, 176
    Set-DarkTitleBar $pop

    [void](Add-Label $pop 16 12 328 22 ([string]$app.Name) $fontHead $C.Text)
    if ($app.Signed -and $app.Publisher) {
        [void](Add-Label $pop 16 36 328 18 "Signed by $($app.Publisher)" $fontSmall $C.Muted)
    } else {
        [void](Add-Label $pop 16 36 328 18 "Not signed: the maker can't be confirmed" $fontSmall $Amber)
    }
    [void](Add-Label $pop 16 56 328 18 ([string]$app.Path) $fontSmall $C.Muted)
    $to = if (@($app.Remotes).Count -gt 0) { "Connected to " + ((@($app.Remotes) | Select-Object -First 2) -join ", ") } else { "" }
    [void](Add-Label $pop 16 76 328 18 $to $fontSmall $C.Muted)
    [void](Add-Label $pop 16 98 328 18 "It's the first time FierSec has seen this app go online." $fontSmall $C.Text)

    $btnBlk = Add-Button $pop 16 128 100 32 "Block" $true
    Set-ButtonStyle $btnBlk $true $Red
    $btnAlw = Add-Button $pop 124 128 100 32 "Allow"
    $btnLater = Add-Button $pop 232 128 112 32 "Decide later"
    foreach ($b in $btnBlk, $btnAlw, $btnLater) { $b.Tag = $app; $b.TabStop = $false }

    $btnBlk.Add_Click({ param($s, $e) $a = $s.Tag; Close-FwAlert; [void](Block-FwApp $a.Path $a.Name) })
    $btnAlw.Add_Click({ param($s, $e) $a = $s.Tag; Close-FwAlert; Set-FwDecision $a.Path "allowed" $a; Update-FwCard })
    $btnLater.Add_Click({ Close-FwAlert })

    # Unanswered after a minute: it stays "new to review" in the Apps window.
    $script:FwPopTimer = New-Object System.Windows.Forms.Timer
    $script:FwPopTimer.Interval = 60000
    $script:FwPopTimer.Add_Tick({ Close-FwAlert })

    # Bottom right, above the clock. Placed on Load, once Windows has scaled it.
    $pop.Add_Load({
        param($s, $e)
        $area = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
        $s.Location = New-Object System.Drawing.Point ($area.Right - $s.Width - 12), ($area.Bottom - $s.Height - 12)
    })
    $script:FwPopup = $pop
    $pop.Show()
    $script:FwPopTimer.Start()
}

function Close-FwAlert {
    if ($script:FwPopTimer) { $script:FwPopTimer.Stop(); $script:FwPopTimer.Dispose(); $script:FwPopTimer = $null }
    if ($script:FwPopup) { $pop = $script:FwPopup; $script:FwPopup = $null; $pop.Close(); $pop.Dispose() }
    Update-FwCard
    if ($script:FwWindow -and $script:FwWindow.Visible) { Fill-FwList }
    if ($script:FwAlerts.Count -gt 0) { Show-FwAlert ($script:FwAlerts.Dequeue()) }
}
