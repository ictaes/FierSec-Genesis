<#
  The "VPN rules" window of the FierSec tray app: choose sites (and, if
  wanted, devices on the local network) that skip the VPN. Dot-sourced by
  FierSec.ps1 and uses its helpers (Add-Card, Add-Label, Add-Button, ...).

  The list is kept in %APPDATA%\FierSec\split.json for this window, and
  sent through a UAC prompt to fiersec-admin.ps1 (split-set), which checks
  it again and saves the copy the VPN actually uses.
#>

$SplitFile = Join-Path $SettingsDir "split.json"

function Load-SplitRules {
    $r = [pscustomobject]@{ Enabled = $false; LocalNetwork = $false; Sites = @() }
    if (Test-Path $SplitFile) {
        try {
            $j = Get-Content $SplitFile -Raw | ConvertFrom-Json
            $r.Enabled = [bool]$j.Enabled
            $r.LocalNetwork = [bool]$j.LocalNetwork
            $r.Sites = @($j.Sites | Where-Object { $_ })
        } catch { }
    }
    return $r
}

# Same rule fiersec-admin.ps1 uses, so mistakes show up here first.
function Test-SplitLine([string]$s) {
    $addr = $s; $bits = -1
    if ($s -match '^([^/]+)/(\d{1,3})$') { $addr = $Matches[1]; $bits = [int]$Matches[2] }
    $ip = $null
    if ($addr -notmatch '%' -and [Net.IPAddress]::TryParse($addr, [ref]$ip)) {
        $v6 = $addr -match ':'
        if (-not $v6 -and $addr -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { return $false }
        if ($bits -lt 0) { return $true }
        if ($v6) { return $bits -ge 16 -and $bits -le 128 }
        return $bits -ge 8 -and $bits -le 32
    }
    if ($bits -ge 0) { return $false }
    return $s.Length -le 253 -and $s -match '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$'
}

function Show-SplitRules {
    if ($script:InDialog) { return }
    $script:InDialog = $true
    $rules = Load-SplitRules

    $dlg = New-Object System.Windows.Forms.Form
    $dlg.AutoScaleDimensions = New-Object System.Drawing.SizeF 96, 96
    $dlg.AutoScaleMode = "Dpi"
    $dlg.Text = "$AppName VPN rules"
    $dlg.Icon = $Icons.unknown
    $dlg.Font = $font
    $dlg.BackColor = $C.Bg
    $dlg.ForeColor = $C.Text
    $dlg.FormBorderStyle = "FixedDialog"
    $dlg.MaximizeBox = $false; $dlg.MinimizeBox = $false
    $dlg.StartPosition = "CenterScreen"
    $dlg.ShowInTaskbar = $true
    $dlg.TopMost = $true
    Set-DarkTitleBar $dlg

    $dw = 420
    $card = Add-Card $dlg 16 16 ($dw - 32) 356
    $chkOn = Add-Control $card "CheckBox" 16 12 ($dw - 64) 24 "Let some sites skip the VPN"
    $chkOn.Font = $fontHead
    $chkOn.Checked = $rules.Enabled
    [void](Add-Label $card 16 40 ($dw - 64) 34 "Everything else still goes through the VPN, and its kill switch still blocks anything that tries to go around it." $fontSmall $C.Muted)

    [void](Add-Label $card 16 82 ($dw - 64) 18 "Sites that skip the VPN, one per line" $fontSmall $C.Muted)
    $tb = Add-Control $card "TextBox" 16 101 ($dw - 64) 120
    $tb.Multiline = $true
    $tb.ScrollBars = "Vertical"
    $tb.AcceptsReturn = $true
    $tb.BorderStyle = "FixedSingle"
    $tb.BackColor = $C.Card; $tb.ForeColor = $C.Text
    $tb.Text = (@($rules.Sites) -join "`r`n")
    [void](Add-Label $card 16 225 ($dw - 64) 34 "Like mybank.com, 203.0.113.5 or 203.0.113.0/24. Works best for sites with fixed addresses, like banks, work or game servers." $fontSmall $C.Muted)

    $chkLan = Add-Control $card "CheckBox" 16 266 ($dw - 64) 24 "Let devices on my local network skip it too"
    $chkLan.Checked = $rules.LocalNetwork
    [void](Add-Label $card 16 290 ($dw - 64) 52 "For printers, TVs and file sharing at home. On public Wi-Fi this also lets you reach other people's devices there, so leave it off unless you need it." $fontSmall $C.Muted)

    $sync = { $tb.Enabled = $chkOn.Checked; $chkLan.Enabled = $chkOn.Checked }
    $chkOn.Add_CheckedChanged($sync)
    & $sync

    $ok = Add-Button $dlg ($dw - 16 - 196) 384 94 32 "Save" $true
    $cancel = Add-Button $dlg ($dw - 16 - 94) 384 94 32 "Cancel"
    $dlg.ClientSize = New-Object System.Drawing.Size $dw, 432
    $dlg.CancelButton = $cancel
    $cancel.DialogResult = "Cancel"

    $ok.Add_Click({
        $sites = @($tb.Lines | ForEach-Object { $_.Trim().ToLowerInvariant() -replace '^https?://', '' -replace '/$', '' } |
            Where-Object { $_ } | Select-Object -Unique)
        $bad = @($sites | Where-Object { -not (Test-SplitLine $_) })
        if ($bad.Count) {
            [System.Windows.Forms.MessageBox]::Show("These don't look like a site name or an IP address:`n`n$($bad -join "`n")`n`nNetworks wider than /8 aren't allowed.", $AppName, "OK", "Error") | Out-Null
            return
        }
        if ($sites.Count -gt 100) {
            [System.Windows.Forms.MessageBox]::Show("Up to 100 sites, please.", $AppName, "OK", "Error") | Out-Null
            return
        }
        $new = [ordered]@{ Enabled = $chkOn.Checked; LocalNetwork = $chkLan.Checked; Sites = $sites }
        $json = $new | ConvertTo-Json -Compress
        $code = Invoke-Admin "split-set" "" @("-Data", [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json)))
        $msg = switch ($code) {
            0  { $null }
            -1 { "Not saved: the Windows prompt was declined." }
            4  { "Not saved: one of the entries wasn't accepted." }
            6  { "Split tunneling needs the automatic VPN setup (setup-vpn.ps1, see docs\windows-local.md)." }
            7  { "Saved, but the VPN is running without split tunneling, so everything goes through it. Windows Firewall needs to be on, and the VPN server reachable. Details are in the VPN log." }
            default { "Couldn't apply the new rules. Open the WireGuard app to see its log." }
        }
        if ($code -in 0, 7) {
            New-Item -ItemType Directory -Path $SettingsDir -Force | Out-Null
            $new | ConvertTo-Json | Set-Content $SplitFile
        }
        if ($msg) { [System.Windows.Forms.MessageBox]::Show($msg, $AppName, "OK", $(if ($code -eq 7) { "Warning" } else { "Error" })) | Out-Null }
        if ($code -in 0, 7) { $dlg.DialogResult = "OK"; $dlg.Close() }
    })

    [void]$dlg.ShowDialog()
    $dlg.Dispose()
    $script:InDialog = $false
    Refresh-All
}
