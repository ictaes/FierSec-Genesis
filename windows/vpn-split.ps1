<#
  FierSec split tunneling: lets the sites you choose (and, if you want, the
  devices on your local network) skip the VPN, while everything else still
  has to go through it.

  Why it needs its own kill switch: WireGuard for Windows only turns on its
  kill switch when the config routes everything (AllowedIPs = 0.0.0.0/0 or
  ::/0). Leaving any site out of the tunnel turns that off. So while split
  tunneling is on, FierSec blocks in Windows Firewall any traffic that
  doesn't use the tunnel's own address, except traffic to:
    - the sites on your list (resolved to IP addresses),
    - the VPN server itself, so the tunnel can connect,
    - this network's DHCP server, for leases only (UDP port 67).
  The rules go in before the tunnel starts and come out only after it stops,
  so nothing leaks while it reconnects. If Windows Firewall is off, or
  anything goes wrong, FierSec falls back to the normal full VPN with
  WireGuard's own kill switch.

  DNS is unchanged: the tunnel still uses DNS = 127.0.0.1 (FierSec's
  AdGuard Home), so sites that skip the VPN are still filtered.

  Dot-sourced by vpn-auto.ps1 (as SYSTEM) and fiersec-admin.ps1 (elevated).
  Lives in Program Files\FierSec\VPN, which only Administrators can change.
#>

Add-Type -AssemblyName System.Numerics -ErrorAction SilentlyContinue

$SplitGroup    = "FierSec VPN"   # not "FierSec": watchdog.ps1 turns that group off during a pause
$SplitMaxSites = 100
$SplitMaxNets  = 512

# ---------- IP address math ----------
# A network is @{ V6; Start; End } with Start and End as BigIntegers.

function ConvertFrom-IpBytes([byte[]]$bytes) {
    $b = [byte[]]$bytes.Clone()
    [Array]::Reverse($b)
    return [System.Numerics.BigInteger]::new([byte[]]($b + [byte]0))
}

function Format-IpNumber([System.Numerics.BigInteger]$n, [bool]$v6) {
    $len = if ($v6) { 16 } else { 4 }
    $raw = $n.ToByteArray()
    $out = New-Object byte[] $len
    [Array]::Copy($raw, $out, [Math]::Min($raw.Length, $len))
    [Array]::Reverse($out)
    return ([Net.IPAddress]::new($out)).ToString()
}

function Get-IpSpaceEnd([bool]$v6) {
    $width = if ($v6) { 128 } else { 32 }
    return [System.Numerics.BigInteger]::Subtract([System.Numerics.BigInteger]::Pow(2, $width), 1)
}

# "1.2.3.4", "1.2.3.0/24", "2001:db8::/32" -> network, or $null if invalid.
function ConvertTo-IpNet([string]$text) {
    $text = "$text".Trim()
    $addr = $text; $bits = -1
    if ($text -match '^([^/]+)/(\d{1,3})$') { $addr = $Matches[1]; $bits = [int]$Matches[2] }
    if ($addr -match '%') { return $null }
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($addr, [ref]$ip)) { return $null }
    $v6 = $ip.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6
    # TryParse also takes shorthand like "10.1"; only accept full addresses.
    if (-not $v6 -and $addr -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { return $null }
    if ($v6 -and $addr -notmatch ':') { return $null }
    $width = if ($v6) { 128 } else { 32 }
    if ($bits -lt 0) { $bits = $width }
    if ($bits -gt $width) { return $null }
    $n = ConvertFrom-IpBytes $ip.GetAddressBytes()
    $size = [System.Numerics.BigInteger]::Pow(2, $width - $bits)
    $start = [System.Numerics.BigInteger]::Subtract($n, [System.Numerics.BigInteger]::Remainder($n, $size))
    return [pscustomobject]@{
        V6 = $v6; Bits = $bits; Start = $start
        End = [System.Numerics.BigInteger]::Subtract([System.Numerics.BigInteger]::Add($start, $size), 1)
    }
}

function Test-IpNetOverlap($a, $b) {
    return $a.V6 -eq $b.V6 -and
        [System.Numerics.BigInteger]::Compare($a.Start, $b.End) -le 0 -and
        [System.Numerics.BigInteger]::Compare($b.Start, $a.End) -le 0
}

# Everything in one address family that is NOT in $nets, as ranges.
function Get-IpComplement($nets, [bool]$v6) {
    $one = [System.Numerics.BigInteger]::One
    $max = Get-IpSpaceEnd $v6
    $cur = [System.Numerics.BigInteger]::Zero
    $gaps = New-Object System.Collections.Generic.List[object]
    $sorted = @($nets | Where-Object { $_.V6 -eq $v6 } | Sort-Object -Property Start)
    foreach ($n in $sorted) {
        if ([System.Numerics.BigInteger]::Compare($n.Start, $cur) -gt 0) {
            $gaps.Add([pscustomobject]@{ V6 = $v6; Start = $cur; End = [System.Numerics.BigInteger]::Subtract($n.Start, $one) })
        }
        $next = [System.Numerics.BigInteger]::Add($n.End, $one)
        if ([System.Numerics.BigInteger]::Compare($next, $cur) -gt 0) { $cur = $next }
    }
    if ([System.Numerics.BigInteger]::Compare($cur, $max) -le 0) {
        $gaps.Add([pscustomobject]@{ V6 = $v6; Start = $cur; End = $max })
    }
    return $gaps.ToArray()
}

# A range -> the fewest CIDR blocks that cover exactly it.
function ConvertTo-CidrList($range) {
    $width = if ($range.V6) { 128 } else { 32 }
    $start = $range.Start
    $out = New-Object System.Collections.Generic.List[string]
    while ([System.Numerics.BigInteger]::Compare($start, $range.End) -le 0) {
        $bits = $width
        while ($bits -gt 0) {
            $size = [System.Numerics.BigInteger]::Pow(2, $width - $bits + 1)
            if (-not [System.Numerics.BigInteger]::Remainder($start, $size).IsZero) { break }
            $last = [System.Numerics.BigInteger]::Subtract([System.Numerics.BigInteger]::Add($start, $size), 1)
            if ([System.Numerics.BigInteger]::Compare($last, $range.End) -gt 0) { break }
            $bits--
        }
        $out.Add("$(Format-IpNumber $start $range.V6)/$bits")
        $start = [System.Numerics.BigInteger]::Add($start, [System.Numerics.BigInteger]::Pow(2, $width - $bits))
    }
    return $out.ToArray()
}

function Format-IpRange($range) {
    $a = Format-IpNumber $range.Start $range.V6
    if ($range.Start -eq $range.End) { return $a }
    return "$a-$(Format-IpNumber $range.End $range.V6)"
}

function Format-IpNet($net) { return "$(Format-IpNumber $net.Start $net.V6)/$($net.Bits)" }

# ---------- Settings ----------

# One entry of the list: a site name, an IP address or a network.
function Test-SplitEntry([string]$entry) {
    $e = "$entry".Trim().ToLowerInvariant()
    if (-not $e) { return $false }
    $net = ConvertTo-IpNet $e
    if ($net) {
        # Refuse anything so wide it would take most traffic off the VPN.
        $min = if ($net.V6) { 16 } else { 8 }
        return $net.Bits -ge $min
    }
    return $e.Length -le 253 -and
        $e -match '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$'
}

function Get-SplitSettings([string]$VpnDir) {
    $s = [pscustomobject]@{ Enabled = $false; LocalNetwork = $false; Sites = @() }
    $file = Join-Path $VpnDir "split.json"
    if (Test-Path $file) {
        try {
            $j = Get-Content $file -Raw | ConvertFrom-Json
            $s.Enabled = [bool]$j.Enabled
            $s.LocalNetwork = [bool]$j.LocalNetwork
            $s.Sites = @(@($j.Sites) | Where-Object { Test-SplitEntry $_ } | Select-Object -First $SplitMaxSites)
        } catch { }
    }
    return $s
}

# ---------- Working out what skips the VPN ----------

function Write-SplitLog([string]$VpnDir, [string]$msg) {
    $log = Join-Path $VpnDir "vpn.log"
    if ((Test-Path $log) -and (Get-Item $log).Length -gt 512KB) { Remove-Item $log -Force }
    Add-Content $log "$(Get-Date -Format s) $msg"
}

function Get-SplitNetworkKey([string]$Tunnel) {
    $names = foreach ($p in Get-NetConnectionProfile -ErrorAction SilentlyContinue) {
        if ($p.InterfaceAlias -ne $Tunnel) { $p.Name }
    }
    return (@($names) | Sort-Object) -join "|"
}

# A site's addresses, looked up through FierSec's own DNS. Addresses that
# AdGuard Home blocked (0.0.0.0, ::) are left out.
function Resolve-SplitHost([string]$name) {
    $out = @()
    foreach ($type in "A", "AAAA") {
        try {
            foreach ($r in Resolve-DnsName -Name $name -Type $type -DnsOnly -QuickTimeout -ErrorAction Stop) {
                if ($r.PSObject.Properties["IPAddress"] -and "$($r.Type)" -eq $type) { $out += $r.IPAddress }
            }
        } catch { }
    }
    return @($out | Where-Object { $_ -and $_ -notin "0.0.0.0", "::", "::1" -and $_ -notlike "127.*" })
}

function Get-ConfValues([string]$conf, [string]$key) {
    $vals = @()
    foreach ($m in [regex]::Matches($conf, "(?m)^\s*$key\s*=\s*(.+?)\s*$")) {
        $vals += @($m.Groups[1].Value -split "\s*,\s*" | Where-Object { $_ })
    }
    return $vals
}

# Everything needed to start the tunnel in split mode. $Previous is the
# last plan, so site addresses that rotate (round-robin DNS) add up instead
# of restarting the tunnel every few minutes.
function New-SplitPlan([string]$VpnDir, [string]$Tunnel, $Settings, $Previous) {
    $conf = Get-Content (Join-Path $VpnDir "$Tunnel.conf") -Raw
    $network = Get-SplitNetworkKey $Tunnel
    $settingsKey = (@($Settings.Sites) + "local=$($Settings.LocalNetwork)") -join ","

    $tunnelNets = @(Get-ConfValues $conf "Address" | ForEach-Object { ConvertTo-IpNet $_ } | Where-Object { $_ })
    if ($tunnelNets.Count -eq 0) { throw "The VPN config has no Address line." }

    # The VPN server.
    $endpoint = @(Get-ConfValues $conf "Endpoint")
    if ($endpoint.Count -ne 1) { throw "Split tunneling needs a config with exactly one Endpoint." }
    $hostName = if ($endpoint[0] -match '^\[(.+)\]:\d+$') { $Matches[1] } elseif ($endpoint[0] -match '^(.+):\d+$') { $Matches[1] } else { $endpoint[0] }
    $serverIps = if (ConvertTo-IpNet $hostName) { @($hostName) } else { Resolve-SplitHost $hostName }
    $serverNets = @($serverIps | ForEach-Object { ConvertTo-IpNet $_ } | Where-Object { $_ })
    if ($serverNets.Count -eq 0) { throw "Couldn't look up the VPN server $hostName." }

    # The sites on the list. "example.com" also covers "www.example.com".
    $skip = New-Object System.Collections.Generic.List[string]
    foreach ($site in $Settings.Sites) {
        if (ConvertTo-IpNet $site) { $skip.Add($site); continue }
        $names = @($site)
        if (($site.Split(".")).Count -eq 2) { $names += "www.$site" }
        foreach ($n in $names) { foreach ($ip in Resolve-SplitHost $n) { $skip.Add($ip) } }
    }
    if ($Settings.LocalNetwork) {
        foreach ($a in Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue) {
            if ($a.InterfaceAlias -eq $Tunnel -or $a.IPAddress -like "127.*" -or $a.IPAddress -like "169.254.*" -or $a.PrefixLength -lt 8) { continue }
            $skip.Add("$($a.IPAddress)/$($a.PrefixLength)")
        }
    }
    if ($Previous -and $Previous.Network -eq $network -and $Previous.SettingsKey -eq $settingsKey) {
        foreach ($p in @($Previous.Skip)) { $skip.Add($p) }
    }

    # Normalise, drop duplicates, and never take the tunnel's own addresses
    # out of the tunnel.
    $skipNets = @{}
    foreach ($s in $skip) {
        $n = ConvertTo-IpNet $s
        if (-not $n) { continue }
        if (@($tunnelNets | Where-Object { Test-IpNetOverlap $_ $n }).Count) { continue }
        $skipNets[(Format-IpNet $n)] = $n
        if ($skipNets.Count -ge $SplitMaxNets) { break }
    }

    $dhcp = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled = TRUE AND DHCPEnabled = TRUE" -ErrorAction SilentlyContinue |
        ForEach-Object { $_.DHCPServer } |
        Where-Object { $_ -and $_ -ne "255.255.255.255" -and (ConvertTo-IpNet $_) } | Sort-Object -Unique)

    return [pscustomobject]@{
        Network     = $network
        SettingsKey = $settingsKey
        Skip        = @($skipNets.Keys | Sort-Object)
        SkipNets    = @($skipNets.Values)
        ServerNets  = $serverNets
        TunnelNets  = $tunnelNets
        Dhcp        = $dhcp
    }
}

# What the tunnel carries: everything except the skipped sites and the
# server. Never a /0, so WireGuard doesn't add its own kill switch, which
# would block the skipped sites too.
function Get-SplitAllowedIPs($plan) {
    $off = @($plan.SkipNets) + @($plan.ServerNets)
    $out = @()
    foreach ($v6 in $false, $true) {
        foreach ($range in Get-IpComplement $off $v6) {
            foreach ($cidr in ConvertTo-CidrList $range) {
                if ($cidr -eq "0.0.0.0/0") { $out += "0.0.0.0/1", "128.0.0.0/1" }
                elseif ($cidr -eq "::/0") { $out += "::/1", "8000::/1" }
                else { $out += $cidr }
            }
        }
    }
    return $out
}

function Get-SplitFingerprint($plan) {
    return "split|" + ((@($plan.Skip) + "server" + @($plan.ServerNets | ForEach-Object { Format-IpNet $_ }) + "dhcp" + @($plan.Dhcp)) -join ",")
}

# ---------- Windows Firewall kill switch ----------

function Test-FirewallOn {
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
    return $profiles.Count -gt 0 -and @($profiles | Where-Object { "$($_.Enabled)" -ne "True" }).Count -eq 0
}

function Set-SplitFirewall($plan) {
    # Traffic that isn't from the tunnel's own address...
    $local = @(foreach ($v6 in $false, $true) { Get-IpComplement $plan.TunnelNets $v6 | ForEach-Object { Format-IpRange $_ } })
    # ...may only go to these.
    $allowed = @($plan.SkipNets) + @($plan.ServerNets) + @(ConvertTo-IpNet "255.255.255.255") + @($plan.Dhcp | ForEach-Object { ConvertTo-IpNet $_ })
    if (@($plan.SkipNets + $plan.ServerNets | Where-Object { $_.V6 }).Count) {
        # IPv6 needs neighbour discovery on the local link to reach anything.
        $allowed += @(ConvertTo-IpNet "fe80::/10") + @(ConvertTo-IpNet "ff02::/16")
    }
    $remote = @(foreach ($v6 in $false, $true) { Get-IpComplement $allowed $v6 | ForEach-Object { Format-IpRange $_ } })

    # Add the new rules before removing the old ones, so there's no gap.
    $id = "FierSecVpn-" + [guid]::NewGuid().ToString("N").Substring(0, 8)
    $name = "FierSec: VPN kill switch (split tunneling)"
    $common = @{ Group = $SplitGroup; Action = "Block"; Profile = "Any"; Enabled = "True"; LocalAddress = $local; ErrorAction = "Stop" }
    New-NetFirewallRule @common -Name "$id-out" -DisplayName $name -Direction Outbound -RemoteAddress $remote | Out-Null
    New-NetFirewallRule @common -Name "$id-in" -DisplayName $name -Direction Inbound -RemoteAddress $remote | Out-Null
    # The DHCP server is allowed for leases (UDP 67) only, not for DNS or anything else.
    $dhcp = @($plan.Dhcp | Where-Object { $d = ConvertTo-IpNet $_; -not @($plan.SkipNets | Where-Object { Test-IpNetOverlap $_ $d }).Count })
    if ($dhcp.Count) {
        New-NetFirewallRule @common -Name "$id-dhcp-tcp" -DisplayName $name -Direction Outbound -RemoteAddress $dhcp -Protocol TCP | Out-Null
        New-NetFirewallRule @common -Name "$id-dhcp-udp" -DisplayName $name -Direction Outbound -RemoteAddress $dhcp -Protocol UDP -RemotePort "1-66", "68-65535" | Out-Null
        New-NetFirewallRule @common -Name "$id-dhcp-icmp" -DisplayName $name -Direction Outbound -RemoteAddress $dhcp -Protocol ICMPv4 | Out-Null
    }
    Get-NetFirewallRule -Group $SplitGroup -ErrorAction SilentlyContinue |
        Where-Object { -not $_.Name.StartsWith("$id-") } | Remove-NetFirewallRule -ErrorAction SilentlyContinue
}

function Remove-SplitFirewall {
    Remove-NetFirewallRule -Group $SplitGroup -ErrorAction SilentlyContinue
}

function Test-SplitFirewall {
    return @(Get-NetFirewallRule -Group $SplitGroup -ErrorAction SilentlyContinue | Where-Object { "$($_.Enabled)" -eq "True" }).Count -ge 2
}

# ---------- Turning the VPN on and off ----------

function Invoke-WgExe([string]$WgExe, [string[]]$arguments) {
    $p = Start-Process -FilePath $WgExe -ArgumentList $arguments -Wait -PassThru -WindowStyle Hidden
    return $p.ExitCode
}

function Get-TunnelService([string]$Tunnel) {
    return Get-Service -Name "WireGuardTunnel`$$Tunnel" -ErrorAction SilentlyContinue
}

function Stop-Tunnel([string]$WgExe, [string]$Tunnel) {
    if (-not (Get-TunnelService $Tunnel)) { return 0 }
    $code = Invoke-WgExe $WgExe @("/uninstalltunnelservice", $Tunnel)
    for ($i = 0; $i -lt 20 -and (Get-TunnelService $Tunnel); $i++) { Start-Sleep -Milliseconds 500 }
    return $code
}

# Brings the VPN to the state wanted: off, on with split tunneling (when
# it's turned on and safe), or on as a full VPN. Restarts the tunnel only
# when what skips the VPN has changed, or with -Force. Returns 0 when done,
# 7 when split tunneling is on but couldn't be used (the full VPN is used
# instead), or WireGuard's exit code if it failed.
function Sync-FierSecVpn([string]$VpnDir, [string]$Tunnel, [string]$WgExe, [bool]$Want, [switch]$Force) {
    $stateFile = Join-Path $VpnDir "split-state.json"
    $baseConf  = Join-Path $VpnDir "$Tunnel.conf"
    $running   = [bool](Get-TunnelService $Tunnel)

    if (-not $Want) {
        $code = 0
        if ($running) { Write-SplitLog $VpnDir "Turning VPN off"; $code = Stop-Tunnel $WgExe $Tunnel }
        if (-not (Get-TunnelService $Tunnel)) {
            Remove-SplitFirewall
            Remove-Item $stateFile -ErrorAction SilentlyContinue
        }
        return $code
    }

    $state = $null
    if (Test-Path $stateFile) { try { $state = Get-Content $stateFile -Raw | ConvertFrom-Json } catch { } }

    $settings = Get-SplitSettings $VpnDir
    $result = 0
    $plan = $null
    if ($settings.Enabled) {
        try {
            if (-not (Test-Path $baseConf)) { throw "Split tunneling needs the VPN set up with setup-vpn.ps1." }
            if (-not (Test-FirewallOn)) { throw "Windows Firewall is off, so the split tunneling kill switch can't work." }
            $plan = New-SplitPlan $VpnDir $Tunnel $settings $state
        } catch {
            Write-SplitLog $VpnDir "Split tunneling not used, using the full VPN: $($_.Exception.Message)"
            $plan = $null
            $result = 7
        }
    }
    $mode = if ($plan) { Get-SplitFingerprint $plan } else { "full" }

    if ($running -and -not $Force) {
        if ($plan -and $state -and $state.Mode -eq $mode) {
            if (-not (Test-SplitFirewall)) { Set-SplitFirewall $plan }
            return $result
        }
        # A tunnel FierSec didn't start in split mode is a full VPN, which
        # has WireGuard's own kill switch.
        if (-not $plan -and (-not $state -or $state.Mode -eq "full")) {
            Remove-SplitFirewall
            return $result
        }
    }

    $conf = $baseConf
    if ($plan) {
        $splitDir = Join-Path $VpnDir "split"
        New-Item -ItemType Directory -Path $splitDir -Force | Out-Null
        $text = Get-Content $baseConf -Raw
        $text = $text -replace "(?m)^\s*AllowedIPs\s*=.*$", "AllowedIPs = $((Get-SplitAllowedIPs $plan) -join ', ')"
        $conf = Join-Path $splitDir "$Tunnel.conf"
        Set-Content $conf $text -NoNewline
        # Block everything outside the tunnel first, so the restart can't leak.
        Set-SplitFirewall $plan
        $verb = if ($running) { "Reconnecting VPN" } else { "Turning VPN on" }
        Write-SplitLog $VpnDir "$verb with split tunneling ($($plan.Skip.Count) address ranges skip it)"
    } else {
        Write-SplitLog $VpnDir $(if ($running) { "Reconnecting VPN without split tunneling" } else { "Turning VPN on" })
    }
    if (-not (Test-Path $conf)) { return 3 }

    if ($running) { [void](Stop-Tunnel $WgExe $Tunnel) }
    $code = Invoke-WgExe $WgExe @("/installtunnelservice", "`"$conf`"")
    if (-not $plan) { Remove-SplitFirewall }   # WireGuard's own kill switch is on now
    if ($code -ne 0) {
        Write-SplitLog $VpnDir "WireGuard couldn't start the tunnel (exit code $code)"
        return $code
    }
    $saved = [ordered]@{ Mode = $mode; At = (Get-Date).ToString("o") }
    if ($plan) { $saved.Network = $plan.Network; $saved.SettingsKey = $plan.SettingsKey; $saved.Skip = $plan.Skip }
    $saved | ConvertTo-Json | Set-Content $stateFile
    return $result
}
