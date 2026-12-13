# FierSec on your Windows PC

This runs AdGuard Home as a background service on your PC and points
Windows DNS at it. Every app on the PC gets:

- **Ad and tracker blocking:** HaGeZi Multi Pro, which covers what the
  AdGuard DNS filter and OISD Big did with fewer broken sites. Updating from
  an older FierSec swaps those two out for it.
- **Malware and phishing blocking:** AdGuard safe browsing and HaGeZi
  Threat Intelligence
- **Encrypted DNS:** Quad9 and Cloudflare over HTTPS, so your network
  provider and public Wi-Fi can't see or tamper with your lookups
- **No way around it:** Chrome, Edge, Brave and Firefox have their own
  secure DNS turned off by policy, the firewall blocks plain DNS and
  DNS-over-TLS leaving the PC, and known encrypted DNS servers are blocked,
  so apps can't quietly skip the filter
- **Self-healing:** Windows restarts AdGuard Home if it crashes. A
  watchdog checks every 2 minutes, and if it stays down, switches you back to
  normal DNS so your internet keeps working, then switches back once it
  recovers. It also covers network adapters you add later.

It doesn't replace Windows Defender; it adds a layer in front of it.

## Install

1. Download this repo (green **Code** button > **Download ZIP**) and unzip it.
2. Open PowerShell as Administrator in the `windows` folder.
3. Run:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\install.ps1
   ```
4. Save the admin password it prints, and restart your browsers.

The panel is at **http://127.0.0.1:3080**, only reachable from this PC.

## Check that it works

- `nslookup doubleclick.net` should answer `0.0.0.0` or `::`.
- The panel's dashboard shows blocked queries counting up.

## Hotel or cafe Wi-Fi login pages

Login pages on public Wi-Fi often don't load while DNS is encrypted. Pause
FierSec for 5 minutes, log in, and it comes back on by itself:

```powershell
powershell -ExecutionPolicy Bypass -File .\pause.ps1 -Minutes 5
```

## VPN for public Wi-Fi (optional)

If you run the FierSec VPN server at home (see the main README), this makes
your PC use it automatically on any Wi-Fi that isn't yours:

1. Install [WireGuard for Windows](https://www.wireguard.com/install/).
2. Copy `windows-pc.conf` from the server to this PC.
3. Run, with your home Wi-Fi name:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\setup-vpn.ps1 -ConfigFile .\windows-pc.conf -TrustedWifi "MyHomeWifi"
   ```

While the VPN is on, WireGuard's kill switch blocks anything that tries to
go around the tunnel, and your PC keeps using its own FierSec filter. Use
`-AlwaysOn` instead of `-TrustedWifi` to keep it on everywhere.

A network is recognized by its name, so a fake hotspot using your home
Wi-Fi's name would be treated as trusted. FierSec's encrypted DNS still
protects your lookups in that case.

## If a site breaks

In the panel, open *Query Log*, find the blocked request and click
*Unblock*.

## Uninstall

```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1
```

This removes the VPN auto-connect, watchdog and firewall rules, puts your
DNS and browser settings back, then removes AdGuard Home.

## Logs

`C:\Program Files\FierSec\watchdog.log` and `C:\Program Files\FierSec\VPN\vpn.log`.
