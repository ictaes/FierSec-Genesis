# FierSec on your Windows PC

This runs AdGuard Home as a background service on your PC and points
Windows DNS at it. Every app on the PC gets:

- ad and tracker blocking (AdGuard DNS filter, OISD Big, HaGeZi Pro)
- malware and phishing blocking (AdGuard safe browsing and HaGeZi
  Threat Intelligence)
- encrypted DNS (Quad9 and Cloudflare over HTTPS), so your network
  provider and public Wi-Fi can't see or tamper with your lookups

It works whether or not a VPN is on. It doesn't replace Windows Defender;
it adds a layer in front of it.

## Install

1. Download this repo (green **Code** button > **Download ZIP**) and unzip it.
2. Open PowerShell as Administrator in the `windows` folder.
3. Run:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\install.ps1
   ```
4. Save the admin password it prints.

The panel is at **http://127.0.0.1:3080**, only reachable from this PC.

## Check that it works

- `nslookup doubleclick.net` should answer `0.0.0.0` or `::`.
- The panel's dashboard shows blocked queries counting up.

## If a site breaks

In the panel, open *Query Log*, find the blocked request and click
*Unblock*.

## Uninstall

```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1
```

This puts your DNS settings back first, then removes the service.

## Good to know

- Chrome, Edge and Firefox can use their own "secure DNS" setting, which
  skips FierSec. If ads still show in one browser, set its secure DNS
  option to off, or to "use your current service provider".
- If you later plug in a new network adapter, run `install.ps1` again
  after uninstalling, or set that adapter's DNS to `127.0.0.1` by hand.
