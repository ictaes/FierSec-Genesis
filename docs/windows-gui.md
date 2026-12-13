# FierSec tray app

A small Windows app that lives in the system tray (the shield next to the
clock). It shows, at a glance, whether you're protected:

| Shield | Meaning |
| --- | --- |
| Green | Blocking is on |
| Amber | Paused, or Windows is using normal DNS for a while (Wi-Fi login pause or failsafe) |
| Red | Blocking is off, or the blocking service stopped |
| Grey | Checking, or it needs your AdGuard Home password |

From the tray menu or the window you can:

- turn blocking off and on (it asks first before turning it off)
- pause blocking for 5 minutes, for a site that breaks
- see how many lookups were blocked in the last 24 hours, how many were
  malware or phishing, and the most blocked domains
- connect and disconnect the WireGuard VPN
- open the AdGuard Home panel

If the blocking service stops, or the VPN drops without you asking, it
pops up a warning.

## Install

Run `install.ps1` first (see [windows-local.md](windows-local.md)). Then,
in PowerShell as Administrator in the `windows` folder:

```powershell
powershell -ExecutionPolicy Bypass -File .\install-gui.ps1
```

It starts right away and every time you sign in. Add `-NoAutostart` if you
only want it in the Start menu.

The first time it opens, it asks for the AdGuard Home password that
`install.ps1` printed. It keeps it encrypted with your Windows account
(DPAPI) in `%APPDATA%\FierSec\gui.json`, and only ever sends it to the
panel on this PC.

## VPN

The app connects and disconnects the tunnel that `setup-vpn.ps1` made
(called `FierSec`). If you only imported a tunnel in the WireGuard app
instead, put its name in **Settings**.

If auto-connect is set up, your click wins until the PC joins a different
network. Then auto-connect takes over again. Disconnecting asks first,
because on public Wi-Fi it leaves your browsing visible to that network.

Connecting or disconnecting shows a Windows (UAC) prompt, because only
Administrators may change WireGuard tunnels. The app itself always runs as
your normal user; only the small helper `fiersec-admin.ps1` gets
Administrator rights, and only for that click.

## Wi-Fi login pages

Hotel and cafe login pages often don't load while DNS is encrypted. Click
**Wi-Fi login page won't load?** in the window or the tray menu. Windows
uses normal DNS for 5 minutes (after a UAC prompt), then FierSec comes
back by itself. This is the same as `pause.ps1`.

**Pause 5 min** is different: it keeps encrypted DNS and only stops
blocking, for a site that a blocklist breaks. It needs no UAC prompt.

## Uninstall

```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall-gui.ps1
```

This only removes the tray app. Blocking and the VPN keep working.

## Why PowerShell

The app is plain PowerShell with Windows Forms, which every Windows PC
already has. There's nothing to download or compile, no unsigned `.exe`
for SmartScreen to warn about, and you can read every line of what it
does. If it outgrows this, the same design ports to a small C# app.
