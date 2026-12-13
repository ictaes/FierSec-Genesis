# FierSec app for Windows

A small Windows app that lives in the system tray (the shield next to the
clock). Click the shield to open it; right-click for a quick menu. The
window follows Windows light or dark mode.

| Shield | Meaning |
| --- | --- |
| Green, tick | You're protected |
| Amber, pause bars | Paused, or Windows is using normal DNS for a while (Wi-Fi login pause or failsafe) |
| Red, cross | Blocking is off, or the blocking service stopped |
| Grey, dash | Checking, or it needs your AdGuard Home password |

From the window or the tray menu you can:

- turn blocking off and on (it asks first before turning it off)
- pause blocking for 5 minutes, 30 minutes or an hour
- see blocked lookups, malware and phishing sites stopped, and total
  lookups in the last 24 hours, plus the five most blocked domains
- connect and disconnect the WireGuard VPN
- open the AdGuard Home panel

If the blocking service stops, or the VPN drops without you asking, it
pops up a warning.

## Install

**Easiest:** run `FierSecGenesis-Setup.exe`. It installs blocking and the
app in one go, then shows your AdGuard Home password once (the app
already knows it). It's listed in **Settings > Apps** for uninstalling.

The installer isn't code-signed, so Windows SmartScreen may say "Windows
protected your PC". Click **More info**, then **Run anyway**. Get the
installer from the repo's **Actions** tab (latest *Windows installer* run,
under *Artifacts*), or build it yourself with
`windows/installer/build.sh` (needs NSIS).

**By hand:** run `install.ps1` first (see [windows-local.md](windows-local.md)).
Then, in PowerShell as Administrator in the `windows` folder:

```powershell
powershell -ExecutionPolicy Bypass -File .\install-gui.ps1
```

It starts right away and every time you sign in. Add `-NoAutostart` if you
only want it in the Start menu. The first time it opens, it asks for the
AdGuard Home password that `install.ps1` printed.

Either way the password is kept encrypted with your Windows account
(DPAPI) in `%APPDATA%\FierSec\gui.json`, and only ever sent to the panel
on this PC.

## Microsoft Defender

FierSec doesn't replace Defender; it gives you its main controls in the
same window:

- whether Defender is on, how old its virus definitions are, when it last
  scanned, and threats found in the last 30 days
- **Quick scan** and **Full scan**, which run in the background and pop
  up a notice when they finish (also in the tray menu)
- **More**: update definitions, open the threat history or Windows
  Security, and three extra protections that are off by default in
  Windows:
  - *Ransomware protection* (controlled folder access): unknown apps
    can't change files in Documents, Pictures, Desktop and similar
    folders. If it blocks an app you trust, allow it in Windows Security.
  - *Block potentially unwanted apps*: adware, bundled toolbars, coin
    miners.
  - *Network protection*: blocks dangerous sites in every app, not only
    in Edge.

Scans run as you, with no prompt. Changing those protections shows a
Windows (UAC) prompt. If Tamper Protection or a work policy manages
Defender, the app says so and you change it in Windows Security instead.
It warns you if Defender's real-time protection gets turned off.

## Security checkup

The **Security checkup** card gives this PC one score out of 100 and a
grade (Excellent, Good, Needs work, At risk). **Open checkup** lists every
check, worst first, each with a plain-words reason and, where it's safe, a
button that fixes it or opens the right Windows page.

| Area | What it checks |
| --- | --- |
| Windows | This Windows version still gets security updates; updates installed in the last 40 days, not paused, no restart pending; Secure Boot; memory integrity |
| Protection | Windows Firewall on for every network; Defender real-time protection, definitions under 3 days old, Tamper Protection, potentially unwanted app blocking, network protection; SmartScreen; BitLocker or device encryption on the system drive |
| Risky settings | User Account Control at the Windows default or stricter; Remote Desktop off; old SMBv1 file sharing off; Guest account off; Remote Assistance off; file extensions shown; AutoPlay off |

Each check counts by how much it matters (Defender, firewall and updates
the most). A warning counts half; checks that don't apply to this PC, such
as BitLocker on Windows Home without device encryption, aren't counted.

**Fix N now** makes every safe change in one go, behind a single Windows
(UAC) prompt, through the small helper `checkup-fix.ps1`. It leaves out
changes that might break something you use: turning off Remote Desktop or
SMBv1 asks about each one, and things only you can change (Tamper
Protection, BitLocker, Secure Boot, memory integrity, installing updates)
open the right Windows page instead. Showing file extensions and turning
off AutoPlay only change your own account, so they need no prompt.

The checkup runs shortly after the app starts and every 6 hours. If
something that passed before now fails (for example the firewall was
turned off), the app tells you. The latest result and a short score
history are kept in `%APPDATA%\FierSec\checkup.json`.

## Updates

When a new version is out, the app shows a notification and a green
**Update to x.y.z** link at the bottom of its window. Click it, say yes to
the Windows prompt, and FierSec updates in place: settings, password and
blocking stay as they are, and the app reopens by itself. **Check for
updates** in the same spot checks right away; it also checks by itself
every 12 hours.

Updates come from this repo's GitHub Releases. The app checks each
download against the SHA-256 published with it before running it.

For maintainers: bump `windows/VERSION` in a pull request. When it's
merged to main, GitHub Actions builds the installer and publishes the
release.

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

Installed with the installer: remove **FierSec Genesis** in
**Settings > Apps**. That removes everything and puts your DNS back.

Installed by hand, to remove only the app:

```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall-gui.ps1
```

This only removes the tray app. Blocking and the VPN keep working.

## Why PowerShell

The app is plain PowerShell with Windows Forms, which every Windows PC
already has. There's nothing to download or compile, no unsigned `.exe`
for SmartScreen to warn about, and you can read every line of what it
does. If it outgrows this, the same design ports to a small C# app.
