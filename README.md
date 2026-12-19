# FierSec Genesis

Safety for your Windows PC in one app: ad, tracker, malware and phishing
blocking for every app, encrypted DNS, a WireGuard VPN for public Wi-Fi,
Microsoft Defender controls, a per-app firewall and a mode for cleaning up
an active infection.

Everything runs on your own PC. There's no FierSec account, no cloud
service and no telemetry.

FierSec Genesis is about **safety, not anonymity**. It stops bad sites and
keeps public Wi-Fi from seeing or tampering with your traffic, but it
doesn't hide who you are from the sites you visit.

## Features

### Ad, tracker, malware and phishing blocking

[AdGuard Home](https://github.com/AdguardTeam/AdGuardHome) runs as a
background service on your PC, and Windows uses it for every DNS lookup,
so blocking works in every app, not only the browser.

- **Blocklists:** [HaGeZi](https://github.com/hagezi/dns-blocklists) Multi
  Pro for ads and trackers, HaGeZi Threat Intelligence Feeds (Medium) for
  malware, phishing and scams, plus AdGuard safe browsing. Lists refresh
  every 12 hours, and the app warns you if one stops updating. OISD Big
  can be added on top, minus everything the HaGeZi lists already block.
- **Encrypted DNS:** lookups go to Quad9 and Cloudflare over HTTPS, so your
  internet provider and public Wi-Fi can't see or change them.
- **No way around it:** browsers' own secure DNS is turned off by policy,
  the firewall blocks plain DNS and DNS-over-TLS leaving the PC, and the
  HaGeZi encrypted DNS list blocks other DNS servers, so apps can't quietly
  skip the filter.
- **Self-healing:** if AdGuard Home stops, Windows restarts it. If it stays
  down, a watchdog switches you back to normal DNS so your internet keeps
  working, then switches back when it recovers.
- **Pause and Wi-Fi login help:** pause blocking for 5 minutes to an hour,
  or use normal DNS for 5 minutes so a hotel or cafe login page loads.

### VPN

- Connect and disconnect a [WireGuard](https://www.wireguard.com/) tunnel
  from the app.
- **Auto-connect** on any Wi-Fi that isn't on your trusted list, or keep it
  on everywhere.
- **Kill switch:** nothing leaks around the tunnel, including while it
  reconnects.
- **VPN rules (split tunneling):** let chosen sites, IP ranges or local
  devices such as printers skip the VPN, with FierSec's own firewall kill
  switch still in place.

The VPN needs a WireGuard server to connect to. This repo includes one you
can run at home (see [Optional VPN server](#optional-vpn-server)), or you
can import a tunnel from any WireGuard provider.

### Works with NordVPN

Already pay for NordVPN? FierSec spots when the NordVPN app is connected
(NordLynx or OpenVPN) and works alongside it, on its own NordVPN page:

- Shows "Protected by NordVPN" on the Protection page, in the tray and in
  the weekly report.
- Keeps its own VPN, auto-connect and kill switch out of the way while Nord
  is connected, so the two don't fight. Turning FierSec's VPN on by hand
  still works, after a warning.
- Keeps ads blocked: Nord's app gives its connection Nord's own DNS, which
  skips the blocker. FierSec points it back at the local blocker (a "Fix
  now" button, and automatically within a couple of minutes), warns you if
  it can't, and walks you through setting Nord's Custom DNS.

FierSec only looks at which network adapters are connected. It never signs
in to Nord. Not affiliated with Nord Security.

### The FierSec app

A tray app (the shield next to the clock) that shows at a glance whether
you're protected, and brings everything together in one window:

- **Blocking stats:** blocked lookups, malware and phishing stopped, and
  the most blocked domains in the last 24 hours.
- **Microsoft Defender:** status, definition age, last scan, recent
  threats, quick and full scans, and switches for ransomware protection,
  potentially unwanted app blocking and network protection. FierSec works
  alongside Defender; it isn't an antivirus.
- **Apps and firewall:** see which apps are online and block any of them
  with a Windows Firewall rule. The first time a new app connects, a pop-up
  asks whether to block or allow it.
- **Security checkup:** a score out of 100 for Windows updates, firewall,
  Defender, SmartScreen, encryption and risky settings, with one-click fixes
  for the safe ones.
- **Weekly report:** blocking, Defender, VPN and fixes from the past week.
- **Standard or maximized:** maximize the window from the sidebar or the
  title bar for more room; FierSec remembers which you used.
- **About FierSec:** what the app does, the version you have, links to
  this repo, release notes and issues, and the open source projects it's
  built on. It's in the sidebar and the tray menu.
- **Updates:** FierSec checks this repo's
  [Releases](https://github.com/ictaes/FierSec-Genesis/releases) every 12
  hours, verifies each download against its published SHA-256, and updates
  in place.

### Check a file

Right-click any file and choose **Check with FierSec** (on Windows 11,
under **Show more options**):

- **Microsoft Defender** scans it on your PC.
- **VirusTotal** reports what 70+ antivirus engines think of it. Only the
  file's SHA-256 fingerprint is sent, never the file, unless you choose to
  upload it. This needs your own free VirusTotal API key and is optional.

**Open in Windows Sandbox** (Windows Pro, Enterprise and Education) runs a
program you aren't sure about in a throwaway Windows desktop, with only a
read-only copy of that file, no internet unless you allow it, and no
clipboard, printers, microphone or camera.

### Liminary Attack Mode

For when malware is already on your PC. One click (and one Windows prompt):

- **Isolates the PC:** Windows Firewall blocks all incoming connections and
  every outgoing one except Defender, DNS and DHCP. The VPN disconnects.
- **Locks things down:** ransomware protection on, AutoPlay and AutoRun
  off, and a Defender full scan, with quick scans every 2 hours after that.
- **Helps you clean up:** flags suspicious programs and startup entries,
  lets you stop or quarantine them, and checks settings malware likes to
  change (DNS, hosts file, proxy, firewall rules, blocklist exceptions).
- **Keeps a timeline** of everything that happened, hash-chained so edits
  show, exportable as HTML, JSON or CSV with your user and PC names hidden.
- **Ends safely:** puts your firewall back without trusting settings that
  may have been tampered with. There's a Start menu shortcut to end it if
  the app won't open.

It contains a threat and helps you clean up, but it can't promise the PC
is clean. If Defender keeps finding things, back up your files and reset
Windows.

### Browser extension

An extension for Opera, Chrome, Edge and Brave that adds what DNS blocking
can't do from outside the page: blocks ad and tracker addresses on a
site's own domain, hides empty ad spaces and cookie banners (accepting
nothing), shows a clear warning page when FierSec blocks a dangerous site,
and offers to check risky downloads with the file checker. Its popup shows
FierSec's status and can pause blocking. It talks to the app without ever
seeing the panel password. It's installed with the app; add it to your
browser once from the tray menu's **Add the browser extension...**. See
[docs/browser-extension.md](docs/browser-extension.md).

### Ask FierSec (optional add-on)

A small AI assistant that runs **on your PC** and answers questions like
"why is this site blocked?" or "when did Defender last stop malware?". It
can only read, never change settings, and nothing leaves your PC. It's a
separate download (about 2.5 GB with the model), so the main app stays
small. See [docs/assistant.md](docs/assistant.md).

## Install

1. Download `FierSecGenesis-Setup.exe` from the latest
   [release](https://github.com/ictaes/FierSec-Genesis/releases/latest).
2. Run it. The installer isn't code-signed, so Windows SmartScreen may say
   "Windows protected your PC". Click **More info**, then **Run anyway**.
   You can check the download against the `.sha256` file in the same
   release.
3. It installs blocking and the app in one go, then shows your AdGuard Home
   password once. Save it; the app already knows it.
4. Restart your browsers so they pick up the new DNS settings.

To check it works, `nslookup doubleclick.net` should answer `0.0.0.0`.

To set up the VPN, see
[docs/windows-local.md](docs/windows-local.md#vpn-for-public-wi-fi-optional).
To install by hand from PowerShell scripts instead of the installer, see
[docs/windows-local.md](docs/windows-local.md).

**Uninstall:** remove **FierSec Genesis** in **Settings > Apps**. That puts
your DNS, browser and firewall settings back and removes AdGuard Home.

### Requirements

- Windows 10 or 11, with an Administrator account for installing.
- Microsoft Defender as your antivirus, for the Defender features.
- Windows Firewall on, for app blocking, the split tunneling kill switch
  and Attack Mode.
- About 1 GB of free memory for the blocklists.
- Optional: [WireGuard for Windows](https://www.wireguard.com/install/) and
  a WireGuard server for the VPN; a free VirusTotal API key for file
  checks; Windows Pro, Enterprise or Education for Windows Sandbox.

### Testing status

The core blocking, app and installer run on Windows. Several newer
features (the per-app firewall, security checkup, split tunneling and
Liminary Attack Mode, the browser extension's link to the app, NordVPN
support and the maximized window) have been checked for correctness but haven't been
tested on many real Windows setups yet. Please
[open an issue](https://github.com/ictaes/FierSec-Genesis/issues) if
something doesn't work.

## Privacy

- DNS lookups, blocking stats, reports, checkups and Attack Mode logs stay
  on your PC. The AdGuard Home panel only listens on `127.0.0.1`.
- Lookups leave your PC only as encrypted DNS to Quad9 and Cloudflare.
- File checks send only a SHA-256 fingerprint to VirusTotal, and only if
  you've added a key. Uploading a file is a separate choice that warns you
  first, because VirusTotal keeps uploaded files.
- The updater only contacts GitHub to look for and download releases.
- Ask FierSec runs its AI model on your PC and downloads the model once
  from Hugging Face.
- Passwords and API keys are encrypted with your Windows account (DPAPI).

## Optional VPN server

A Linux container with WireGuard and AdGuard Home in one image, for a
spare always-on machine at home, such as an old laptop. When you're on
public Wi-Fi, your PC connects to it, so that network can't see or tamper
with your traffic. Your traffic still leaves through your home connection,
so it doesn't make you anonymous.

You need Docker. On your router, forward UDP port 51820 to the machine, and
set `SERVER_URL` to your home's public IP or a dynamic DNS name.

```sh
git clone https://github.com/ictaes/FierSec-Genesis.git && cd FierSec-Genesis
cp .env.example .env    # set SERVER_URL
docker compose up -d --build
docker compose logs     # shows client QR codes, and the admin password if generated
```

| What | Where |
| --- | --- |
| Client configs | `data/wireguard/peers/<name>/<name>.conf` |
| Ad blocking panel | http://10.13.13.1 (on the VPN) |
| Add a device | add a name to `PEERS` in `.env`, then `docker compose up -d` |

The `Dockerfile` builds an Ubuntu image with WireGuard tools, wireguard-go
(used only if the host kernel lacks WireGuard) and AdGuard Home, checked
against its published SHA-256. `rootfs/usr/local/bin/fiersec.sh` creates
keys and client configs, brings up the VPN at `10.13.13.1`, then sets up
AdGuard Home through its API. Everything that must persist lives in
`data/` (git-ignored). More: [docs/adguard.md](docs/adguard.md) and
[docs/windows-client.md](docs/windows-client.md).

## Documentation

| Topic | Doc |
| --- | --- |
| The FierSec app, in full | [docs/windows-gui.md](docs/windows-gui.md) |
| Blocking, VPN and split tunneling on Windows | [docs/windows-local.md](docs/windows-local.md) |
| Browser extension | [docs/browser-extension.md](docs/browser-extension.md) |
| Ask FierSec add-on | [docs/assistant.md](docs/assistant.md) |
| VPN server's AdGuard Home | [docs/adguard.md](docs/adguard.md) |
| Connecting a PC to the VPN server | [docs/windows-client.md](docs/windows-client.md) |

## For developers

The Windows side is plain PowerShell with Windows Forms, so there's nothing
to compile and you can read every line. The app runs as your normal user;
only the small helper `fiersec-admin.ps1` gets Administrator rights, one
click at a time.

| Folder | What's in it |
| --- | --- |
| `windows/` | Install, uninstall, watchdog and VPN scripts |
| `windows/gui/` | The FierSec app and its features |
| `windows/installer/` | NSIS installer (`build.sh` needs NSIS) |
| `extension/` | Browser extension (Manifest V3, no build step) |
| `assistant/` | Ask FierSec add-on and its installer |
| `Dockerfile`, `rootfs/` | Optional VPN server container |

To release, bump `windows/VERSION` in a pull request. When it's merged to
`main`, GitHub Actions checks that the scripts parse, builds the installer
and publishes the release.

## License

This repo doesn't have a license file yet, so by default no one else has
permission to reuse its code. The projects it downloads and uses keep their
own licenses, listed below.

## Credits

FierSec Genesis is built on these open source projects:

- [AdGuard Home](https://github.com/AdguardTeam/AdGuardHome) (GPL-3.0):
  DNS filtering and encrypted DNS.
- [WireGuard](https://www.wireguard.com/): the VPN, through WireGuard for
  Windows (MIT), wireguard-tools (GPL-2.0) and wireguard-go (MIT).
- [HaGeZi DNS blocklists](https://github.com/hagezi/dns-blocklists)
  (GPL-3.0): ad, tracker, threat and encrypted DNS lists.
- [Quad9](https://quad9.net/) and [Cloudflare](https://1.1.1.1/): encrypted
  DNS resolvers.
- [VirusTotal](https://www.virustotal.com/): file reputation lookups.
- [llama.cpp](https://github.com/ggml-org/llama.cpp) (MIT) and
  [Qwen3](https://huggingface.co/Qwen) (Apache-2.0): the Ask FierSec add-on.
- [NSIS](https://nsis.sourceforge.io/) (zlib): the Windows installers.

Microsoft Defender, Windows Firewall and Windows Sandbox are part of
Windows. FierSec isn't affiliated with any of these projects or companies.
