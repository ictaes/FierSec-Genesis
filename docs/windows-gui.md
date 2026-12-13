# FierSec app for Windows

A small Windows app that lives in the system tray (the shield next to the
clock). Click the shield to open it; right-click for a quick menu. The
window follows Windows light or dark mode.

| Shield | Meaning |
| --- | --- |
| Green, tick | You're protected |
| Amber, pause bars | Paused, or Windows is using normal DNS for a while (Wi-Fi login pause or failsafe) |
| Red, cross | Blocking is off, or the blocking service stopped |
| Red, exclamation mark | Liminary Attack Mode is on |
| Grey, dash | Checking, or it needs your AdGuard Home password |

From the window or the tray menu you can:

- turn blocking off and on (it asks first before turning it off)
- pause blocking for 5 minutes, 30 minutes or an hour
- see blocked lookups, malware and phishing sites stopped, and total
  lookups in the last 24 hours, plus the five most blocked domains
- connect and disconnect the WireGuard VPN
- open the AdGuard Home panel
- see which apps are online and block any of them, with an alert the
  first time a new app connects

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

## Blocklists

**Blocklists...** in the tray menu shows each list AdGuard Home uses, when
it last really updated, and how much it overlaps the lists above it.

- **Updates:** AdGuard Home downloads every list again every 12 hours
  (FierSec sets this and puts it back if it's changed to longer or
  "never"). HaGeZi's lists change several times a day and say they expire
  after 8 hours. **Update now** downloads them straight away.
- **Checking it worked:** AdGuard Home marks a list as updated even when
  the download fails, so FierSec reads the date the list's own maintainer
  wrote into it instead. A task (`\FierSec\Blocklists`, as SYSTEM) does
  this at startup, on network changes and every 6 hours. If a list is
  more than 48 hours old, the app forces a refresh (at most every 6
  hours) and warns you once a day until it recovers. The weekly report
  shows how many new versions each list got.
- **Overlap:** about 7% of the entries in the three default lists repeat
  each other (mostly malware domains that are in both Multi Pro and
  Threat Intelligence). AdGuard Home indexes a repeated domain once, so
  these are left alone: rewriting the HaGeZi lists locally would save
  only a few MB and lose the per-list names in the panel and Ask FierSec.
- **OISD Big (optional):** about three quarters of OISD Big is already in
  the HaGeZi lists. Turning it on (one UAC prompt) downloads it, keeps
  only the domains the other enabled lists don't block (exactly or through
  a parent domain), and loads that as a local list called "OISD Big
  (extras only)". It's rebuilt every 12 hours. Only plain block rules are
  kept, so it can never unblock anything. HaGeZi advises against stacking
  big lists, so expect a few more broken sites; turn it off in the same
  window.

The task writes what it found to
`C:\Program Files\FierSec\Status\blocklists.json` (readable by users,
writable only by Administrators and SYSTEM) and logs to
`C:\Program Files\FierSec\blocklists.log`.

## Weekly report

Once a week FierSec pops up a notice with a short summary. Click it, or
**Weekly report** in the window or the tray menu, to see:

- **Ad and malware blocking:** how many lookups were blocked, split into
  ads and trackers, malware and phishing, and adult sites, the most blocked
  domains, and how long blocking was off, paused or on normal DNS
- **Microsoft Defender:** threats found and whether they were dealt with,
  scans that finished, last full scan, how fresh the virus definitions are,
  and whether real-time protection is on
- **VPN:** how long it was connected (and what share of the time), how
  many times, and how often it dropped without you asking
- **Fixed and alerts:** things FierSec fixed or noticed, like the blocking
  service being restarted, a Defender protection turned on, or FierSec
  being updated

The drop-down at the top switches between the last 7 days up to now and
the last 12 saved weekly reports.

It all stays on your PC, in `%LOCALAPPDATA%\FierSec\report`. AdGuard Home
only keeps 24 hours of stats, so the app saves its hourly numbers every
10 minutes and adds them up. That means days when the PC was off or the
app wasn't running are missing, and the report says so. Data older than
35 days is deleted.

For developers: other parts of the app can add to the report with
`Add-ReportEvent "fixed" "..."` (or `"problem"`), or add a whole section
with `Register-ReportSection`. See the top of `gui/report.ps1`.

## Apps and firewall

The **Apps and firewall** card shows how many apps are online, how many
you've blocked, and any new ones waiting for you. Click **Apps** (or
**Apps using the internet...** in the tray menu) to see every app with an
internet connection right now: its name, who signed it, how many
connections it has and the addresses it's talking to.

- **Block** stops the app reaching the network, in and out, with a
  Windows Firewall rule. If it's running, FierSec offers to close it,
  because connections it already had open can carry on until it restarts.
- **Allow** (or **Unblock**) marks it as fine, or removes the block.
- **Unblock all** removes every block FierSec made.

Each block or unblock asks Windows for permission. The rules are in the
group *FierSec Apps* in Windows Defender Firewall > Advanced settings, and
the uninstaller removes them. Pausing blocking doesn't lift them. FierSec
won't block parts of Windows, Defender, AdGuard Home or WireGuard, since
that would cut off your internet or your protection. If Windows Firewall
is off, the card turns red and offers to turn it back on, because blocks
don't work without it.

**New-app alerts.** The first time an app FierSec hasn't seen goes online,
a small pop-up in the corner says who made it (or that it isn't signed) and
asks **Block**, **Allow** or **Decide later**. It doesn't take the keyboard,
so a key you were typing can't press a button. On the first start, apps
already online are noted quietly. Unanswered alerts stay marked *New* in
the Apps window. Turn alerts off there with the checkbox.

Limits: FierSec checks every 5 seconds, so a program that connects for
only a moment can be missed, and the alert comes after the program has
already connected. It watches TCP connections, which nearly every app
uses. Your choices are saved in `%APPDATA%\FierSec\apps.json`.

## Liminary Attack Mode

For when malware is already on your PC. Open it with the big red button
at the bottom of the window, or from the tray menu.

**Starting it** (one Windows prompt):

- Cuts the PC off from the internet and your network. Windows Firewall
  turns on for every network type, blocks every incoming connection, and
  blocks every outgoing one except Microsoft Defender (updates and cloud
  checks), FierSec's DNS and DHCP. Every firewall "allow" rule that was
  on is turned off and written down. The network adapters restart, which
  cuts connections that were already open. Then FierSec tries to reach the
  internet itself: if that works, it tells you to unplug the network.
- Disconnects the VPN, and stops it reconnecting by itself.
- Turns on ransomware protection (controlled folder access), and turns
  off AutoPlay and AutoRun, so a USB drive plugged in can't start
  anything by itself. Both go back to how they were when it ends.
- Starts a Defender full scan. While it's on, a quick scan runs every 2
  hours, and Update Defender uses Defender's direct download from
  Microsoft.
- Adds **End Liminary Attack Mode** to the Start menu, in case the app
  won't open.

**While it's on**, the window has:

- **Programs**: what's running, with the suspicious ones flagged (not
  signed, pretending to be a Windows program, running from Temp,
  Downloads or another shared folder, a file less than a week old, or
  started during Attack Mode). **Stop** ends a program. **Quarantine**
  stops it, blocks it in the firewall and moves the file to
  `C:\Program Files\FierSec\Quarantine`, where nothing can run. **Check
  file** opens the Defender + VirusTotal checker (VirusTotal can't be
  reached while isolated, so only Defender runs).
- **Startup**: what starts with Windows (Run keys, Startup folders,
  scheduled tasks, non-Microsoft services), flagged the same way. Turn
  any off, and back on later.
- **Settings check**: settings malware likes to change, compared with
  what FierSec sets up itself: DNS that doesn't go through FierSec, a
  hosts file with entries, a proxy (yours or Windows'), firewall rules
  letting an unsigned or oddly placed program through or opening every
  port, AdGuard Home upstream servers that aren't FierSec's, and custom
  rules that let domains past the blocklists. **Fix** puts each one back;
  **Keep as is** is for ones you set up yourself.
- **Quarantine**: restore a file, or delete it for good.
- **If it's bad**: what to do, in order: emergency shutdown if files are
  being encrypted, the Offline scan, changing passwords from another
  device, calling your bank, and when to reset Windows instead.
- **Timeline**: every event of each Attack Mode session, in order:
  firewall changes, flagged programs (with their SHA-256), startup
  changes, settings found and fixed, Defender scans and detections (threat
  name, files, what Defender did), quarantine, and every restore step.
  Pick a session and **Export** it as an HTML report, plus a `.json` and
  a `.csv` with the same events for other tools. Your user name, profile
  folder and PC name are hidden in exports unless you untick the box.

The timeline comes from two logs: `C:\Program Files\FierSec\AttackMode\events.jsonl`
(changes made with Administrator rights; only Administrators can edit it)
and `%LOCALAPPDATA%\FierSec\attack-events.jsonl` (what the app saw and
did). Each line holds a hash of the line before, so an edited or deleted
line breaks the chain, and the timeline and report say which log is
intact. That shows tampering but can't prevent it: malware with
Administrator rights could rewrite a whole log.

FierSec keeps checking every minute: new suspicious programs, new startup
entries, Defender finding something, and anything undoing the isolation
(click **Re-apply isolation** if so). Each pops up a notice.

**Offline scan** restarts the PC and runs Microsoft Defender Offline,
which scans before Windows loads. **Emergency shutdown** turns the PC
off at once. Both ask first. Attack Mode stays on through a restart.

**Ending it** (one Windows prompt) turns the written-down firewall rules
back on, removes Attack Mode's own rules, and reconnects the VPN if it was
on. It doesn't trust the saved settings blindly, since malware may have
changed them before you started Attack Mode: the firewall always ends up
on and blocking incoming connections, and firewall rules flagged in
Settings check stay off unless you chose Keep. Anything else you changed
meanwhile (like blocking an app) is kept. You choose whether ransomware
protection stays on. If FierSec can't put the firewall back rule by rule,
it imports the whole policy it exported at the start, from
`C:\Program Files\FierSec\AttackMode\firewall-before.wfw`.

If the app won't open, use Start menu > **End Liminary Attack Mode**, or
in PowerShell as Administrator:

```powershell
powershell -ExecutionPolicy Bypass -File "C:\Program Files\FierSec\Gui\fiersec-admin.ps1" -Action attack-off -Value on
```

It never stops or quarantines Windows' own critical programs (anything
Windows marks critical, signed Windows programs in the Windows folder),
Defender, FierSec or WireGuard. Both the window and the admin side check
this.

**Its limits.** Attack Mode contains a threat and helps you clean up, but
it can't promise the PC is clean. Malware with Administrator rights can
hide from, or undo, anything running on the same PC, FierSec included.
If Defender keeps finding things, or you're not sure, back up your own
files and reset Windows (Settings > System > Recovery > Reset this PC >
Remove everything).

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

## Check a file

Not sure about a download? Right-click it in Explorer and choose
**Check with FierSec** (on Windows 11, it's under **Show more options**).
You can also drop a file on the FierSec window, or use **Check a file...**
in the tray menu or the Defender card's **More** menu.

Two checks run at once, and the window sums them up in one verdict:

- **Microsoft Defender** scans the file on this PC. Nothing is sent
  anywhere, and it works with no setup.
- **VirusTotal** says what 70+ antivirus engines think of the file. Only
  the file's SHA-256 fingerprint is sent, never the file itself.

VirusTotal needs your own free API key: sign up at
[virustotal.com](https://www.virustotal.com/gui/join-us) and copy the key
from your profile menu (**API key**). FierSec asks for it the first time
and keeps it encrypted with your Windows account (DPAPI) in
`%APPDATA%\FierSec\virustotal.json`. Skip it and you still get the
Defender scan; add it later with **VirusTotal key** in the checker window.
Free keys allow 4 checks a minute and 500 a day, for personal use.

If VirusTotal has never seen a file, you can choose **Upload...**. It
warns you first, because VirusTotal keeps uploaded files and its paying
customers can download them: only upload programs and installers, never
documents, photos or anything personal. FierSec sends the file under a
neutral name, so your file name isn't shared. Files up to 650 MB.

## Open in Windows Sandbox

Want to try a program you aren't sure about? Right-click it and choose
**Open in Windows Sandbox** (on Windows 11, under **Show more options**).
It opens in a throwaway Windows desktop, and everything it did is erased
when you close that window.

FierSec sets the sandbox up to be careful:

- it gets a read-only copy of that one file, and none of your other files
- no internet inside, unless you tick **Allow internet** first (some
  installers need it, but malware could then reach your home network)
- clipboard, printers, microphone, camera and graphics acceleration are off

Windows Sandbox comes with Windows Pro, Enterprise and Education, not
Home, so the menu entry only appears on those. If it's turned off,
FierSec offers to turn it on (a Windows prompt, then a restart). Windows
runs one sandbox at a time.

## Ask FierSec (optional add-on)

If you install the separate **Ask FierSec** add-on, an **Ask FierSec**
link appears in the window (next to the Wi-Fi link) and in the tray menu,
and clicking a domain under *Most blocked* asks why it was blocked.
Without the add-on none of this shows. See [assistant.md](assistant.md).

## VPN

The app connects and disconnects the tunnel that `setup-vpn.ps1` made
(called `FierSec`). If you only imported a tunnel in the WireGuard app
instead, put its name in **Settings**.

If auto-connect is set up, your click wins until the PC joins a different
network. Then auto-connect takes over again. Disconnecting asks first,
because on public Wi-Fi it leaves your browsing visible to that network.

**VPN rules** lets chosen sites skip the VPN (split tunneling). It needs
the automatic setup from `setup-vpn.ps1`; see
[windows-local.md](windows-local.md#letting-some-sites-skip-the-vpn-split-tunneling).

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
