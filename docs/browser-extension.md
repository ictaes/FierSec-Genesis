# FierSec browser extension

A companion extension for Opera, Chrome, Edge and Brave (any Chromium
browser). FierSec's DNS blocking already works in every browser; the
extension adds what DNS can't do from outside the page.

## What it does

- **Blocks ads and trackers inside pages.** DNS blocking can only block
  whole domains. The extension also blocks ad and tracking addresses on a
  site's own domain (for example YouTube's ad stats, Facebook's tracking
  pixel and `/pagead/` scripts), plus the big ad networks loaded by other
  sites. The number on the toolbar icon is how many it blocked on the
  current page.
- **Hides empty ad spaces** that are left behind when an ad is blocked.
- **Hides cookie banners** from the common consent platforms (OneTrust,
  Cookiebot, Quantcast, Didomi, Usercentrics and others) and gives the page
  its scrolling back. Hiding a banner accepts nothing, so sites that follow
  the rules treat it as "no consent".
- **Explains blocked sites.** When a page won't load because FierSec
  blocked its domain, you get a FierSec page saying why and which list
  blocked it, instead of the browser's "can't be reached" error. Dangerous
  sites (malware, phishing, scams) get a red warning with only a "Go back"
  button. For ad and tracker domains, for example a shopping link that goes
  through a tracker, you can pause FierSec for 5 minutes and open it.
- **Offers to check risky downloads.** When you download a program,
  script, archive, disk image or macro document, a notification offers to
  open it in the FierSec file checker (Microsoft Defender, plus VirusTotal
  by fingerprint if you've added a key). The popup lists your last few
  risky downloads with a **Check** button too.
- **Popup:** whether FierSec is protecting the PC, how many lookups it
  blocked in the last 24 hours, pause buttons (5 min, 15 min, 1 hour) or
  **Turn blocking back on**, a switch to turn the extension off for the
  current site, and a link that opens the FierSec app.

Turning the extension off for a site only stops the extension's own
blocking there. FierSec still blocks ad, tracker and dangerous domains for
the whole PC; use **Pause** for that.

During Liminary Attack Mode the extension can't pause blocking. Use the
FierSec app.

## Install

The extension comes with FierSec Genesis 0.1.22 and later. Browsers only
install extensions from their stores by themselves, so add it once by hand.

Browsers need to write into an unpacked extension's folder, so they can't
load it from Program Files (Opera says "ads.json: Internal error while
parsing rules"). The FierSec app keeps a copy for you in
`%LOCALAPPDATA%\FierSec\Extension` (0.1.24 and later) and updates it each
time the app starts.

1. Right-click the FierSec shield in the tray and choose **Add the browser
   extension...**. It opens the folder and puts its path on your clipboard.
2. Go to `opera://extensions` (or `chrome://extensions`,
   `edge://extensions`, `brave://extensions`).
3. Turn on **Developer mode** (top right).
4. Click **Load unpacked** and choose
   `C:\Users\<you>\AppData\Local\FierSec\Extension` (paste the path).
5. In Opera, click the puzzle icon in the toolbar and pin **FierSec Genesis**.
6. Restart the browser once so it can reach the FierSec app.

When FierSec updates, the app updates that folder. The browser picks the
changes up when it restarts, or when you click the reload arrow on the
extension's card.

The extension is also on each
[release](https://github.com/ictaes/FierSec-Genesis/releases/latest) as
`FierSec-Extension-<version>.zip`, for loading on a PC without the app. It
still blocks in pages there, but the popup's FierSec parts, blocked-site
pages and download checks need the app.

## Opera's own features

- **Opera's ad blocker** can stay on. Both blocking the same ad does no
  harm. If a site breaks, try turning off one of them for that site.
- **Opera's built-in "VPN"** is a browser proxy run by Opera. While it's on,
  Opera's servers look up addresses instead of your PC, so FierSec's DNS
  blocking (including malware and phishing blocking) doesn't apply to
  Opera. The extension's in-page blocking still works. To keep FierSec's
  protection, leave Opera's VPN off and use FierSec's WireGuard VPN.
- **Secure DNS (DNS-over-HTTPS)** in Opera's settings also skips FierSec.
  FierSec turns it off by policy for Chrome, Edge and Brave, but Opera
  doesn't follow those policies, so turn it off yourself in
  `opera://settings` (search for "DNS"). FierSec's encrypted DNS list
  blocks the common DoH servers, so Opera usually falls back to FierSec
  anyway.

## How it talks to the app

The extension never sees the AdGuard Home password. It asks the app
through the browser's *native messaging*: the browser starts
`native-host.cmd` (which runs `native-host.ps1`) as your normal user, and
that script reads the panel login the same way the FierSec app does
(encrypted for your Windows account) and talks to AdGuard Home on
`127.0.0.1` itself.

- The installer registers `native-host.json` under
  `HKLM\SOFTWARE\Google\Chrome\NativeMessagingHosts\com.fiersec.genesis`
  (read by Chrome, Opera and Brave) and the matching Edge key. The files
  are in Program Files, so only Administrators can change them.
- Only FierSec's extension ID (`bdhhplkkgohkkcdccfaclilikamfbgga`, fixed by
  the `key` in `manifest.json`) may connect. The script checks the caller
  again itself.
- It answers only fixed requests: status, pause (5, 15 or 60 minutes,
  never during Attack Mode), resume, "why is this host blocked", open the
  file checker on a downloaded file, and open the app. It can't change
  blocklists, add allow rules or read your browsing.
- Problems are logged to `%LOCALAPPDATA%\FierSec\native-host.log`.

## Permissions it asks for

| Permission | Why |
| --- | --- |
| Read and change data on all websites | Hiding ad spaces and cookie banners needs a small script in each page. It only adds CSS; it doesn't read or send page content. |
| Block content on any page (declarativeNetRequest) | In-page ad and tracker blocking. The browser does the matching; the extension never sees your requests. |
| Communicate with cooperating native applications | Talking to the FierSec app. |
| Manage your downloads | Offering to check risky downloads. |
| Display notifications | The "check this download?" notification. |
| Read your browsing history (webNavigation) | Noticing when a page fails to load, to check whether FierSec blocked it. Nothing is stored. |

Settings stay in the browser's local extension storage. Nothing is sent
anywhere except to the FierSec app on your PC.

## Not done yet

- Publishing to the Opera add-ons site and the Chrome Web Store, so it
  installs and updates without Developer mode. That needs a developer
  account in your name, and the store's extension ID would have to be added
  to `native-host.json`.
- Firefox.
- Larger in-page filter lists (such as EasyList) and per-site cosmetic
  rules. The current rules are a small hand-picked set, to avoid breaking
  sites.
