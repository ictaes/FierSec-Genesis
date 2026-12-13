# FierSec Genesis browser extension

Manifest V3 extension for Chromium browsers (Opera, Chrome, Edge, Brave).
No build step: load this folder with **Load unpacked**. What it does, how
to install it and how it talks to the FierSec app:
[docs/browser-extension.md](../docs/browser-extension.md).

| File | What it does |
| --- | --- |
| `manifest.json` | Permissions, and the `key` that fixes the extension ID that `windows/gui/native-host.json` allows |
| `background.js` | Rules, site pause, blocked-site pages, download checks, the link to the app |
| `shared.js` | Settings defaults and helpers |
| `rules/ads.json` | In-page ad and tracker blocking rules |
| `content/cosmetic.js` | Hides ad spaces and cookie banners |
| `popup/` | Toolbar popup |
| `pages/blocked.*` | Page shown when FierSec blocked a site |

Keep `version` in `manifest.json` equal to `windows/VERSION`; CI checks it.
