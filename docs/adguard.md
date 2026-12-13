# Managing ad blocking

AdGuard Home is set up automatically on first start: your admin login,
encrypted upstream DNS (Quad9 and Cloudflare over HTTPS), and HaGeZi's
blocklists: Multi Pro (ads and trackers), Threat Intelligence Feeds (malware,
phishing and scams) and Encrypted DNS (stops apps skipping the filter). The
Threat Intelligence list is the Medium version, which needs about 1 GB of RAM.

Open the panel at **http://10.13.13.1** while connected to the VPN. It isn't
reachable from the internet.

## Common tasks

- **A site is broken:** open *Query Log*, find the blocked request and click
  *Unblock*. Or add `@@||example.com^` under *Filters > Custom filtering rules*.
- **Block something extra:** add `||example.com^` to the custom rules.
- **Add or remove blocklists:** *Filters > DNS blocklists*. A blocklist that
  failed to download on first start (for example, a network hiccup) can be
  added here by hand.
- **Pause blocking:** the *Disable protection* button on the dashboard.

## Settings in `.env`

`UPSTREAM_DNS`, `BOOTSTRAP_DNS` and `BLOCKLISTS` only apply on the first
start. After that, change them in the panel. To start over completely, stop
the container and delete `data/adguard/`.
