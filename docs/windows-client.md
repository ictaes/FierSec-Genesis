# Connecting your Windows PC

1. Install the official WireGuard app for Windows from
   https://www.wireguard.com/install/
2. On the server, copy your client config to your PC:
   `data/wireguard/peers/windows-pc/windows-pc.conf`
   (for example with `scp`). Treat this file like a password.
3. In the WireGuard app, click **Import tunnel(s) from file** and pick it.
4. Click **Activate**.

## Check that it works

- Visit https://ifconfig.me and confirm it shows the server's IP.
- Run `nslookup doubleclick.net` in a terminal. It should answer `0.0.0.0`
  or `::`, which means it was blocked.
- Open http://10.13.13.1 for the AdGuard Home panel and its query log.
