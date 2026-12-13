# Connecting your Windows PC to the VPN server

The easiest way is the automatic setup in
[windows-local.md](windows-local.md#vpn-for-public-wi-fi-optional): it
turns the VPN on by itself on public Wi-Fi.

To connect by hand instead:

1. Install the official WireGuard app for Windows from
   https://www.wireguard.com/install/
2. Copy `data/wireguard/peers/windows-pc/windows-pc.conf` from the server
   to your PC (for example with `scp`). Treat this file like a password.
3. In the WireGuard app, click **Import tunnel(s) from file** and pick it.
4. Click **Activate**.

Check that it works: `nslookup doubleclick.net` should answer `0.0.0.0` or `::`.
