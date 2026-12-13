# FierSec Genesis

A personal VPN with built-in ad and tracker blocking, in one container.

FierSec Genesis bundles [WireGuard](https://www.wireguard.com/) and
[AdGuard Home](https://github.com/AdguardTeam/AdGuardHome). Every device on
the VPN uses AdGuard Home for DNS, so ads and trackers are blocked with no
extra software on the device. On first start it sets everything up by
itself: keys, client configs, admin login, encrypted DNS and blocklists.

Only the WireGuard port is open to the internet. DNS and the AdGuard Home
panel are only reachable from inside the VPN.

## Install

You need a Linux server (a cheap VPS works) with Docker, and UDP port 51820
open in its firewall.

```sh
git clone <this repo> && cd FierSec-Genesis
cp .env.example .env    # set SERVER_URL to the server's public IP
docker compose up -d --build
docker compose logs     # shows client QR codes, and the admin password if generated
```

Then connect your PC: [docs/windows-client.md](docs/windows-client.md).

| What | Where |
| --- | --- |
| Client configs | `data/wireguard/peers/<name>/<name>.conf` |
| Ad blocking panel | http://10.13.13.1 (on the VPN) |
| Add a device | add a name to `PEERS` in `.env`, then `docker compose up -d` |

More: [docs/adguard.md](docs/adguard.md).

## How it works

- `Dockerfile` builds one Ubuntu image with WireGuard tools, wireguard-go
  (used only if the host kernel lacks WireGuard) and AdGuard Home, checked
  against its published SHA-256.
- `rootfs/usr/local/bin/fiersec.sh` creates keys and client configs, brings
  up the VPN at `10.13.13.1`, then starts AdGuard Home and configures it
  through its API on first run.
- Everything that must persist lives in `data/` (git-ignored).

## Roadmap

1. One-container VPN with ad blocking (this version)
2. Small FierSec dashboard: VPN status, devices and blocking stats in one page
3. Fork the Windows client (renamed) with an ad blocking switch and stats
