# FierSec Genesis

Ad, tracker, malware and phishing blocking for your PC, with an optional
private VPN.

FierSec Genesis has two parts:

1. **On your Windows PC** (`windows/`): AdGuard Home runs as a background
   service and Windows uses it for all DNS lookups. Ads, trackers, malware
   and phishing sites are blocked in every app, and DNS is encrypted.
   Install it with `FierSecGenesis-Setup.exe`, which also adds a tray app
   that shows whether you're protected, pauses blocking and connects the
   VPN: [docs/windows-gui.md](docs/windows-gui.md). Manual steps:
   [docs/windows-local.md](docs/windows-local.md).
   Optional add-on, downloaded separately: **Ask FierSec**, a small AI on
   your PC that answers questions like "why is this site blocked?":
   [docs/assistant.md](docs/assistant.md).
2. **Optional VPN server** (the container in this folder): WireGuard and
   AdGuard Home in one container. Run it on a spare Linux machine at home,
   such as an old laptop, and connect your PC to it when you're on public
   Wi-Fi, so nobody on that network can see or tamper with your traffic.

The VPN keeps you safe on untrusted networks. It doesn't make you
anonymous, because your traffic still leaves through your home connection.

# VPN server

## Install

You need an always-on Linux machine (a spare laptop works) with Docker.
On your router, forward UDP port 51820 to it, and set `SERVER_URL` to your
home's public IP or a dynamic DNS name.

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

1. One-container VPN with ad blocking, plus on-PC protection for Windows
   with bypass blocking, self-healing and VPN auto-connect (this version)
2. Small FierSec dashboard: VPN status, devices and blocking stats in one page
3. Windows tray app: status, pause button and blocked-today count
   (first version in `windows/gui`)
4. Safe auto-updates for AdGuard Home
