#!/bin/bash
# FierSec Genesis entrypoint.
# 1. Sets up WireGuard (server keys, one config per client) and brings it up.
# 2. Starts AdGuard Home as the DNS server for every VPN client.
# 3. On first run, configures AdGuard Home (admin login, encrypted upstream
#    DNS, blocklists) so there is no setup wizard.
set -euo pipefail

: "${SERVER_URL:?Set SERVER_URL to the public IP or domain of this server}"
SERVER_PORT="${SERVER_PORT:-51820}"
PEERS="${PEERS:-windows-pc}"
ADMIN_USER="${ADMIN_USER:-admin}"
UPSTREAM_DNS="${UPSTREAM_DNS:-https://dns.quad9.net/dns-query,https://cloudflare-dns.com/dns-query}"
BOOTSTRAP_DNS="${BOOTSTRAP_DNS:-9.9.9.9,1.1.1.1}"
# HaGeZi Multi Pro (ads, trackers), Threat Intelligence Feeds (malware,
# phishing, scams; Medium version, about 1 GB of RAM) and the encrypted DNS bypass list.
BLOCKLISTS="${BLOCKLISTS:-HaGeZi Pro|https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt,HaGeZi Threat Intelligence|https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.medium.txt,HaGeZi Encrypted DNS|https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/doh.txt}"

NET=10.13.13          # VPN subnet is $NET.0/24
GW="$NET.1"           # server address inside the VPN: DNS and admin panel
WG=/data/wireguard
AGH_WORK=/data/adguard/work
AGH_CONF=/data/adguard/conf/AdGuardHome.yaml

log() { echo "[fiersec] $*"; }

# ---------- WireGuard ----------
mkdir -p "$WG/peers" "$AGH_WORK" "$(dirname "$AGH_CONF")"
umask 077
if [ ! -f "$WG/server.key" ]; then
  log "Generating server keys"
  wg genkey | tee "$WG/server.key" | wg pubkey > "$WG/server.pub"
fi
SERVER_PUB=$(cat "$WG/server.pub")
OUT_IF=$(ip route show default | awk '{print $5; exit}')

cat > "$WG/wg0.conf" <<CONF
[Interface]
Address = $GW/24
ListenPort = 51820
PrivateKey = $(cat "$WG/server.key")
PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT; iptables -t nat -A POSTROUTING -s $NET.0/24 -o $OUT_IF -j MASQUERADE
PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT; iptables -t nat -D POSTROUTING -s $NET.0/24 -o $OUT_IF -j MASQUERADE
CONF

IFS=',' read -ra names <<< "$PEERS"
for raw in "${names[@]}"; do
  name=$(echo "$raw" | tr -cd 'A-Za-z0-9_-')
  [ -n "$name" ] || continue
  dir="$WG/peers/$name"
  if [ ! -d "$dir" ]; then
    used=$(cat "$WG"/peers/*/ip 2>/dev/null | sort -n | tail -1 || true)
    ip=$(( ${used:-1} + 1 ))
    [ "$ip" -le 254 ] || { log "No free VPN addresses left"; exit 1; }
    mkdir -p "$dir"
    echo "$ip" > "$dir/ip"
    wg genkey | tee "$dir/private.key" | wg pubkey > "$dir/public.key"
    wg genpsk > "$dir/preshared.key"
    log "Created client '$name' at $NET.$ip"
  fi
  ip=$(cat "$dir/ip")
  cat >> "$WG/wg0.conf" <<CONF

# $name
[Peer]
PublicKey = $(cat "$dir/public.key")
PresharedKey = $(cat "$dir/preshared.key")
AllowedIPs = $NET.$ip/32
CONF
  # Client config. ::/0 sends IPv6 into the tunnel too, so it can't leak.
  cat > "$dir/$name.conf" <<CONF
[Interface]
PrivateKey = $(cat "$dir/private.key")
Address = $NET.$ip/32
DNS = $GW

[Peer]
PublicKey = $SERVER_PUB
PresharedKey = $(cat "$dir/preshared.key")
Endpoint = $SERVER_URL:$SERVER_PORT
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
CONF
done

cp "$WG/wg0.conf" /etc/wireguard/wg0.conf 2>/dev/null || { mkdir -p /etc/wireguard; cp "$WG/wg0.conf" /etc/wireguard/wg0.conf; }
log "Starting WireGuard"
wg-quick up wg0

for dir in "$WG"/peers/*/; do
  name=$(basename "$dir")
  log "Client config for '$name' (saved at $dir$name.conf):"
  qrencode -t ansiutf8 < "$dir$name.conf" || true
done

# ---------- AdGuard Home ----------
first_run=false
[ -f "$AGH_CONF" ] || first_run=true

log "Starting AdGuard Home"
AdGuardHome -w "$AGH_WORK" -c "$AGH_CONF" --no-check-update &
AGH_PID=$!

shutdown() {
  log "Stopping"
  kill "$AGH_PID" 2>/dev/null || true
  wg-quick down wg0 || true
  exit 0
}
trap shutdown TERM INT

wait_for() { for _ in $(seq 1 60); do curl -fs -o /dev/null "$1" && return 0; sleep 1; done; return 1; }

if $first_run; then
  if [ -z "${ADMIN_PASSWORD:-}" ]; then
    ADMIN_PASSWORD=$(openssl rand -base64 18)
    log "No ADMIN_PASSWORD set. Generated one: $ADMIN_PASSWORD"
    log "Save it now, it won't be shown again."
  fi
  wait_for http://127.0.0.1:3000/control/install/get_addresses || { log "AdGuard Home did not start"; exit 1; }
  log "Configuring AdGuard Home"
  jq -n --arg u "$ADMIN_USER" --arg p "$ADMIN_PASSWORD" \
    '{web:{ip:"0.0.0.0",port:80}, dns:{ip:"0.0.0.0",port:53}, username:$u, password:$p}' \
    | curl -fsS -X POST -H 'Content-Type: application/json' -d @- \
        http://127.0.0.1:3000/control/install/configure
  wait_for http://127.0.0.1/ || { log "AdGuard Home did not come back on port 80"; exit 1; }
  api() { curl -fsS -u "$ADMIN_USER:$ADMIN_PASSWORD" -H 'Content-Type: application/json' -X POST "http://127.0.0.1/control/$1" -d "$2"; }
  api dns_config "$(jq -n --arg u "$UPSTREAM_DNS" --arg b "$BOOTSTRAP_DNS" \
    '{upstream_dns:($u|split(",")), bootstrap_dns:($b|split(","))}')"
  IFS=',' read -ra lists <<< "$BLOCKLISTS"
  for entry in "${lists[@]}"; do
    api filtering/add_url "$(jq -n --arg n "${entry%%|*}" --arg url "${entry#*|}" \
      '{name:$n, url:$url, whitelist:false}')" || log "Could not add blocklist ${entry%%|*}"
  done
  # Refresh lists twice a day (HaGeZi's say they expire after 8 hours).
  api filtering/config '{"enabled":true,"interval":12}' || log "Could not set the blocklist update interval"
  # HaGeZi Pro already covers AdGuard Home's own starter list.
  api filtering/remove_url '{"url":"https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt","whitelist":false}' \
    || log "Could not remove the AdGuard DNS filter"
  log "AdGuard Home is ready"
fi

log "Running. Admin panel: http://$GW (only reachable while connected to the VPN)"
wait "$AGH_PID"
