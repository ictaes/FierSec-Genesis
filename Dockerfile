# FierSec Genesis: WireGuard VPN and AdGuard Home in one container.
# Uses the host kernel's WireGuard when it has it (Linux 5.6 or newer), and
# falls back to wireguard-go, the userspace version, when it doesn't.

FROM golang:1 AS wireguard-go
RUN CGO_ENABLED=0 go install golang.zx2c4.com/wireguard@latest

FROM ubuntu:24.04

ARG AGH_VERSION=v1.0.2
ARG TARGETARCH

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        wireguard-tools iptables iproute2 qrencode curl jq openssl \
        ca-certificates tzdata \
 && rm -rf /var/lib/apt/lists/* \
 && arch="${TARGETARCH:-amd64}" \
 && file="AdGuardHome_linux_${arch}.tar.gz" \
 && base="https://github.com/AdguardTeam/AdGuardHome/releases/download/${AGH_VERSION}" \
 && cd /tmp \
 && curl -fsSLO "${base}/${file}" \
 && curl -fsSL "${base}/checksums.txt" | grep " ./${file}\$" | sed "s| ./| |" | sha256sum -c - \
 && tar -xzf "${file}" \
 && install -m 0755 AdGuardHome/AdGuardHome /usr/local/bin/AdGuardHome \
 && rm -rf /tmp/*

COPY --from=wireguard-go /go/bin/wireguard /usr/local/bin/wireguard-go
COPY rootfs/ /
RUN chmod +x /usr/local/bin/*.sh

VOLUME /data
EXPOSE 51820/udp
ENTRYPOINT ["/usr/local/bin/fiersec.sh"]
