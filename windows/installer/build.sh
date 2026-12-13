#!/bin/sh
# Builds dist/FierSecGenesis-Setup.exe (version from ../VERSION unless given). Needs NSIS 3 (apt install nsis, or
# choco install nsis on Windows with Git Bash).
set -eu
cd "$(dirname "$0")"
VERSION="${1:-$(cat ../VERSION)}"
rm -rf stage dist
mkdir -p stage/gui dist
cp ../*.ps1 stage/
cp ../gui/*.ps1 ../gui/*.cmd ../gui/*.json ../gui/fiersec.ico stage/gui/
# The browser extension, installed next to the app so "Load unpacked" can
# point at it, and zipped on its own for the release page.
cp -r ../../extension stage/gui/Extension
rm -rf stage/gui/Extension/_metadata

# Bundle AdGuard Home (the version install.ps1 uses), checked against its
# published SHA-256, so installing doesn't depend on downloading it.
AGH=$(sed -n 's/^ *\[string\]\$Version = "\(v[0-9.]*\)".*/\1/p' ../install.ps1)
[ -n "$AGH" ] || { echo "Couldn't read the AdGuard Home version from install.ps1" >&2; exit 1; }
BASE="https://github.com/AdguardTeam/AdGuardHome/releases/download/$AGH"
mkdir -p stage/packages
curl -fsSL --retry 3 -o stage/packages/checksums.txt "$BASE/checksums.txt"
for arch in amd64 arm64; do
  f="AdGuardHome_windows_$arch.zip"
  curl -fsSL --retry 3 -o "stage/packages/$f" "$BASE/$f"
  (cd stage/packages && grep " \./$f\$" checksums.txt | sed 's# \./# #' | sha256sum -c -)
done
makensis -V2 -DVERSION="$VERSION" -DSTAGE=stage -DOUTFILE=dist/FierSecGenesis-Setup.exe FierSec.nsi
rm -rf stage
(cd ../../extension && zip -qr -X "$OLDPWD/dist/FierSec-Extension-$VERSION.zip" . -x "README.md" "_metadata/*")
(cd dist && sha256sum FierSecGenesis-Setup.exe > FierSecGenesis-Setup.exe.sha256 && cat FierSecGenesis-Setup.exe.sha256)
(cd dist && sha256sum "FierSec-Extension-$VERSION.zip" > "FierSec-Extension-$VERSION.zip.sha256")
