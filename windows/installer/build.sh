#!/bin/sh
# Builds dist/FierSecGenesis-Setup.exe. Needs NSIS 3 (apt install nsis, or
# choco install nsis on Windows with Git Bash).
set -eu
cd "$(dirname "$0")"
VERSION="${1:-0.1.0}"
rm -rf stage dist
mkdir -p stage/gui dist
cp ../*.ps1 stage/
cp ../gui/*.ps1 ../gui/fiersec.ico stage/gui/
makensis -V2 -DVERSION="$VERSION" -DSTAGE=stage -DOUTFILE=dist/FierSecGenesis-Setup.exe FierSec.nsi
rm -rf stage
sha256sum dist/FierSecGenesis-Setup.exe
