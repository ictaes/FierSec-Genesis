#!/bin/sh
# Builds dist/AskFierSec-Setup.exe, the optional Ask FierSec add-on (version
# from ../VERSION unless given). Needs NSIS 3, curl, unzip and sha256sum.
#
# Bundles llama.cpp's llama-server for Windows (Vulkan build: uses the
# graphics card when it can, the processor otherwise). The AI model isn't
# bundled; the app downloads it on first use and checks its SHA-256.
set -eu
cd "$(dirname "$0")"
VERSION="${1:-$(cat ../VERSION)}"
# llama.cpp release to bundle. "auto" takes the newest release that has a
# Windows Vulkan build (not every tag gets one). Set LLAMA_TAG=bNNNN to pin.
LLAMA_TAG="${LLAMA_TAG:-auto}"
# SHA-256 of the zip. Empty: use the digest GitHub publishes for the asset.
LLAMA_SHA256="${LLAMA_SHA256:-}"

rm -rf stage dist
mkdir -p stage/llama dist
cp ../AskFierSec.ps1 ../guide.txt ../model.json stage/
printf '%s\n' "$VERSION" > stage/VERSION
cp ../../windows/gui/fiersec.ico stage/

if [ -n "${LLAMA_ZIP_FILE:-}" ]; then
  # Offline test builds: a local zip stands in for the download.
  [ "$LLAMA_TAG" = auto ] && LLAMA_TAG=local
  LLAMA_ZIP="llama-$LLAMA_TAG-bin-win-vulkan-x64.zip"
  cp "$LLAMA_ZIP_FILE" "stage/$LLAMA_ZIP"
  [ -n "$LLAMA_SHA256" ] || LLAMA_SHA256=$(sha256sum "stage/$LLAMA_ZIP" | cut -d' ' -f1)
else
  # Needs the gh CLI (GH_TOKEN in GitHub Actions).
  # Asset names have changed over time, so match loosely and use the real name.
  PICK='select(.draft == false) | . as $r
    | [.assets[] | select(.name | test("win.*vulkan.*x64.*\\.zip$")) | select(.name | test("cudart") | not)][0]
    | select(. != null) | "\($r.tag_name) \(.name) \(.digest // "")"'
  if [ "$LLAMA_TAG" = auto ]; then
    FOUND=$(gh api "repos/ggml-org/llama.cpp/releases?per_page=30" --jq "[.[] | $PICK][0] // empty")
    [ -n "$FOUND" ] || gh api "repos/ggml-org/llama.cpp/releases?per_page=1" --jq ".[0] | {tag_name, draft, prerelease}" >&2
  else
    FOUND=$(gh api "repos/ggml-org/llama.cpp/releases/tags/$LLAMA_TAG" --jq "$PICK")
  fi
  if [ -z "$FOUND" ]; then
    echo "No llama.cpp release with a Windows Vulkan x64 zip found. Windows assets of the newest release:" >&2
    gh api "repos/ggml-org/llama.cpp/releases?per_page=1" --jq '.[0].tag_name, (.[0].assets[].name | select(test("win")))' >&2
    exit 1
  fi
  LLAMA_TAG=$(echo "$FOUND" | cut -d' ' -f1)
  LLAMA_ZIP=$(echo "$FOUND" | cut -d' ' -f2)
  DIGEST=$(echo "$FOUND" | cut -d' ' -f3 | sed 's/^sha256://')
  echo "Bundling llama.cpp $LLAMA_TAG ($LLAMA_ZIP)"
  if [ -z "$LLAMA_SHA256" ]; then
    LLAMA_SHA256="$DIGEST"
    [ -n "$LLAMA_SHA256" ] || { echo "GitHub has no digest for $LLAMA_ZIP; set LLAMA_SHA256." >&2; exit 1; }
  fi
  curl -fsSL --retry 3 -o "stage/$LLAMA_ZIP" "https://github.com/ggml-org/llama.cpp/releases/download/$LLAMA_TAG/$LLAMA_ZIP"
fi
ACTUAL=$(sha256sum "stage/$LLAMA_ZIP" | cut -d' ' -f1)
[ "$ACTUAL" = "$LLAMA_SHA256" ] || { echo "$LLAMA_ZIP: SHA-256 $ACTUAL, expected $LLAMA_SHA256" >&2; exit 1; }
echo "$LLAMA_ZIP OK ($ACTUAL)"
unzip -q -o "stage/$LLAMA_ZIP" -d stage/llama
rm "stage/$LLAMA_ZIP"
# Some releases put everything in a subfolder; flatten it.
if [ ! -f stage/llama/llama-server.exe ]; then
  sub=$(dirname "$(find stage/llama -name llama-server.exe | head -n 1)")
  [ -n "$sub" ] && [ -f "$sub/llama-server.exe" ] || { echo "llama-server.exe not found in $LLAMA_ZIP" >&2; exit 1; }
  mv "$sub"/* stage/llama/
fi
# Only the server and its libraries are needed.
find stage/llama -maxdepth 1 -type f -name '*.exe' ! -name 'llama-server.exe' -delete

cat > stage/THIRD-PARTY.txt <<NOTICE
Ask FierSec bundles llama.cpp ($LLAMA_TAG), MIT License, https://github.com/ggml-org/llama.cpp
and downloads on first use: $(sed -n 's/.*"name": *"\(.*\)".*/\1/p' ../model.json), $(sed -n 's/.*"license": *"\(.*\)".*/\1/p' ../model.json),
from $(sed -n 's/.*"url": *"\(.*\)".*/\1/p' ../model.json)
NOTICE

makensis -V2 -DVERSION="$VERSION" -DSTAGE=stage -DOUTFILE=dist/AskFierSec-Setup.exe AskFierSec.nsi
rm -rf stage
(cd dist && sha256sum AskFierSec-Setup.exe > AskFierSec-Setup.exe.sha256 && cat AskFierSec-Setup.exe.sha256)
