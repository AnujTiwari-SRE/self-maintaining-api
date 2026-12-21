#!/bin/sh
# Install sma from GitHub Releases and verify checksum.
set -eu
VERSION="${SMA_VERSION:-v0.5.0}"
OS="$(uname -s)"; ARCH="$(uname -m)"
case "$OS-$ARCH" in
  Linux-x86_64) ASSET=sma-linux-amd64 ;;
  Darwin-arm64) ASSET=sma-darwin-arm64 ;;
  *) echo "unsupported $OS-$ARCH; build from source: go build -o sma ." >&2; exit 1 ;;
esac
BASE="https://github.com/AnujTiwari-SRE/self-maintaining-api/releases/download/$VERSION"
curl -fsSL -o "$ASSET" "$BASE/$ASSET"
curl -fsSL -o checksums.txt "$BASE/checksums.txt"
grep " $ASSET\$" checksums.txt | sha256sum -c -
chmod +x "$ASSET" && mv "$ASSET" sma
echo "installed ./sma ($VERSION)"
