#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# Fetches the finished programs of this version from GitHub into the folder build:
#   hidvedo-agent  program for the WireGuard host
#   hidvedo-tui    program for the terminal
#   hidvedo, hidvedo-portal  the same as in the images, for an installation without containers
#   LICENSE, LICENCES.txt
# The images are not needed here, podman gets them from ghcr.io.
# Needs curl. Usage: deploy/download.sh [amd64|arm64]
set -euo pipefail
cd "$(dirname "$0")/.."
arch=${1:-amd64}; mkdir -p build
v=$(sed -nE 's/^const Version = "(.*)"/\1/p' internal/server/catalog.go)
f=hidvedo-$v-linux-$arch.tar.gz
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
for n in "$f" "$f.sha256"; do
  curl -fsSL --proto '=https' -o "$t/$n" "https://github.com/giroresh/hidvedo/releases/download/v$v/$n"
done
(cd "$t" && sha256sum -c "$f.sha256")
tar -C build --no-same-owner -xzf "$t/$f"
echo "HídVédő $v for $arch is in the folder build"
