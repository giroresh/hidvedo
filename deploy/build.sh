#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# Builds everything for an installation into the folder build:
#   hidvedo.tar    image of the server, for podman
#   hidvedo-portal.tar  image of the guest portal
#   hidvedo-agent  program for the WireGuard host
#   hidvedo-tui    program for the terminal, for the computers of people
#   hidvedo, hidvedo-portal  the same without containers
#   LICENSE, LICENCES.txt  our licence and those of all libraries; pass them on with the programs
# Needs only podman. Usage: deploy/build.sh [amd64|arm64]
set -euo pipefail
cd "$(dirname "$0")/.."
arch=${1:-amd64}; mkdir -p build
v=$(sed -nE 's/^const Version = "(.*)"/\1/p' internal/server/catalog.go)
f=deploy/container/Containerfile
podman build -q --platform "linux/$arch" -f $f --target server -t localhost/hidvedo:$v . >/dev/null
podman build -q --platform "linux/$arch" -f $f --target portal -t localhost/hidvedo-portal:$v . >/dev/null
podman build -q --platform "linux/$arch" -f $f --target programs -o build . >/dev/null
for n in hidvedo hidvedo-portal; do rm -f build/$n.tar; podman save -q --format oci-archive -o build/$n.tar localhost/$n:$v; done
(cd build && sha256sum hidvedo hidvedo-agent hidvedo-portal hidvedo-tui ./*.tar)
