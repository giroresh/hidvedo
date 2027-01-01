#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Prints the licences of Go and of every Go library that ends up in the programs.
# deploy/container/Containerfile puts them into the programs and next to them.
set -eu
cd "$(dirname "$0")/.."
line=----------------------------------------------------------------------
show() { # name, folder
  found=
  for f in "$2"/LICENSE* "$2"/LICENCE* "$2"/COPYING* "$2"/NOTICE*; do
    [ -f "$f" ] || continue
    [ -n "$found" ] || printf '%s\n%s\n\n' "$line" "$1"
    found=yes; cat "$f"; echo
  done
  [ -n "$found" ] || { echo "no licence found for $1" >&2; exit 1; }
}
root=$(go env GOROOT); [ -f "$root/LICENSE" ] || root=/usr/share/licenses/go # some systems move it
show "Go $(go env GOVERSION)" "$root"
list=$(go list -deps -f '{{with .Module}}{{if .Version}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/... | sort -u)
echo "$list" | while read -r name version dir; do show "$name $version" "$dir"; done
