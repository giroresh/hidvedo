#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# Must pass before every commit:   test/check.sh
# Format, usual mistakes, unit tests, and that every package is really tested.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
MIN=80 # percent of the code of each package that unit tests must run
bad=0; fail() { echo "FAIL  $1"; bad=1; }

f=$(gofmt -l .); [ -z "$f" ] && echo "ok    format" || fail "format: $f"
go vet ./... && echo "ok    vet" || fail "vet"
out=$(go test -race -cover ./... 2>&1) || { echo "$out"; fail "unit tests"; }
while read -r pkg; do
  grep -E "[[:space:]]${pkg}[[:space:]]" <<<"$out" | grep -q 'no statements' && { echo "ok    $pkg: tested, has no code of its own"; continue; }
  [[ $pkg = */vaulttest || $pkg = */storetest || $pkg = */directorytest ]] && { echo "ok    $pkg: only a helper for tests"; continue; }
  p=$(grep -E "[[:space:]]${pkg}[[:space:]]" <<<"$out" | grep -oE 'coverage: [0-9]+' | grep -oE '[0-9]+' || echo 0)
  [ "$p" -ge $MIN ] && echo "ok    $pkg: $p % tested" || fail "$pkg: only $p % tested, needed: $MIN %"
done < <(go list ./...)

# The web page: types, texts in every language, its own logic. "npm ci" in web first.
if [ -d web/node_modules ]; then
  (cd web && npm run --silent build >/dev/null) && echo "ok    web page builds" || fail "web page doesn't build"
  o=$(cd web && npm test --silent 2>&1) && echo "ok    web page: unit tests" || { echo "$o"; fail "web page: unit tests"; }
else
  fail 'web page: run "npm ci" in the folder web first'
fi
exit $bad
