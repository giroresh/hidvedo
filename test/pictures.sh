#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# Makes the pictures for the README, with made-up data and real connections:
#   test/pictures.sh          (needs the same as test/e2e.sh)
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p docs/pictures
LANGUAGE=en_GB SCRIPT=pictures.mjs TLS=generated exec test/e2e.sh "$PWD/docs/pictures"
