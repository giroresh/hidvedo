#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# The whole tool, clicked through in a real browser: server, web page, agent and
# real WireGuard. Needs no root and doesn't touch the interfaces of this computer:
# WireGuard and the agent live in isolated namespaces.
#   SCRIPT=e2e-servers.mjs test/e2e.sh   the same with two WireGuard servers
#   SCRIPT=e2e-tui.mjs TLS=generated test/e2e.sh   the program for the terminal instead (needs tmux, no browser)
#   test/e2e.sh [folder for screenshots]     (needs also: node, google-chrome-stable or CHROME=...)
set -euo pipefail
if [ "${1:-}" = inside ]; then
  T=$2; cd "$T"; umask 077
  mount -t tmpfs none /run; mkdir -p /run/netns; ip netns add phone; ip link set lo up
  ip link add v0 type veth peer name v1 netns phone
  ip addr add 192.0.2.1/24 dev v0; ip link set v0 up
  ip -n phone addr add 192.0.2.2/24 dev v1; ip -n phone link set v1 up
  wg genkey >server.key
  ip link add wgt0 type wireguard; ip addr add 10.0.0.1/24 dev wgt0
  wg set wgt0 listen-port 51999 private-key /dev/stdin < <(cat server.key)
  old=$(wg genkey | wg pubkey); wg set wgt0 peer "$old" allowed-ips 10.0.0.2/32; ip link set wgt0 up
  printf '[Interface]\nAddress = 10.0.0.1/24\nListenPort = 51999\nPostUp = load-keys %%i\n\n[Peer]\n# old laptop\nPublicKey = %s\nAllowedIPs = 10.0.0.2/32\n' "$old" >conf/wgt0.conf
  range=10.0.0.64/26,10.9.0.0/24
  if [ "${SCRIPT:-}" = pictures.mjs ]; then # something nicer to look at
    range=10.0.0.0/24; wg set wgt0 peer "$old" remove
    printf '[Interface]\nAddress = 10.0.0.1/24\nListenPort = 51999\nPostUp = load-keys %%i\n' >conf/wgt0.conf
    n=2; for name in "Anna's laptop" "Reception" "Backup computer" "Old tablet"; do
      k=$(wg genkey | tee "demo-$n.key" | wg pubkey); wg set wgt0 peer "$k" allowed-ips 10.0.0.$n/32
      printf '\n[Peer]\n# %s\nPublicKey = %s\nAllowedIPs = 10.0.0.%s/32\n' "$name" "$k" $n >>conf/wgt0.conf; n=$((n + 1))
    done
  fi
  # Instead of hidvedo-agent-start@.path: systemd doesn't run in here.
  while sleep .2 && [ -d "$T/state" ]; do # ends with the test
    if [ -e state/start/wgt5 ]; then
      rm state/start/wgt5; ip link add wgt5 type wireguard; wg setconf wgt5 <(grep -v ^Address conf/wgt5.conf)
      ip addr add "$(sed -n 's/^Address = //p' conf/wgt5.conf)" dev wgt5; ip link set wgt5 up
    fi
  done &
  exec systemd-socket-activate -E HIDVEDO_AGENT_ALLOW_CREATE=yes -E HIDVEDO_AGENT_CREATE=wgt5 -E HIDVEDO_AGENT_INTERFACES=wgt0 -E HIDVEDO_AGENT_ALLOW_CHANGE=yes -E HIDVEDO_AGENT_ALLOW_KEY_COPY=yes -E HIDVEDO_AGENT_ALLOW_LOGS=yes -E HIDVEDO_AGENT_ALLOW_DEBUG=yes -E HIDVEDO_AGENT_NETWORKS=192.168.50.0/24 -E "HIDVEDO_AGENT_RANGE=$range" -E "HIDVEDO_AGENT_STATE_DIR=$T/state" -l "$T/agent.sock" ./hidvedo-agent -dir "$T/conf"
fi
# A second WireGuard server, whose interface has the same name and range.
if [ "${1:-}" = far ]; then
  T=$2; cd "$T"; umask 077; mkdir -p far
  ip link set lo up; wg genkey >far.key; old=$(wg genkey | wg pubkey)
  ip link add wgt0 type wireguard; ip addr add 10.0.0.1/24 dev wgt0
  wg set wgt0 listen-port 51999 private-key /dev/stdin < <(cat far.key)
  wg set wgt0 peer "$old" allowed-ips 10.0.0.2/32; ip link set wgt0 up
  printf '[Interface]\nAddress = 10.0.0.1/24\nListenPort = 51999\nPostUp = load-keys %%i\n\n[Peer]\n# far laptop\nPublicKey = %s\nAllowedIPs = 10.0.0.2/32\n' "$old" >far/wgt0.conf
  exec systemd-socket-activate -E HIDVEDO_AGENT_INTERFACES=wgt0 -E HIDVEDO_AGENT_ALLOW_CHANGE=yes -E "HIDVEDO_AGENT_STATE_DIR=$T/farstate" -l "$T/far.sock" ./hidvedo-agent -dir "$T/far"
fi
cd "$(dirname "$0")/.."
(cd web && npm run --silent build >/dev/null)
T=$(mktemp -d); mkdir "$T"/{conf,data,keys,state,portal}; chmod 700 "$T"/*
# unshare itself ignores a normal kill, so end what runs inside.
case "${SCRIPT:-}" in e2e-servers.mjs) P=878; export CHROME_PORT=9335;; e2e-tui.mjs) P=877; export NODE_TLS_REJECT_UNAUTHORIZED=0 NODE_NO_WARNINGS=1;; *) P=879;; esac # so that all can run at the same time
S=; A=; D=; F=; trap 'kill $S $D ${A:+$(pgrep -P "$A")} ${F:+$(pgrep -P "$F")} 2>/dev/null || true; wait 2>/dev/null || true; rm -rf "$T"' EXIT
CGO_ENABLED=0 go build -o "$T/" ./cmd/hidvedo ./cmd/hidvedo-agent ./cmd/hidvedo-portal ./cmd/hidvedo-tui
unshare -rnm --kill-child "$PWD/test/e2e.sh" inside "$T" 2>"$T/agent.log" & A=$!
unshare -rnm --kill-child "$PWD/test/e2e.sh" far "$T" 2>"$T/far.log" & F=$!
for _ in $(seq 50); do [ -S "$T/agent.sock" ] && [ -S "$T/far.sock" ] && break; sleep .1; done
[ "${TLS:-none}" = none ] && BASE=http://localhost:${P}9 || BASE=https://localhost:${P}9; export BASE
export HIDVEDO_LISTEN=127.0.0.1:${P}9 HIDVEDO_TLS="${TLS:-none}" HIDVEDO_PUBLIC_URL="$BASE" HIDVEDO_DATA_DIR=$T/data HIDVEDO_KEY_DIR=$T/keys HIDVEDO_AGENT_SOCKET=$T/agent.sock HIDVEDO_PORTAL_SOCKET=$T/portal/server.sock HIDVEDO_PORTAL_URL=https://localhost:${P}8 HIDVEDO_AGENTS_LISTEN=127.0.0.1:${P}7 HIDVEDO_AGENTS_ADDRESS=localhost:${P}7
"$T/hidvedo" serve >"$T/server.log" 2>&1 & S=$!
for _ in $(seq 50); do "$T/hidvedo" health 2>/dev/null && break; sleep .1; done
# The guest portal gets its port from systemd, as in a real installation.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$T/portal/tls.key" -out "$T/portal/tls.crt" -days 1 -subj /CN=localhost 2>/dev/null
systemd-socket-activate -E "HIDVEDO_PORTAL_SOCKET=$T/portal/server.sock" -E "HIDVEDO_PORTAL_TLS_DIR=$T/portal" -l 127.0.0.1:${P}8 "$T/hidvedo-portal" 2>"$T/portal.log" & D=$!
INSIDE=$(pgrep -P $A | head -1) FAR=$(pgrep -P $F | head -1) node "test/${SCRIPT:-e2e.mjs}" "$T" "$("$T/hidvedo" setup-code)" "${1:-}" || { tail -n 20 "$T"/{server,agent,portal,far}.log; exit 1; }
