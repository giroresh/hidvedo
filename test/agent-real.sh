#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# Tests the agent with real WireGuard in isolated namespaces. Needs no root and
# doesn't touch the interfaces of this computer.
#   test/agent-real.sh          (needs: go, wg, ip, unshare, curl, systemd-socket-activate)
set -euo pipefail
if [ "${1:-}" != inside ]; then
  cd "$(dirname "$0")/.."
  T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
  CGO_ENABLED=0 go build -o "$T/hidvedo-agent" ./cmd/hidvedo-agent
  unshare -rnm --kill-child "$PWD/test/agent-real.sh" inside "$T"
  exit
fi
T=$2; cd "$T"; umask 077
trap 'kill $(jobs -p) 2>/dev/null || true' EXIT
fail() { echo "FAIL: $1"; exit 1; }
ok() { echo "ok    $1"; }
has() { grep -qF -- "$2" <<<"$1" || { echo "$1"; fail "$3"; }; ok "$3"; }

for n in server phone; do wg genkey >$n.key; wg pubkey <$n.key >$n.pub; done; wg genpsk >psk
# the phone lives in a second network namespace
mount -t tmpfs none /run && mkdir -p /run/netns
ip netns add phone; ip link set lo up
ip link add v0 type veth peer name v1 netns phone
ip addr add 192.0.2.1/24 dev v0; ip link set v0 up
ip -n phone addr add 192.0.2.2/24 dev v1; ip -n phone link set v1 up
ip link add wgt0 type wireguard; ip addr add 10.0.0.1/24 dev wgt0
# Keys go through a pipe: AppArmor often lets wg read only /etc/wireguard.
wg set wgt0 listen-port 51999 private-key /dev/stdin < <(cat server.key)
wg set wgt0 peer "$(cat phone.pub)" allowed-ips 10.0.0.2/32 preshared-key /dev/stdin < <(cat psk)
ip link set wgt0 up
# like a real setup whose keys are loaded by a command
cat >wgt0.conf <<EOF
[Interface]
Address = 10.0.0.1/24
ListenPort = 51999
PostUp = load-keys %i

[Peer]
# phone (test)
PublicKey = $(cat phone.pub)
AllowedIPs = 10.0.0.2/32
EOF
show() { ./hidvedo-agent show -interfaces wgt0 -dir "$T" "$@"; }

out=$(show); has "$out" "running, port 51999" "running state"; has "$out" "never" "no contact yet"
has "$out" "must not be applied as it is" "keys loaded by a command are recognised"

ip netns exec phone ip link add wgt1 type wireguard
ip netns exec phone wg set wgt1 private-key /dev/stdin < <(cat phone.key)
ip netns exec phone wg set wgt1 peer "$(cat server.pub)" allowed-ips 10.0.0.0/24 endpoint 192.0.2.1:51999 persistent-keepalive 1 preshared-key /dev/stdin < <(cat psk)
ip -n phone addr add 10.0.0.2/32 dev wgt1; ip -n phone link set wgt1 up; ip -n phone route add 10.0.0.0/24 dev wgt1
for _ in $(seq 30); do out=$(show); grep -q "just now" <<<"$out" && break; sleep .1; done
has "$out" "just now" "real handshake is seen"

# Only from here on: at the handshake, WireGuard itself notes the address of the phone.
state() { wg showconf wgt0; stat -c "%Y %a %s" wgt0.conf; cat wgt0.conf; }
state >before
systemd-socket-activate -E HIDVEDO_AGENT_INTERFACES=wgt0 -l "$T/s" ./hidvedo-agent -dir "$T" 2>log & P=$!
for _ in $(seq 30); do [ -S s ] && break; sleep .1; done
out=$(curl -sS -m 5 --unix-socket s http://a/v1/interfaces)
has "$out" '"last_handshake":"20' "answer on the socket"
[ "$(curl -sS -m 5 -o /dev/null -w '%{http_code}' -X DELETE --unix-socket s http://a/v1/interfaces/wgt0)" = 405 ] && ok "changing is refused" || fail "changing"
kill $P; wait $P 2>/dev/null || true
all="$out$(show -json)$(show)$(cat log)"
for s in server.key phone.key psk; do ! grep -qF "$(head -c 20 $s)" <<<"$all" || fail "secret from $s came out"; done; ok "no secret in answers and log"
state >after; diff before after | grep -v Key || true; cmp -s before after || fail "something was changed"; ok "nothing was changed"
# Changes, with the permission. wgt0 is a real interface with a living connection.
systemd-socket-activate -E HIDVEDO_AGENT_INTERFACES=wgt0 -E HIDVEDO_AGENT_ALLOW_CHANGE=yes -E "HIDVEDO_AGENT_STATE_DIR=$T/state" -l "$T/c" ./hidvedo-agent -dir "$T" 2>>log & P=$!
for _ in $(seq 30); do [ -S c ] && break; sleep .1; done
change() { curl -sS -m 5 --unix-socket c -d "{\"file_hash\":\"$(sha256sum <wgt0.conf | cut -d' ' -f1)\",\"actions\":[$1]}" http://a/v1/interfaces/wgt0/changes; }
new=$(wg genkey | wg pubkey); npsk=$(wg genpsk); phone=$(cat phone.pub); cp wgt0.conf old.conf; wg show wgt0 dump | grep -F "$phone" | cut -f1-4,8 >peer.before
has "$(change "{\"do\":\"add\",\"public_key\":\"$new\",\"preshared_key\":\"$npsk\",\"allowed_ips\":[\"10.0.0.3/32\"],\"name\":\"laptop\"}")" file_hash "device added"
[ "$(wg show wgt0 preshared-keys | grep -F "$new" | cut -f2)" = "$npsk" ] && ok "its preshared key works" || fail "preshared key"
wg show wgt0 dump | grep -F "$phone" | cut -f1-4,8 | cmp -s - peer.before && ok "the other device wasn't touched" || fail "other device"
ping -c1 -W2 10.0.0.2 >/dev/null && ok "its connection still works" || fail "connection"
has "$(change "{\"do\":\"pause\",\"public_key\":\"$phone\"}")" file_hash "device paused"
! ping -c1 -W1 10.0.0.2 >/dev/null 2>&1 && ok "a paused device is out at once" || fail "paused device still connected"
has "$(change "{\"do\":\"resume\",\"public_key\":\"$phone\"}")" file_hash "device resumed"
# The device doesn't know that it was paused. By itself it needs up to two minutes;
# switching it off and on starts a new handshake at once.
ip -n phone link set wgt1 down; ip -n phone link set wgt1 up; ip -n phone route replace 10.0.0.0/24 dev wgt1
for _ in $(seq 30); do ping -c1 -W1 10.0.0.2 >/dev/null 2>&1 && break; sleep .2; done
ping -c1 -W2 10.0.0.2 >/dev/null && ok "it connects again, also with its key from the command" || fail "resumed device"
has "$(change "{\"do\":\"add\",\"public_key\":\"$(wg genkey | wg pubkey)\",\"allowed_ips\":[\"0.0.0.0/0\"]}")" address_not_in_range "all internet traffic is refused"
has "$(change "{\"do\":\"remove\",\"public_key\":\"$new\"}")" file_hash "device removed"
[ "$(cat old.conf)" = "$(cat wgt0.conf)" ] && [ "$(wg show wgt0 peers | wc -l)" = 1 ] && ok "nothing is left of it" || fail "remains"
! grep -qF "$(cut -c1-20 <<<"$npsk")" log && ok "no key in the log" || fail "key in the log"
{ kill $P; wait $P; } 2>/dev/null || true

# Guests: a real firewall in front of the phone, which is wgt0's peer 10.0.0.2.
export HIDVEDO_AGENT_ALLOW_GUESTS=yes HIDVEDO_AGENT_STATE_DIR="$T/state" HIDVEDO_AGENT_INTERFACES=wgt0
systemd-socket-activate -E HIDVEDO_AGENT_INTERFACES=wgt0 -E HIDVEDO_AGENT_ALLOW_GUESTS=yes -E "HIDVEDO_AGENT_STATE_DIR=$T/state" -l "$T/g" ./hidvedo-agent -dir "$T" 2>guests.log & P=$!
for _ in $(seq 30); do [ -S g ] && break; sleep .1; done
mkdir web && echo hello >web/index.html
python3 -m http.server -d web 8080 >/dev/null 2>&1 & W1=$!
python3 -m http.server -d web 8081 >/dev/null 2>&1 & W2=$!
guests() { curl -sS -m 5 -X PUT --unix-socket g -d "{\"guests\":[$1]}" http://a/v1/interfaces/wgt0/guests; }
reach() { ip netns exec phone curl -s -m 1 "http://10.0.0.1:$1/" | grep -q hello; }
for _ in $(seq 30); do reach 8081 && break; sleep .1; done
reach 8080 && reach 8081 && ok "without rules, the guest reaches everything" || fail "web servers"
only='{"addresses":["10.0.0.2/32"],"allow":[{"to":"10.0.0.1/32","protocol":"tcp","port":8080}]}'
has "$(guests "$only")" "{}" "guest rules set"
reach 8080 && ! reach 8081 && ok "the firewall only lets the guest reach its service" || fail "guest rules"
has "$(curl -sS -m 5 --unix-socket g http://a/v1/interfaces)" '"restricted":["10.0.0.2/32"]' "the agent says that the rules are in force"
curl -s -m 1 http://10.0.0.1:8081/ | grep -q hello && ok "others aren't touched" || fail "others"
nft flush ruleset; reach 8081 && has "$(curl -sS -m 5 --unix-socket g http://a/v1/interfaces)" '"restricted":[]' "somebody emptied the firewall: the agent sees it"
guests "$only" >/dev/null; ! reach 8081 && ok "the next check brings the rules back" || fail "rules came back"
nft flush ruleset; ./hidvedo-agent guests -dir "$T" && reach 8080 && ! reach 8081 && ok "the rules are there at the start of the computer" || fail "rules at boot"
# At the start, the agent may not know an interface, for example one that was created.
nft flush ruleset; HIDVEDO_AGENT_INTERFACES='' ./hidvedo-agent guests -dir "$T" && ! reach 8081 && ok "also those of an interface it doesn't look after then" || fail "rules at boot without the name"
nft flush ruleset; printf 'add table inet hidvedo\nadd chain inet hidvedo from_guests\n' | nft -f -
has "$(curl -sS -m 5 --unix-socket g http://a/v1/interfaces)" '"restricted":[]' "other rules in our table: the agent sees it"
guests "$only" >/dev/null; ! reach 8081 && ok "and repairs them" || fail "rules repaired"

# An open connection ends when access is taken away.
cat >talk.py <<'EOF'
import socket, sys, time, os
if sys.argv[1] == "serve":
    l = socket.create_server(("10.0.0.1", 8090)); c, _ = l.accept()
    while d := c.recv(10): c.sendall(d)
else:
    c = socket.create_connection(("10.0.0.1", 8090), 3); c.settimeout(3)
    c.sendall(b"a"); c.recv(10); open("open", "w").close()
    while not os.path.exists("go"): time.sleep(.05)
    try: c.sendall(b"b"); print("still open" if c.recv(10) else "closed")
    except OSError: print("ended")
EOF
guests '{"addresses":["10.0.0.2/32"],"allow":[{"to":"10.0.0.1/32","protocol":"tcp","port":8090}]}' >/dev/null
python3 talk.py serve & TALK=$!
sleep .5; ip netns exec phone python3 talk.py >talked x & TALK2=$!
for _ in $(seq 50); do [ -e open ] && break; sleep .1; done
[ -e open ] || fail "open connection"
guests "$only" >/dev/null; touch go; wait $TALK2
has "$(cat talked)" ended "an open connection ends when access is taken away"
{ kill $TALK; wait $TALK; } 2>/dev/null || true
nft add table inet mine; guests "" >/dev/null; reach 8081 && nft list tables | grep -q "inet mine" && ! nft list tables | grep -q hidvedo && ok "without guests, our table is gone and others stay" || fail "table removed"
{ kill $W1 $W2 $P; wait $W1 $W2 $P; } 2>/dev/null || true
unset HIDVEDO_AGENT_ALLOW_GUESTS HIDVEDO_AGENT_STATE_DIR HIDVEDO_AGENT_INTERFACES

# Another network: an office with its own range behind one device.
systemd-socket-activate -E HIDVEDO_AGENT_INTERFACES=wgt0 -E HIDVEDO_AGENT_ALLOW_CHANGE=yes -E HIDVEDO_AGENT_ALLOW_GUESTS=yes -E HIDVEDO_AGENT_ALLOW_INTERFACE=yes -E HIDVEDO_AGENT_NETWORKS=192.168.77.0/24 -E "HIDVEDO_AGENT_STATE_DIR=$T/state" -l "$T/n" ./hidvedo-agent -dir "$T" 2>net.log & P=$!
for _ in $(seq 30); do [ -S n ] && break; sleep .1; done
netchange() { curl -sS -m 5 --unix-socket n -d "{\"file_hash\":\"$(sha256sum <wgt0.conf | cut -d' ' -f1)\",\"actions\":[$1]}" http://a/v1/interfaces/wgt0/changes; }
wg genkey >office.key; office=$(wg pubkey <office.key)
ip netns add office; ip link add v2 type veth peer name v3 netns office
ip addr add 198.51.100.1/24 dev v2; ip link set v2 up; ip -n office addr add 198.51.100.2/24 dev v3; ip -n office link set v3 up
ip -n office link set lo up; ip -n office addr add 192.168.77.1/24 dev lo
ip netns exec office ip link add wgo type wireguard
ip netns exec office wg set wgo private-key /dev/stdin peer "$(cat server.pub)" allowed-ips 10.0.0.0/24 endpoint 198.51.100.1:51999 persistent-keepalive 1 < <(cat office.key)
ip -n office addr add 10.0.0.3/32 dev wgo; ip -n office link set wgo up; ip -n office route add 10.0.0.0/24 dev wgo
add() { echo "{\"do\":\"add\",\"public_key\":\"$office\",\"allowed_ips\":[\"10.0.0.3/32\"],\"networks\":[\"$1\"],\"name\":\"office\"}"; }
has "$(netchange "$(add 192.168.78.0/24)")" network_not_permitted "a network that root didn't allow is refused"
ip route add 192.168.77.0/24 dev v0
has "$(netchange "$(add 192.168.77.0/24)")" route_exists "a route of somebody else stays"
ip route show 192.168.77.0/24 | grep -q "dev v0" && ! wg show wgt0 peers | grep -qF "$office" && ok "and nothing was changed" || fail "existing route"
ip route del 192.168.77.0/24 dev v0
has "$(netchange "$(add 192.168.77.0/24)")" file_hash "network connected"
there() { ping -c1 -W1 192.168.77.1 >/dev/null 2>&1; }
back() { ip netns exec office curl -s -m 1 --interface 192.168.77.1 http://10.0.0.1:8080/ | grep -q hello; }
for _ in $(seq 30); do there && break; sleep .2; done
python3 -m http.server -d web 8080 >/dev/null 2>&1 & W1=$!
for _ in $(seq 30); do back && break; sleep .1; done
there && back && ok "both sides reach each other" || fail "both directions"
curl -sS -m 5 -X PUT --unix-socket n -d '{"guests":[{"addresses":["10.0.0.3/32","192.168.77.0/24"],"allow":[]}]}' http://a/v1/interfaces/wgt0/guests >/dev/null
there && ! back && ok "one way: we reach the office, it can't start connections" || fail "one way"
netset() { curl -sS -m 5 --unix-socket n -d "{\"file_hash\":\"$(sha256sum <wgt0.conf | cut -d' ' -f1)\",\"addresses\":[\"$1\"]}" http://a/v1/interfaces/wgt0/settings; }
has "$(netset 10.0.0.9/24)" public_key "address changed while a network is connected"
ip route show 192.168.77.0/24 | grep -q "dev wgt0" && ok "its route is still there" || fail "route lost with the address"
has "$(netset 10.0.0.1/24)" public_key "and back"; there && ok "the network is still reached" || fail "network lost"
has "$(netchange "{\"do\":\"remove\",\"public_key\":\"$office\"}")" file_hash "network removed"
[ -z "$(ip route show 192.168.77.0/24)" ] && ok "its route is gone too" || fail "route remains"
curl -sS -m 5 -X PUT --unix-socket n -d '{"guests":[]}' http://a/v1/interfaces/wgt0/guests >/dev/null
{ kill $W1 $P; wait $W1 $P; } 2>/dev/null || true

# The interface itself: port, second range and a new key, all at once.
sed -i "s#^PostUp.*#PrivateKey = $(cat server.key)#" wgt0.conf
systemd-socket-activate -E HIDVEDO_AGENT_INTERFACES=wgt0 -E HIDVEDO_AGENT_ALLOW_INTERFACE=yes -E "HIDVEDO_AGENT_STATE_DIR=$T/state" -l "$T/i" ./hidvedo-agent -dir "$T" 2>iface.log & P=$!
for _ in $(seq 30); do [ -S i ] && break; sleep .1; done
settings() { curl -sS -m 5 --unix-socket i -d "{\"file_hash\":\"$(sha256sum <wgt0.conf | cut -d' ' -f1)\",$1}" http://a/v1/interfaces/wgt0/settings; }
has "$(settings '"addresses":["192.0.2.9/24","10.0.0.1/24"]')" range_not_private "a public range is refused"
ip addr add 192.168.50.1/24 dev v0
has "$(settings '"addresses":["192.168.50.9/24","10.0.0.1/24"]')" range_overlaps "a range that covers another network is refused"
has "$(settings '"addresses":["10.0.0.9/24"]')" public_key "another address of the same range"
[ "$(ip -4 -o addr show dev wgt0 | awk '{print $4}')" = 10.0.0.9/24 ] && ok "the interface has exactly the new one" || fail "address: $(ip -4 -o addr show dev wgt0)"
has "$(settings '"addresses":["10.0.0.1/24"]')" public_key "and back"
has "$(settings '"addresses":["10.9.0.1/24"]')" range_in_use "a range with devices can't be taken away"
out=$(settings '"listen_port":52000,"addresses":["10.0.0.1/24","fd00:7::1/64"],"replace_key":true')
[ "$(wg show wgt0 listen-port)" = 52000 ] && ip -6 addr show dev wgt0 | grep -q fd00:7::1/64 && ip addr show dev wgt0 | grep -q 10.0.0.1/24 && ok "port and second range are there" || fail "port and range: $out"
has "$out" "$(wg show wgt0 public-key)" "the answer has the new public key"
[ "$(wg show wgt0 public-key)" != "$(cat server.pub)" ] && [ "$(sed -n 's/^PrivateKey = //p' wgt0.conf | wg pubkey)" = "$(wg show wgt0 public-key)" ] && ok "the new key is in the file and runs" || fail "new key"
! grep -qF "$(sed -n 's/^PrivateKey = //p' wgt0.conf)" <<<"$out$(cat iface.log)" && ok "and nowhere else" || fail "private key came out"
ip netns exec phone wg set wgt1 peer "$(cat server.pub)" remove
ip netns exec phone wg set wgt1 peer "$(wg show wgt0 public-key)" allowed-ips 10.0.0.0/24 endpoint 192.0.2.1:52000 preshared-key /dev/stdin < <(cat psk)
ip netns exec phone ping -c1 -W3 10.0.0.1 >/dev/null && ok "a device with the new profile connects" || fail "new profile"
{ kill $P; wait $P; } 2>/dev/null || true

# A typo in the limits must stop the agent, not remove the limit.
timeout 5 systemd-socket-activate -E HIDVEDO_AGENT_INTERFACES=wgt0 -E HIDVEDO_AGENT_ALLOW_CHANGE=yes -E "HIDVEDO_AGENT_STATE_DIR=$T/state" -E HIDVEDO_AGENT_RANGE=10.0.0.1-9 -l "$T/l" ./hidvedo-agent -dir "$T" 2>limit.log & P=$!
for _ in $(seq 30); do [ -S l ] && break; sleep .1; done
! curl -sS -m 3 --unix-socket l http://a/v1/interfaces >/dev/null 2>&1 && grep -q "HIDVEDO_AGENT_RANGE" limit.log && ok "a typo in the limits stops the agent" || fail "typo in the limits"
wait $P 2>/dev/null || true

{ ./hidvedo-agent -interfaces wgt0 2>&1 || true; } | grep -q "no socket from systemd" && ok "doesn't open its own socket" || fail "own socket"
ip link del wgt0; has "$(show)" "isn't running" "interface down"
echo "--- the output for people:"; show
