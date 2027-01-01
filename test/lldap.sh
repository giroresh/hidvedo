#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# Tests the LDAP login with a real LLDAP and made-up people. Leaves nothing behind.
#   test/lldap.sh          (needs: go, podman, curl, jq, openssl)
set -euo pipefail
cd "$(dirname "$0")/.."
T=$(mktemp -d); N=hidvedo-lldap-test
trap 'podman rm -f -t 1 $N >/dev/null 2>&1 || true; rm -rf "$T"' EXIT
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$T/tls.key" -out "$T/tls.crt" -days 1 -subj /CN=localhost -addext subjectAltName=IP:127.0.0.1 2>/dev/null
chmod 755 "$T"; chmod 644 "$T"/tls.*
podman run -d --name $N --tmpfs /data -v "$T:/tls:ro" -p 127.0.0.1::3890 -p 127.0.0.1::6360 -p 127.0.0.1::17170 \
  -e LLDAP_JWT_SECRET=only-for-this-test -e LLDAP_KEY_SEED=only-for-this-test -e LLDAP_LDAP_USER_PASS=test-password -e LLDAP_LDAP_BASE_DN=dc=example,dc=com \
  -e LLDAP_LDAPS_OPTIONS__ENABLED=true -e LLDAP_LDAPS_OPTIONS__CERT_FILE=/tls/tls.crt -e LLDAP_LDAPS_OPTIONS__KEY_FILE=/tls/tls.key \
  docker.io/lldap/lldap:stable-alpine >/dev/null
port() { podman port $N "$1" | cut -d: -f2; }
W=http://127.0.0.1:$(port 17170); K=
for _ in $(seq 100); do
  K=$(curl -s -m 2 -H 'Content-Type: application/json' -d '{"username":"admin","password":"test-password"}' "$W/auth/simple/login" | jq -r .token 2>/dev/null) && [ -n "$K" ] && break; sleep .2
done
[ -n "$K" ] || { podman logs $N | tail; exit 1; }
ask() { curl -s -m 5 -H "Authorization: Bearer $K" -H 'Content-Type: application/json' -d "$(jq -n --arg q "$1" '{query:$q}')" "$W/api/graphql" | jq -e 'if .errors then error(.errors|tostring) else .data end'; }
ask 'mutation{createUser(user:{id:"anna",email:"anna@example.com",displayName:"Anna Teszt"}){id}}' >/dev/null
ask 'mutation{createUser(user:{id:"bela",email:"bela@example.com",displayName:"Béla Teszt"}){id}}' >/dev/null
for g in vpn vpn-admins; do
  id=$(ask "mutation{createGroup(name:\"$g\"){id}}" | jq .createGroup.id); ask "mutation{addUserToGroup(userId:\"anna\",groupId:$id){ok}}" >/dev/null
done
for u in anna bela; do podman exec $N /app/lldap_set_password --base-url http://127.0.0.1:17170 --admin-username admin --admin-password test-password --username $u --password ${u}s-password >/dev/null; done
HIDVEDO_TEST_LLDAP=$(port 3890) HIDVEDO_TEST_LLDAPS=$(port 6360) HIDVEDO_TEST_LLDAP_CA="$T/tls.crt" go test -count=1 -run TestRealLLDAP -v ./internal/directory
