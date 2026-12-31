// SPDX-License-Identifier: MPL-2.0

package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// softKey behaves like a hardware key.
type softKey struct {
	id     []byte
	key    *ecdsa.PrivateKey
	count  uint32
	origin string
}

var b64 = base64.RawURLEncoding.EncodeToString

func (k *softKey) authData(flags byte, rest []byte) []byte {
	h := sha256.Sum256([]byte("vpn.example.com"))
	k.count++
	return append(append(append(h[:], flags), binary.BigEndian.AppendUint32(nil, k.count)...), rest...)
}

func (k *softKey) client(kind string, options any) []byte {
	b, _ := json.Marshal(map[string]any{"type": kind, "challenge": options.(map[string]any)["challenge"], "origin": k.origin, "crossOrigin": false})
	return b
}

func (k *softKey) create(t *testing.T, options any) map[string]any {
	pub, err := k.key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pub[1:33], -3: pub[33:]})
	if err != nil {
		t.Fatal(err)
	}
	rest := append(make([]byte, 16), 0, byte(len(k.id)))
	auth := k.authData(0x41, append(append(rest, k.id...), cose...))
	att, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": auth})
	if err != nil {
		t.Fatal(err)
	}
	return obj{"id": b64(k.id), "rawId": b64(k.id), "type": "public-key", "clientExtensionResults": obj{},
		"response": obj{"clientDataJSON": b64(k.client("webauthn.create", options)), "attestationObject": b64(att)}}
}

func (k *softKey) get(t *testing.T, options any) map[string]any {
	auth, client := k.authData(0x01, nil), k.client("webauthn.get", options)
	h := sha256.Sum256(client)
	sum := sha256.Sum256(append(append([]byte{}, auth...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return obj{"id": b64(k.id), "rawId": b64(k.id), "type": "public-key", "clientExtensionResults": obj{},
		"response": obj{"clientDataJSON": b64(client), "authenticatorData": b64(auth), "signature": b64(sig)}}
}

func newSoftKey(id string) *softKey {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &softKey{id: []byte(id), key: k, origin: "https://vpn.example.com"}
}

func TestHardwareKey(t *testing.T) {
	s := newTest(t)
	s.want(s.do("POST", "/setup/admin", obj{"setup_code": setupCode, "name": "Anna", "password": goodPass}), 200, "")
	s.want(s.do("POST", "/me/second-factors", obj{"type": "webauthn", "name": "key"}), 422, "invalid_input") // no address set
	s.webAuthn = newWebAuthn("https://vpn.example.com")
	k := newSoftKey("the first key")

	a := s.do("POST", "/me/second-factors", obj{"type": "webauthn", "name": "key"})
	s.want(a, 201, "")
	k.origin = "https://evil.example.com"
	s.want(s.do("POST", "/me/second-factors/"+a.Body["id"].(string), obj{"webauthn_response": k.create(t, a.Body["webauthn_options"])}), 422, "code_wrong")
	k.origin = "https://vpn.example.com"
	s.want(s.do("POST", "/me/second-factors/"+a.Body["id"].(string), obj{"webauthn_response": obj{"x": 1}}), 422, "code_wrong")
	s.want(s.do("POST", "/me/second-factors/"+a.Body["id"].(string), obj{"webauthn_response": k.create(t, a.Body["webauthn_options"])}), 204, "")
	s.want(s.do("GET", "/me", nil), 200, "")

	login := func() answer {
		s.want(s.do("POST", "/auth/logout", nil), 204, "")
		a := s.do("POST", "/auth/login", obj{"name": "anna", "password": goodPass})
		if a.Body["webauthn_options"] == nil || a.Body["complete"] != false {
			t.Fatal(a.Raw)
		}
		return a
	}
	send := func(v any) answer { return s.do("POST", "/auth/second-factor", obj{"webauthn_response": v}) }

	first := login()
	good := k.get(t, first.Body["webauthn_options"])
	s.want(send(good), 200, "")
	s.want(s.do("GET", "/me", nil), 200, "")

	login()
	s.want(send(good), 422, "code_wrong") // an old answer to a new question
	next := login()
	s.want(send(obj{}), 422, "code_wrong")
	s.want(send(k.get(t, next.Body["webauthn_options"])), 422, "code_wrong") // the question was used up
	other := newSoftKey("another key")
	s.want(send(other.get(t, login().Body["webauthn_options"])), 422, "code_wrong")
	k.count = 0 // a copy of the key would count again from the start
	s.want(send(k.get(t, login().Body["webauthn_options"])), 422, "code_wrong")

	s.webAuthn = nil // the address was taken out of the settings
	a = s.do("POST", "/auth/login", obj{"name": "anna", "password": goodPass})
	if a.Body["webauthn_options"] != nil {
		t.Error(a.Raw)
	}
}

func TestWhereKeysArePossible(t *testing.T) {
	for u, want := range map[string]bool{"https://vpn.example.com:8733": true, "http://localhost:8733": true, "http://vpn.example.com": false, "https://192.0.2.1": false, "https://[2001:db8::1]:8733": false, "": false, "x": false} {
		if got := newWebAuthn(u) != nil; got != want {
			t.Errorf("%q: %v", u, got)
		}
	}
	s := newTest(t)
	if a := s.do("GET", "/auth/methods", nil); !strings.Contains(a.Raw, `"webauthn":false`) {
		t.Error(a.Raw)
	}
}
