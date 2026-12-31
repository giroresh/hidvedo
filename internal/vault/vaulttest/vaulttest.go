// SPDX-License-Identifier: MPL-2.0

// Package vaulttest is a small stand-in for OpenBao, only for tests.
package vaulttest

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// Fake behaves like OpenBao for the few requests we use.
type Fake struct {
	*httptest.Server
	lock     sync.Mutex
	Entries  map[string]map[string]string // full path, for example secret/hidvedo/x
	Token    string                       // the valid one
	Logins   int
	Sealed   bool
	ReadOnly bool
	TooMuch  bool // the login may do everything
}

// New starts one. Role "role", secret ID "secret-id", path secret/hidvedo.
func New(t *testing.T) *Fake {
	f := &Fake{Entries: map[string]map[string]string{}, Token: "token-0"}
	f.Server = httptest.NewServer(f)
	t.Cleanup(f.Close)
	return f
}

// Get returns all paths and one entry.
func (f *Fake) Get(path string) map[string]string {
	f.lock.Lock()
	defer f.lock.Unlock()
	return f.Entries[path]
}

// Paths returns all paths.
func (f *Fake) Paths() (out []string) {
	f.lock.Lock()
	defer f.lock.Unlock()
	for p := range f.Entries {
		out = append(out, p)
	}
	return out
}

// Set changes how it behaves.
func (f *Fake) Set(change func(*Fake)) { f.lock.Lock(); change(f); f.lock.Unlock() }

func (f *Fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.lock.Lock()
	defer f.lock.Unlock()
	send := func(v any) { json.NewEncoder(w).Encode(v) }
	var in map[string]any
	json.NewDecoder(r.Body).Decode(&in)
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	switch {
	case f.Sealed:
		refuse(w, 503)
		return
	case path == "auth/approle/login":
		if in["role_id"] != "role" || in["secret_id"] != "secret-id" {
			refuse(w, 400)
			return
		}
		f.Logins++
		send(map[string]any{"auth": map[string]any{"client_token": f.Token, "lease_duration": 3600}})
		return
	case r.Header.Get("X-Vault-Token") != f.Token:
		refuse(w, 403)
		return
	case path == "auth/token/lookup-self":
		send(map[string]any{})
		return
	case path == "sys/capabilities-self":
		data := map[string]any{}
		for _, p := range in["paths"].([]any) {
			data[p.(string)] = []string{map[bool]string{true: "read", false: "deny"}[f.TooMuch]}
		}
		send(map[string]any{"data": data})
		return
	}
	if op, isKey := strings.CutSuffix(path, "/hidvedo"); isKey && strings.HasPrefix(op, "transit/") {
		// The real one encrypts. Here it is enough to notice another purpose.
		text, _ := in["ciphertext"].(string)
		inside, right := strings.CutPrefix(text, "vault:v1:"+in["associated_data"].(string)+":")
		switch {
		case op == "transit/encrypt":
			send(map[string]any{"data": map[string]any{"ciphertext": "vault:v1:" + in["associated_data"].(string) + ":" + in["plaintext"].(string)}})
		case op == "transit/decrypt" && right:
			send(map[string]any{"data": map[string]any{"plaintext": inside}})
		default:
			refuse(w, 400)
		}
		return
	}
	rest, isData := strings.CutPrefix(path, "secret/data/")
	if !isData {
		rest = strings.TrimPrefix(path, "secret/metadata/")
	}
	full := "secret/" + rest
	if !strings.HasPrefix(full, "secret/hidvedo/") || f.ReadOnly && r.Method != "GET" {
		refuse(w, 403)
		return
	}
	switch {
	case isData && r.Method == "POST":
		e := map[string]string{}
		for k, v := range in["data"].(map[string]any) {
			e[k] = v.(string)
		}
		f.Entries[full] = e
		send(map[string]any{"data": map[string]any{"version": 1}})
	case isData && r.Method == "GET":
		if f.Entries[full] == nil {
			refuse(w, 404)
			return
		}
		send(map[string]any{"data": map[string]any{"data": f.Entries[full]}})
	case !isData && r.Method == "DELETE":
		delete(f.Entries, full)
		w.WriteHeader(204)
	default:
		refuse(w, 405)
	}
}

// refuse answers like the real one.
func refuse(w http.ResponseWriter, code int) {
	w.WriteHeader(code)
	io.WriteString(w, `{"errors":["no"]}`)
}
