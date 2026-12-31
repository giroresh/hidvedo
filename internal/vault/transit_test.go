// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"hidvedo/internal/vault/vaulttest"
)

func TestTransit(t *testing.T) {
	f := vaulttest.New(t)
	at := func(address, path string) *Client {
		v, err := New(Config{Address: address, Path: path, RoleID: "role", SecretID: "secret-id"})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	v := at(f.URL, "transit/hidvedo")
	text, err := v.Encrypt(t.Context(), []byte("key"), []byte("t1"))
	if err != nil {
		t.Fatal(err)
	}
	if b, err := v.Decrypt(t.Context(), text, []byte("t1")); err != nil || string(b) != "key" {
		t.Error(string(b), err)
	}
	if _, err := v.Decrypt(t.Context(), text, []byte("t2")); err == nil {
		t.Error("decrypted for another purpose")
	}
	if w := v.KeyRights(t.Context()); len(w) != 0 {
		t.Error(w)
	}
	f.Set(func(f *vaulttest.Fake) { f.TooMuch = true })
	if w := v.KeyRights(t.Context()); !slices.Equal(w, []string{"store_too_many_rights"}) {
		t.Error(w)
	}
	if _, err := at(f.URL, "a/b/c").Encrypt(t.Context(), nil, nil); !errors.Is(err, ErrPath) {
		t.Error(err)
	}
	// Answers that aren't from a Transit engine.
	for _, answer := range []string{`{"data":{}}`, `{"data":{"plaintext":"%"}}`} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "login") {
				io.WriteString(w, `{"auth":{"client_token":"x"}}`)
				return
			}
			io.WriteString(w, answer)
		}))
		if _, err := at(s.URL, "transit/x").Decrypt(t.Context(), "x", nil); !errors.Is(err, ErrUnexpected) {
			t.Error(answer, err)
		}
		s.Close()
	}
}
