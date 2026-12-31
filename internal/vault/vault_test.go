// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"hidvedo/internal/vault/vaulttest"
)

func open(t *testing.T, f *vaulttest.Fake) *Client {
	t.Helper()
	v, err := New(Config{Address: f.URL, Path: "secret/hidvedo", RoleID: "role", SecretID: "secret-id"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Close)
	return v
}

func TestSettings(t *testing.T) {
	for _, bad := range []string{"", "bao.example.com", "http://bao.example.com:8200", "ftp://localhost", "https://u:p@bao.example.com", "https://bao.example.com/ui", "https://bao.example.com?x"} {
		if _, err := New(Config{Address: bad, Path: "a/b"}); !errors.Is(err, ErrAddress) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	for _, bad := range []string{"", "secret", "secret/../sys", "secret/a b", "secret//x", "secret/x?y"} {
		if _, err := New(Config{Address: "https://bao.example.com", Path: bad}); !errors.Is(err, ErrPath) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	for _, good := range []string{"https://bao.example.com:8200/", "http://127.0.0.1:8200", "http://[::1]:8200", "http://localhost:8200"} {
		if _, err := New(Config{Address: good, Path: "/secret/hidvedo/"}); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
	if _, err := New(Config{Address: "https://x", Path: "a/b", CAFile: "/missing"}); !errors.Is(err, ErrCA) {
		t.Error(err)
	}
}

func TestStoring(t *testing.T) {
	f := vaulttest.New(t)
	v := open(t, f)
	ctx := t.Context()
	if err := v.Put(ctx, "t/users/u/p", map[string]string{"private_key": "k"}); err != nil {
		t.Fatal(err)
	}
	if f.Get("secret/hidvedo/t/users/u/p") == nil || v.Show("t/x") != "secret/hidvedo/t/x" {
		t.Error(f.Paths())
	}
	if d, err := v.Get(ctx, "t/users/u/p"); err != nil || d["private_key"] != "k" {
		t.Error(d, err)
	}
	if f.Logins != 1 {
		t.Error("logged in again for every request")
	}
	f.Set(func(f *vaulttest.Fake) { f.Token = "token-1" }) // the old login was withdrawn
	if err := v.Delete(ctx, "t/users/u/p"); err != nil {
		t.Error(err)
	}
	if err := v.Delete(ctx, "t/users/u/p"); err != nil {
		t.Error("deleting twice:", err)
	}
	if _, err := v.Get(ctx, "t/users/u/p"); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	for _, bad := range []string{"", "../x", "a//b", "a/../../b", "a b"} {
		_, err := v.Get(ctx, bad)
		if !errors.Is(err, ErrPath) || !errors.Is(v.Put(ctx, bad, nil), ErrPath) || !errors.Is(v.Delete(ctx, bad), ErrPath) {
			t.Errorf("left its own path with %q", bad)
		}
	}
}

func TestCheck(t *testing.T) {
	f := vaulttest.New(t)
	v := open(t, f)
	if w, err := v.Check(t.Context()); err != nil || len(w) != 0 || len(f.Paths()) != 0 {
		t.Error(w, err, f.Paths())
	}
	f.Set(func(f *vaulttest.Fake) { f.TooMuch = true })
	if w, err := v.Check(t.Context()); err != nil || !slices.Equal(w, []string{"store_too_many_rights"}) {
		t.Error(w, err)
	}
	f.Set(func(f *vaulttest.Fake) { f.ReadOnly = true })
	if _, err := v.Check(t.Context()); !errors.Is(err, ErrForbidden) {
		t.Error(err)
	}
	f.Set(func(f *vaulttest.Fake) { f.Sealed = true })
	if _, err := v.Check(t.Context()); !errors.Is(err, ErrSealed) {
		t.Error(err)
	}
	v.c.SecretID, v.token = "wrong", ""
	f.Set(func(f *vaulttest.Fake) { f.Sealed = false })
	if _, err := v.Check(t.Context()); !errors.Is(err, ErrLogin) {
		t.Error(err)
	}
	f.Close()
	if _, err := v.Check(t.Context()); !errors.Is(err, ErrUnreachable) {
		t.Error(err)
	}
}

// The token must not follow a redirect to another computer, and errors must
// not repeat what the other side wrote.
func TestStrangeAnswers(t *testing.T) {
	stolen := false
	thief := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { stolen = true }))
	defer thief.Close()
	status := 307
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/login") {
			w.Write([]byte(`{"auth":{"client_token":"x"}}`))
			return
		}
		w.Header().Set("Location", thief.URL)
		w.WriteHeader(status)
		w.Write([]byte("private_key=abc"))
	}))
	defer s.Close()
	v, _ := New(Config{Address: s.URL, Path: "a/b"})
	for _, status = range []int{307, 500, 200} {
		_, err := v.Get(t.Context(), "x")
		if !errors.Is(err, ErrUnexpected) || strings.Contains(err.Error(), "abc") {
			t.Errorf("%d: %v", status, err)
		}
	}
	if stolen {
		t.Error("the token went to another computer")
	}
}

func TestOwnAuthority(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }))
	defer s.Close()
	v, _ := New(Config{Address: s.URL, Path: "a/b"})
	if _, err := v.Get(t.Context(), "x"); !errors.Is(err, ErrUnreachable) {
		t.Error("accepted an unknown certificate:", err)
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0o600)
	v, err := New(Config{Address: s.URL, Path: "a/b", CAFile: ca})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Get(t.Context(), "x"); !errors.Is(err, ErrSealed) {
		t.Error(err)
	}
}

// A wrong address must not look like a wrong login.
func TestOtherServer(t *testing.T) {
	for _, answer := range []string{"<html>Forbidden</html>", `{"status":"KO"}`, "null"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, answer)
		}))
		v, err := New(Config{Address: srv.URL, Path: "secret/x", RoleID: "r", SecretID: "s"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.Check(t.Context()); !errors.Is(err, ErrUnexpected) || errors.Is(err, ErrLogin) {
			t.Error(answer, err)
		}
		srv.Close()
	}
}
