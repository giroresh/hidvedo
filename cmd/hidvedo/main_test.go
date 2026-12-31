// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"hidvedo/internal/masterkey"
	"hidvedo/internal/store"
	"hidvedo/internal/vault"
	"hidvedo/internal/vault/vaulttest"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func env(kv map[string]string) func(string) string { return func(k string) string { return kv[k] } }

func TestSettings(t *testing.T) {
	c, err := settings(env(nil))
	if err != nil || c.listen != "127.0.0.1:8733" || c.tlsMode != "generated" {
		t.Errorf("%+v %v", c, err)
	}
	c, err = settings(env(map[string]string{"HIDVEDO_TRUSTED_PROXIES": "127.0.0.1 10.0.0.0/8", "HIDVEDO_NAMES": "vpn.example.com"}))
	if err != nil || len(c.proxies) != 2 || c.names[len(c.names)-1] != "vpn.example.com" {
		t.Errorf("%+v %v", c, err)
	}
	for _, bad := range []map[string]string{
		{"HIDVEDO_TLS": "maybe"}, {"HIDVEDO_TLS": "files"}, {"HIDVEDO_TRUSTED_PROXIES": "x"},
		{"HIDVEDO_DATA_DIR": "/a", "HIDVEDO_KEY_DIR": "/a/"},
		{"HIDVEDO_PUBLIC_URL": "vpn.example.com"}, {"HIDVEDO_PUBLIC_URL": "https://a/b"}, {"HIDVEDO_PUBLIC_URL": "ftp://a"},
		{"HIDVEDO_OIDC_ISSUER": "https://login.example.com"},
	} {
		if _, err := settings(env(bad)); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

func TestSettingsLoginService(t *testing.T) {
	file := filepath.Join(t.TempDir(), "secret")
	kv := map[string]string{"HIDVEDO_PUBLIC_URL": "https://vpn.example.com:8733", "HIDVEDO_OIDC_ISSUER": "https://login.example.com", "HIDVEDO_OIDC_CLIENT_ID": "hidvedo",
		"HIDVEDO_OIDC_CLIENT_SECRET_FILE": file, "HIDVEDO_OIDC_ADMIN_GROUP": "admins"}
	if _, err := settings(env(kv)); err == nil {
		t.Error("a missing file was accepted")
	}
	if err := os.WriteFile(file, []byte("very-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := settings(env(kv))
	if err != nil || c.oidc == nil || c.oidc.ClientSecret != "very-secret" || c.oidc.AdminGroup != "admins" || c.names[len(c.names)-1] != "vpn.example.com" {
		t.Errorf("%+v %v", c, err)
	}
	kv["HIDVEDO_OIDC_ISSUER"] = "http://login.example.com"
	if _, err := settings(env(kv)); err == nil {
		t.Error("a login service without encryption was accepted")
	}
}

func TestSettingsLDAP(t *testing.T) {
	file := filepath.Join(t.TempDir(), "password")
	kv := map[string]string{"HIDVEDO_LDAP_ADDRESS": "ldap://ldap.example.com", "HIDVEDO_LDAP_BIND_DN": "cn=reader,dc=example", "HIDVEDO_LDAP_BASE_DN": "dc=example", "HIDVEDO_LDAP_PASSWORD_FILE": file}
	if _, err := settings(env(kv)); err == nil {
		t.Error("passwords without encryption were accepted")
	}
	kv["HIDVEDO_LDAP_START_TLS"] = "yes"
	if _, err := settings(env(kv)); err == nil {
		t.Error("a missing file was accepted")
	}
	for text, ok := range map[string]bool{"\n": false, "very-secret\n": true} {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if c, err := settings(env(kv)); (err == nil) != ok || ok && (c.ldap.Password != "very-secret" || c.ldap.LoginField != "uid") {
			t.Errorf("%q %+v %v", text, c, err)
		}
	}
}

func testConfig(t *testing.T, mode string) config {
	t.Helper()
	return config{listen: "127.0.0.1:0", dataDir: t.TempDir(), keyDir: t.TempDir(), tlsMode: mode, names: []string{"localhost"}}
}

// start runs a server until stop is called.
func start(t *testing.T, c *config) (out *bytes.Buffer, stop func() error) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c.listen = l.Addr().String()
	ctx, cancel := context.WithCancel(t.Context())
	out = &bytes.Buffer{}
	done := make(chan error, 1)
	go func() { done <- serve(ctx, *c, l, out) }()
	for range 100 {
		if err = health(*c); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("server stopped: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	return out, func() error { cancel(); return <-done }
}

func TestServe(t *testing.T) {
	c := testConfig(t, "generated")
	out, stop := start(t, &c)
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	first := out.String()
	code := regexp.MustCompile(`[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}`).FindString(first)
	if code == "" || !regexp.MustCompile(`([0-9A-F]{2}:){31}`).MatchString(first) {
		t.Fatalf("no code or fingerprint: %s", first)
	}
	t.Setenv("HIDVEDO_DATA_DIR", c.dataDir)
	var shown bytes.Buffer
	if err := run([]string{"setup-code"}, &shown); err != nil || strings.TrimSpace(shown.String()) != code {
		t.Errorf("%q %v", shown.String(), err)
	}
	out, stop = start(t, &c)
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if out.String() != first {
		t.Error("another code or certificate after a restart")
	}
	for _, f := range []string{"hidvedo.db", "setup-code", "page.key"} {
		if st, err := os.Stat(filepath.Join(c.dataDir, f)); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", f, st, err)
		}
	}
	inManager(t, c)
	// A lost or foreign master key must stop the start, never make a new one.
	key := filepath.Join(c.keyDir, "master.key")
	old, _ := os.ReadFile(key)
	os.Remove(key)
	try := func() string {
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		err := serve(t.Context(), c, l, io.Discard)
		if err == nil {
			t.Fatal("started")
		}
		return err.Error()
	}
	if msg := try(); !strings.Contains(msg, "backup") {
		t.Error(msg)
	}
	if _, err := os.Stat(key); err == nil {
		t.Error("a new master key was made")
	}
	other := testConfig(t, "none")
	_, stop = start(t, &other)
	stop()
	foreign, _ := os.ReadFile(filepath.Join(other.keyDir, "master.key"))
	os.WriteFile(key, foreign, 0o600)
	if msg := try(); !strings.Contains(msg, "doesn't belong") {
		t.Error(msg)
	}
	os.WriteFile(key, old, 0o600)
	_, stop = start(t, &c)
	stop()
}

func TestCertificateFiles(t *testing.T) {
	made := testConfig(t, "generated")
	_, stop := start(t, &made)
	stop()
	c := testConfig(t, "files")
	c.cert, c.key = filepath.Join(made.dataDir, "page.crt"), filepath.Join(made.dataDir, "page.key")
	_, stop = start(t, &c)
	stop()
	c.cert = "/missing"
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	if err := serve(t.Context(), c, l, io.Discard); err == nil {
		t.Error("started without a certificate")
	}
}

func TestRunRefuses(t *testing.T) {
	t.Setenv("HIDVEDO_DATA_DIR", t.TempDir())
	t.Setenv("HIDVEDO_LISTEN", "127.0.0.1:1")
	for _, args := range [][]string{nil, {"dance"}, {"serve", "x"}, {"setup-code"}, {"health"}} {
		if err := run(args, io.Discard); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
	t.Setenv("HIDVEDO_LISTEN", "nonsense")
	for _, args := range [][]string{{"serve"}, {"health"}} {
		if err := run(args, io.Discard); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}

// inManager moves the master key into the secret manager, starts, and moves it back.
func inManager(t *testing.T, c config) {
	t.Helper()
	f := vaulttest.New(t)
	st, err := store.Open(t.Context(), filepath.Join(c.dataDir, "hidvedo.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	tn, k, err := openTenant(t.Context(), st, c.keyDir)
	if err != nil {
		t.Fatal(err)
	}
	set := func(wrapped string) {
		if err := st.SetWrappedKey(t.Context(), tn.ID, wrapped, "x", "", store.Change{ActorType: "system", ActorName: "test", Action: "test"}); err != nil {
			t.Fatal(err)
		}
	}
	key := filepath.Join(c.keyDir, "master.key")
	old, _ := os.ReadFile(key)
	w, _, err := masterkey.ToManager(t.Context(), c.keyDir, tn.ID, k, vault.Config{Address: f.URL, Path: "transit/hidvedo", RoleID: "role", SecretID: "secret-id"}, true)
	if err != nil {
		t.Fatal(err)
	}
	set(w)
	f.Set(func(f *vaulttest.Fake) { f.Sealed = true })
	if _, _, err := openTenant(t.Context(), st, c.keyDir); err == nil || !strings.Contains(err.Error(), "sealed") {
		t.Error(err)
	}
	if _, err := os.Stat(key); err != nil {
		t.Error("the old key was deleted before the new one worked")
	}
	f.Set(func(f *vaulttest.Fake) { f.Sealed = false })
	if _, k2, err := openTenant(t.Context(), st, c.keyDir); err != nil || k2 != k {
		t.Error(err)
	}
	if _, err := os.Stat(key); err == nil {
		t.Error("the old key is still there")
	}
	os.WriteFile(key, old, 0o600)
	set(tn.WrappedKey)
}

func TestPortalListener(t *testing.T) {
	path := filepath.Join(t.TempDir(), "portal.sock")
	for range 2 { // the second time over the leftover of the first
		l, err := portalListener(path)
		if err != nil {
			t.Fatal(err)
		}
		l.(*net.UnixListener).SetUnlinkOnClose(false)
		defer l.Close()
		if i, err := os.Stat(path); err != nil || i.Mode().Perm() != 0o660 {
			t.Error(i, err)
		}
	}
	if _, err := portalListener(filepath.Join(path+"-none", "s")); err == nil {
		t.Error("a missing folder was accepted")
	}
}
