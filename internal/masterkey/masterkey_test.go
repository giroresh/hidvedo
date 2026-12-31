// SPDX-License-Identifier: MPL-2.0

package masterkey

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hidvedo/internal/crypt"
	"hidvedo/internal/vault"
	"hidvedo/internal/vault/vaulttest"
)

func TestFile(t *testing.T) {
	dir, k := t.TempDir(), crypt.NewKey()
	w, isNew, err := ToFile(dir, "t1", k)
	if err != nil || !isNew || InManager(w) {
		t.Fatal(w, isNew, err)
	}
	if _, isNew, _ = ToFile(dir, "t1", k); isNew {
		t.Error("an existing file was replaced")
	}
	if got, err := Open(t.Context(), dir, "t1", w); err != nil || got != k {
		t.Error(err)
	}
	if _, err := Open(t.Context(), dir, "t2", w); err == nil {
		t.Error("opened for another tenant")
	}
	if _, err := Open(t.Context(), dir, "t1", "%"); err == nil {
		t.Error("damaged")
	}
	if _, err := Open(t.Context(), t.TempDir(), "t1", w); err == nil || !strings.Contains(err.Error(), "backup") {
		t.Error(err)
	}
	if _, _, err := ToFile(filepath.Join(dir, "missing"), "t1", k); err == nil {
		t.Error("no folder")
	}
}

func TestManager(t *testing.T) {
	dir, k, f := t.TempDir(), crypt.NewKey(), vaulttest.New(t)
	c := vault.Config{Address: f.URL, Path: "transit/hidvedo", RoleID: "role", SecretID: "secret-id"}
	if _, _, err := ToFile(dir, "t1", k); err != nil {
		t.Fatal(err)
	}
	w, warn, err := ToManager(t.Context(), dir, "t1", k, c, true)
	if err != nil || len(warn) != 0 || !InManager(w) {
		t.Fatal(w, warn, err)
	}
	if strings.Contains(w, "secret-id") {
		t.Error("the login is in the database")
	}
	if got, err := Open(t.Context(), dir, "t1", w); err != nil || got != k {
		t.Error(err)
	}
	if _, err := Open(t.Context(), dir, "t2", w); err == nil {
		t.Error("opened for another tenant")
	}
	second, _, err := ToManager(t.Context(), dir, "t1", k, c, true)
	if err != nil {
		t.Fatal(err)
	}
	// Until the database is changed, the old way must keep working.
	if _, err := Open(t.Context(), dir, "t1", w); err != nil {
		t.Error(err)
	}
	Tidy(dir, second)
	if l, _ := os.ReadDir(dir); len(l) != 1 {
		t.Error(l)
	}
	if _, err := Open(t.Context(), dir, "t1", second); err != nil {
		t.Error(err)
	}
	if _, err := Open(t.Context(), dir, "t1", w); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Error(err)
	}
	for _, bad := range []string{"transit:", "transit:../../x:vault:v1:x"} {
		if _, err := Open(t.Context(), dir, "t1", bad); err == nil {
			t.Error(bad)
		}
		Tidy(dir, bad)
	}
	if l, _ := os.ReadDir(dir); len(l) != 1 {
		t.Error("a damaged entry deleted files")
	}
	id, _, _ := parts(second)
	os.WriteFile(loginFile(dir, id), []byte("secret-id {"), 0o600)
	if _, err := Open(t.Context(), dir, "t1", second); err == nil || strings.Contains(err.Error(), "secret-id") {
		t.Error(err)
	}
	c.SecretID = "x"
	if _, _, err := ToManager(t.Context(), dir, "t1", k, c, true); !errors.Is(err, vault.ErrLogin) {
		t.Error(err)
	}
	c.Address = ""
	if _, _, err := ToManager(t.Context(), dir, "t1", k, c, true); !errors.Is(err, vault.ErrAddress) {
		t.Error(err)
	}
}
