// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hidvedo/internal/ids"
	"hidvedo/internal/store"
	"hidvedo/internal/store/storetest"
)

// prepared starts a server once and adds an admin.
func prepared(t *testing.T) config {
	t.Helper()
	c := testConfig(t, "none")
	_, stop := start(t, &c)
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	addAdmin(t, c)
	return c
}

func addAdmin(t *testing.T, c config) {
	t.Helper()
	st, err := openStore(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	tn, err := st.OnlyTenant(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateFirstAdmin(t.Context(), tn.ID, store.User{ID: ids.New(), Name: "Anna"}, "HASH", store.Change{ActorType: "system", ActorName: "t", Action: "t"}); err != nil {
		t.Fatal(err)
	}
}

func users(t *testing.T, c config) int {
	t.Helper()
	st, err := openStore(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	tn, err := st.OnlyTenant(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.Users(t.Context(), tn.ID, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	return len(u)
}

func TestBackupAndRestore(t *testing.T) {
	c := prepared(t)
	var file, said bytes.Buffer
	if err := backup(t.Context(), c, &file); err != nil {
		t.Fatal(err)
	}
	good := bytes.Clone(file.Bytes())

	// A server with other data and the same master key gets the backup.
	n := testConfig(t, "none")
	n.keyDir = c.keyDir
	_, stop := start(t, &n)
	stop()
	if users(t, n) != 0 {
		t.Fatal("not empty")
	}
	if err := restore(t.Context(), n, bytes.NewReader(good), &said); err != nil || !strings.Contains(said.String(), "Nothing has changed yet") {
		t.Fatal(err, said.String())
	}
	if st, err := os.Stat(n.restoreFile()); err != nil || st.Mode().Perm() != 0o600 {
		t.Error(st, err)
	}
	if users(t, n) != 0 {
		t.Error("changed before the restart")
	}
	_, stop = start(t, &n)
	stop()
	if users(t, n) != 1 {
		t.Error("not restored")
	}
	if _, err := os.Stat(n.restoreFile()); err == nil {
		t.Error("would be restored again")
	}
	kept, _ := filepath.Glob(filepath.Join(n.dataDir, "before-restore-*.backup"))
	if len(kept) != 1 {
		t.Fatal(kept)
	}
	if raw, err := os.ReadFile(kept[0]); err != nil {
		t.Error(err)
	} else if _, err := store.ReadBackup(bytes.NewReader(raw)); err != nil {
		t.Error("the kept state can't be read", err)
	}

	// Another master key: refused, and the server goes on with its own data.
	other := prepared(t)
	if err := restore(t.Context(), other, bytes.NewReader(good), io.Discard); err == nil || !strings.Contains(err.Error(), "master key") {
		t.Error(err)
	}
	for _, bad := range [][]byte{good, []byte("nonsense")} {
		os.WriteFile(other.restoreFile(), bad, 0o600)
		_, stop = start(t, &other)
		stop()
		if _, err := os.Stat(other.restoreFile()); err == nil || users(t, other) != 1 {
			t.Error("a bad backup did something")
		}
	}
	if err := restore(t.Context(), other, strings.NewReader("nonsense"), io.Discard); err == nil {
		t.Error("nonsense accepted")
	}
	if err := backup(t.Context(), testConfig(t, "none"), io.Discard); err == nil {
		t.Error("a backup of nothing")
	}
}

func TestPostgresSettings(t *testing.T) {
	file := filepath.Join(t.TempDir(), "password")
	kv := map[string]string{"HIDVEDO_DATABASE_URL": "postgres://h@db.example.com/h?sslmode=verify-full", "HIDVEDO_DATABASE_PASSWORD_FILE": file}
	if _, err := settings(env(kv)); err == nil {
		t.Error("a missing file was accepted")
	}
	os.WriteFile(file, []byte("geheim\n"), 0o600)
	if c, err := settings(env(kv)); err != nil || c.postgres.Password != "geheim" {
		t.Error(err)
	}
	kv["HIDVEDO_DATABASE_URL"] = "postgres://h:geheim@localhost/h"
	if _, err := settings(env(kv)); err == nil || strings.Contains(err.Error(), "geheim") {
		t.Error(err)
	}
	c := prepared(t)
	c.postgres.URL = "postgres://h@127.0.0.1:1/h"
	if _, err := prepareStore(t.Context(), c); err == nil {
		t.Error("started without its database")
	}
	if _, err := os.Stat(c.databaseFile()); err != nil {
		t.Error("the file must stay", err)
	}
}

func TestMoveToPostgres(t *testing.T) {
	u := storetest.Postgres(t)
	if u == "" {
		t.Skip("HIDVEDO_TEST_POSTGRES names no server")
	}
	c := prepared(t)
	c.postgres.URL = u
	for range 2 { // the second start has nothing to move
		_, stop := start(t, &c)
		if err := stop(); err != nil {
			t.Fatal(err)
		}
		if users(t, c) != 1 {
			t.Error("the admin isn't there")
		}
		if _, err := os.Stat(c.databaseFile() + ".moved"); err != nil {
			t.Error(err)
		}
		if _, err := os.Stat(c.databaseFile()); err == nil {
			t.Error("the old file still looks as if it was used")
		}
	}
}

// The same steps with a second SQLite file, so that they are tested everywhere.
func TestMoveFromFile(t *testing.T) {
	c := prepared(t)
	to, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer to.Close()
	for range 2 {
		if err := moveFromFile(t.Context(), c, to); err != nil {
			t.Fatal(err)
		}
	}
	if empty, err := to.Empty(t.Context()); empty || err != nil {
		t.Error("nothing was moved", err)
	}
	if _, err := os.Stat(c.databaseFile() + ".moved"); err != nil {
		t.Error(err)
	}
	// Two databases with data: never overwrite one of them.
	d := prepared(t)
	if err := moveFromFile(t.Context(), d, to); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(d.databaseFile()); err != nil {
		t.Error("the file must stay", err)
	}
}
