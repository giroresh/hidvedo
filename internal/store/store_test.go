// SPDX-License-Identifier: MPL-2.0

package store

import (
	"hidvedo/internal/store/storetest"

	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hidvedo/internal/ids"
)

// open gives an empty database: PostgreSQL if HIDVEDO_TEST_POSTGRES names a
// server, otherwise SQLite.
func open(t *testing.T) (*Store, string) {
	t.Helper()
	if u := storetest.Postgres(t); u != "" {
		s, err := OpenPostgres(t.Context(), Postgres{URL: u})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s, u
	}
	return openFile(t)
}

func openFile(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "á b?#%.db") // unusual names must work too
	s, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, path
}

var change = Change{ActorType: "user", ActorName: "Anna", Action: "test"}

func withAdmin(t *testing.T) (*Store, string) {
	t.Helper()
	s, _ := open(t)
	if err := s.CreateTenant(t.Context(), Tenant{ID: "t1", Name: "T"}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateFirstAdmin(t.Context(), "t1", User{ID: "u1", Name: "Anna"}, "HASH", change); err != nil {
		t.Fatal(err)
	}
	return s, "t1"
}

func count(t *testing.T, s *Store, q string) (n int) {
	t.Helper()
	if err := s.db.QueryRowContext(t.Context(), q).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestOpen(t *testing.T) {
	s, path := openFile(t)
	if err := s.Ping(t.Context()); err != nil {
		t.Error(err)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("others may read the database: %v %v", st, err)
	}
	if n := count(t, s, "PRAGMA foreign_keys"); n != 1 {
		t.Error("references aren't checked")
	}
	again, err := Open(t.Context(), path) // second start: nothing to do
	if err != nil {
		t.Fatal(err)
	}
	if _, err := again.db.Exec("INSERT INTO schema_version VALUES (999, 0)"); err != nil {
		t.Fatal(err)
	}
	again.Close()
	if _, err := Open(t.Context(), path); err == nil || !strings.Contains(err.Error(), "newer version") {
		t.Errorf("a newer database was opened: %v", err)
	}
	if _, err := Open(t.Context(), filepath.Join(t.TempDir(), "no", "x")); err == nil {
		t.Error("missing folder accepted")
	}
}

func TestOnlyOneTenant(t *testing.T) {
	s, _ := openFile(t)
	if _, err := s.OnlyTenant(t.Context()); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	for i, id := range []string{"t1", "t2"} {
		if err := s.CreateTenant(t.Context(), Tenant{ID: id, Name: "T", WrappedKey: "K"}); (err == nil) != (i == 0) {
			t.Errorf("%s: %v", id, err)
		}
	}
	if tn, err := s.OnlyTenant(t.Context()); err != nil || tn != (Tenant{"t1", "T", "K"}) {
		t.Error(tn, err)
	}
}

func TestFirstAdmin(t *testing.T) {
	s, tn := withAdmin(t)
	if yes, err := s.HasUsers(t.Context(), tn); !yes || err != nil {
		t.Error(yes, err)
	}
	if err := s.CreateFirstAdmin(t.Context(), tn, User{ID: "u2", Name: "Eve"}, "H", change); !errors.Is(err, ErrConflict) {
		t.Errorf("a second first admin: %v", err)
	}
	u, err := s.User(t.Context(), tn, "u1")
	if err != nil || u.Role != "admin" || u.Theme != "auto" || len(u.Sources) != 1 || u.Sources[0] != "local" {
		t.Errorf("%+v %v", u, err)
	}
	if id, h, err := s.LocalUser(t.Context(), tn, " ANNA "); id != "u1" || h != "HASH" || err != nil {
		t.Error(id, h, err)
	}
	// Nothing is visible with another tenant.
	if _, err := s.User(t.Context(), "t2", "u1"); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	if _, _, err := s.LocalUser(t.Context(), "t2", "anna"); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
}

func TestPreferences(t *testing.T) {
	s, tn := withAdmin(t)
	if err := s.SetPreferences(t.Context(), tn, "u1", "hu", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPreferences(t.Context(), tn, "u1", "", "dark"); err != nil {
		t.Fatal(err)
	}
	if u, _ := s.User(t.Context(), tn, "u1"); u.Language != "hu" || u.Theme != "dark" {
		t.Errorf("%+v", u)
	}
	if err := s.SetPreferences(t.Context(), tn, "nobody", "hu", ""); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
}

func TestFactors(t *testing.T) {
	s, tn := withAdmin(t)
	ctx := t.Context()
	add := func(id string) {
		t.Helper()
		if err := s.AddFactor(ctx, tn, Factor{ID: id, UserID: "u1", Type: "totp", Name: id, Secret: "S"}); err != nil {
			t.Fatal(err)
		}
	}
	add("f1")
	add("f2") // replaces f1, which was never confirmed
	if err := s.UseStep(ctx, tn, "f2", 5); !errors.Is(err, ErrNotFound) {
		t.Error("an unconfirmed factor was used")
	}
	if err := s.ConfirmFactor(ctx, tn, "u1", "f2", "new", 10, "", change); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmFactor(ctx, tn, "u1", "f2", "new", 11, "", change); !errors.Is(err, ErrNotFound) {
		t.Error("confirmed twice")
	}
	for step, want := range map[int64]error{10: ErrNotFound, 9: ErrNotFound, 11: nil} {
		if err := s.UseStep(ctx, tn, "f2", step); !errors.Is(err, want) {
			t.Errorf("step %d: %v", step, err)
		}
	}
	if fs, err := s.Factors(ctx, tn, "u1"); err != nil || len(fs) != 1 || fs[0].ID != "f2" || !fs[0].Confirmed || fs[0].LastStep != 11 {
		t.Errorf("%+v %v", fs, err)
	}
	if err := s.DeleteFactor(ctx, tn, "u1", "f2", change); !errors.Is(err, ErrConflict) {
		t.Errorf("the last factor of an admin was removed: %v", err)
	}
	add("f3")
	if err := s.DeleteFactor(ctx, tn, "u1", "f2", change); !errors.Is(err, ErrConflict) {
		t.Errorf("an unconfirmed factor counted: %v", err)
	}
	if err := s.ConfirmFactor(ctx, tn, "u1", "f3", "new", 1, "", change); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteFactor(ctx, tn, "u1", "f2", change); err != nil {
		t.Error(err)
	}
	if err := s.DeleteFactor(ctx, tn, "u1", "f2", change); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
}

func TestSessions(t *testing.T) {
	s, tn := withAdmin(t)
	ctx := t.Context()
	now := time.Now().Truncate(time.Microsecond)
	n := Session{TenantID: tn, UserID: "u1", Level: LevelSecondFactor, LoginAt: now, LastSeenAt: now, ExpireAt: now.Add(time.Hour)}
	if err := s.CreateSession(ctx, "old", n); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Session(ctx, "old"); err != nil || !got.LoginAt.Equal(now) || got.Level != LevelSecondFactor {
		t.Errorf("%+v %v", got, err)
	}
	if count(t, s, "SELECT COUNT(*) FROM session WHERE token_hash = 'old'") != 0 || count(t, s, "SELECT COUNT(*) FROM session WHERE token_hash = '"+ids.Hash("old")+"'") != 1 {
		t.Error("the token itself is in the database")
	}
	if err := s.TouchSession(ctx, "old", now.Add(time.Minute)); err != nil {
		t.Error(err)
	}
	n.Level = LevelFull
	if err := s.ReplaceSession(ctx, "old", "new", n, change); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceSession(ctx, "old", "new2", n, change); !errors.Is(err, ErrNotFound) {
		t.Error("replaced twice")
	}
	if _, err := s.Session(ctx, "old"); !errors.Is(err, ErrNotFound) {
		t.Error("the old token still works")
	}
	if _, err := s.db.Exec("UPDATE users SET state = 'locked'"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Session(ctx, "new"); !errors.Is(err, ErrNotFound) {
		t.Error("the session of a locked user still works")
	}
	if _, _, err := s.LocalUser(ctx, tn, "anna"); !errors.Is(err, ErrNotFound) {
		t.Error("a locked user can log in")
	}
	s.db.Exec("UPDATE users SET state = 'active'")
	n.ExpireAt = now.Add(-time.Second)
	if err := s.CreateSession(ctx, "expired", n); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Session(ctx, "expired"); !errors.Is(err, ErrNotFound) {
		t.Error("an expired session works")
	}
	if err := s.DeleteSession(ctx, "new"); err != nil {
		t.Error(err)
	}
	if _, err := s.Session(ctx, "new"); !errors.Is(err, ErrNotFound) {
		t.Error("works after logout")
	}
}

func TestChangeLog(t *testing.T) {
	s, tn := withAdmin(t)
	if err := s.Log(t.Context(), tn, change); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, "SELECT COUNT(*) FROM change_log"); n != 2 {
		t.Errorf("%d entries", n)
	}
	if _, err := s.db.Exec("UPDATE change_log SET action = 'x'"); err == nil {
		t.Error("an entry was changed")
	}
	// A change without its log entry must not happen.
	bad := change
	bad.ActorType = "nobody"
	if err := s.AddFactor(t.Context(), tn, Factor{ID: "f", UserID: "u1", Type: "totp", Name: "f", Secret: "S"}); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmFactor(t.Context(), tn, "u1", "f", "new", 1, "", bad); err == nil {
		t.Error("wrong entry accepted")
	}
	if fs, _ := s.Factors(t.Context(), tn, "u1"); fs[0].Confirmed {
		t.Error("changed without an entry in the log")
	}
}

func TestClosedDatabase(t *testing.T) {
	s, tn := withAdmin(t)
	s.Close()
	ctx := context.Background()
	for name, err := range map[string]error{
		"ping": s.Ping(ctx), "log": s.Log(ctx, tn, change), "touch": s.TouchSession(ctx, "x", time.Now()), "add": s.AddFactor(ctx, tn, Factor{}),
		"tenant": func() error { _, e := s.OnlyTenant(ctx); return e }(), "user": func() error { _, e := s.User(ctx, tn, "u1"); return e }(),
		"factors": func() error { _, e := s.Factors(ctx, tn, "u1"); return e }(),
	} {
		if err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
