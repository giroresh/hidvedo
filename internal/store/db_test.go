// SPDX-License-Identifier: MPL-2.0

package store

import (
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"hidvedo/internal/store/storetest"
)

func TestDialect(t *testing.T) {
	const q = "SELECT a FROM b WHERE c = ? AND d > ?"
	if got := sqliteDB.sql(q); got != q {
		t.Error(got)
	}
	if got := postgresDB.sql(q); got != "SELECT a FROM b WHERE c = $1 AND d > $2" {
		t.Error(got)
	}
	if got := postgresDB.sql("SELECT 1"); got != "SELECT 1" {
		t.Error(got)
	}
	if a := args([]any{true, false, "x", nil}); a[0] != int64(1) || a[1] != int64(0) || a[2] != "x" || a[3] != nil {
		t.Error(a)
	}
	if !errors.Is(conflict(&pgconn.PgError{Code: "23505"}), ErrConflict) || errors.Is(conflict(&pgconn.PgError{Code: "42601"}), ErrConflict) {
		t.Error("conflict isn't recognised")
	}
}

func TestPostgresAddress(t *testing.T) {
	for u, want := range map[string]string{
		"postgres://h@db.example.com/h?sslmode=verify-full":        "",
		"postgres://h@db.example.com/h?sslmode=disable":            "",
		"postgres://h@localhost/h":                                 "",
		"postgres://h@/h?host=/run/postgresql":                     "",
		"postgres://h@db.example.com/h":                            "sslmode=verify-full",
		"postgres://h@db.example.com/h?sslmode=prefer":             "sslmode=verify-full",
		"postgres://h@localhost,db.example.com/h":                  "sslmode=verify-full",
		"postgres://h:geheim@localhost/h":                          "must not contain the password",
		"postgres://h@localhost/h?password=geheim":                 "must not contain the password",
		"mysql://h@localhost/h":                                    "must look like",
		"host=localhost password=geheim":                           "must look like",
		"postgres://h@localhost/h?sslmode=nonsense":                "can't be used",
		"postgres://h@db.example.com/h?sslmode=verify-full&host=x": "",
	} {
		err := (Postgres{URL: u, Password: "p"}).Check()
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %v", u, err)
		} else if err != nil && strings.Contains(err.Error(), "geheim") {
			t.Errorf("the password is in the message: %v", err)
		}
	}
	c, err := Postgres{URL: "postgres://h@localhost/h", Password: "p"}.config()
	if err != nil || c.Password != "p" {
		t.Error("password not used", err)
	}
	if _, err := OpenPostgres(t.Context(), Postgres{URL: "x"}); err == nil {
		t.Error("nonsense accepted")
	}
	if _, err := OpenPostgres(t.Context(), Postgres{URL: "postgres://h@127.0.0.1:1/h"}); err == nil {
		t.Error("no server, no error")
	}
}

func TestPostgres(t *testing.T) {
	u := storetest.Postgres(t)
	if u == "" {
		t.Skip("HIDVEDO_TEST_POSTGRES names no server")
	}
	s, err := OpenPostgres(t.Context(), Postgres{URL: u})
	must(t, err)
	if s.Kind() != "PostgreSQL" {
		t.Error(s.Kind())
	}
	names := ""
	for _, f := range s.Where() {
		names += f.Name + " "
		if f.Value == "" {
			t.Error(f.Name, "is empty")
		}
	}
	if names != "engine host port database user " {
		t.Error(names)
	}
	must(t, s.CreateTenant(t.Context(), Tenant{ID: "t1", Name: "T"}))
	must(t, s.Log(t.Context(), "t1", change))
	if _, err := s.db.ExecContext(t.Context(), "UPDATE change_log SET action = 'x'"); err == nil {
		t.Error("the change log could be changed")
	}
	again, err := OpenPostgres(t.Context(), Postgres{URL: u})
	must(t, err)
	_, err = again.db.ExecContext(t.Context(), "INSERT INTO schema_version VALUES (999, 0)")
	must(t, err)
	again.Close()
	if _, err := OpenPostgres(t.Context(), Postgres{URL: u}); err == nil || !strings.Contains(err.Error(), "newer version") {
		t.Error(err)
	}
	s.Close()
	if err := s.tx(t.Context(), func(*dbTx) error { return nil }); !errors.Is(err, sql.ErrConnDone) && err == nil {
		t.Error("closed database works")
	}
}

// Two people at the same moment must not remove each other's safety net.
func TestSameTime(t *testing.T) {
	s, _ := open(t)
	must(t, s.CreateTenant(t.Context(), Tenant{ID: "t1", Name: "T"}))
	res := make(chan error, 8)
	for i := range 8 {
		go func() {
			res <- s.CreateFirstAdmin(t.Context(), "t1", User{ID: string(rune('a' + i)), Name: string(rune('a' + i))}, "H", change)
		}()
	}
	made := 0
	for range 8 {
		if err := <-res; err == nil {
			made++
		} else if !errors.Is(err, ErrConflict) {
			t.Error(err)
		}
	}
	if made != 1 {
		t.Errorf("%d first admins", made)
	}
}
