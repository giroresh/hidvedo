// SPDX-License-Identifier: MPL-2.0

// Package storetest gives tests an empty database of either kind.
package storetest

import (
	"crypto/rand"
	"database/sql"
	"os"
	"strings"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// Postgres returns the address of an empty place in the PostgreSQL server named
// in HIDVEDO_TEST_POSTGRES, or nothing. It is removed after the test.
func Postgres(t testing.TB) string {
	t.Helper()
	base := os.Getenv("HIDVEDO_TEST_POSTGRES")
	if base == "" {
		return ""
	}
	db, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal(err)
	}
	name := "t" + strings.ToLower(rand.Text())
	if _, err := db.Exec("CREATE SCHEMA " + name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.Exec("DROP SCHEMA " + name + " CASCADE")
		db.Close()
	})
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	return base + sep + "search_path=" + name
}
