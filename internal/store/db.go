// SPDX-License-Identifier: MPL-2.0

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// All statements in this package are written once, for both databases, with "?"
// for values. conn and dbTx translate the little that differs.

type dialect bool

const (
	sqliteDB   dialect = false
	postgresDB dialect = true
)

// sql numbers the values for PostgreSQL. No statement has a "?" in a text.
func (d dialect) sql(q string) string {
	if d == sqliteDB || !strings.Contains(q, "?") {
		return q
	}
	var b strings.Builder
	n := 0
	for _, r := range q {
		if r == '?' {
			n++
			fmt.Fprintf(&b, "$%d", n)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// args stores yes and no as 1 and 0, in both databases.
func args(list []any) []any {
	out := make([]any, len(list))
	for i, v := range list {
		if b, ok := v.(bool); ok {
			v = int64(0)
			if b {
				v = int64(1)
			}
		}
		out[i] = v
	}
	return out
}

type conn struct {
	*sql.DB
	dialect
}

func (c conn) ExecContext(ctx context.Context, q string, a ...any) (sql.Result, error) {
	return c.DB.ExecContext(ctx, c.sql(q), args(a)...)
}
func (c conn) QueryContext(ctx context.Context, q string, a ...any) (*sql.Rows, error) {
	return c.DB.QueryContext(ctx, c.sql(q), args(a)...)
}
func (c conn) QueryRowContext(ctx context.Context, q string, a ...any) *sql.Row {
	return c.DB.QueryRowContext(ctx, c.sql(q), args(a)...)
}

type dbTx struct {
	*sql.Tx
	dialect
}

func (t *dbTx) ExecContext(ctx context.Context, q string, a ...any) (sql.Result, error) {
	return t.Tx.ExecContext(ctx, t.sql(q), args(a)...)
}
func (t *dbTx) QueryContext(ctx context.Context, q string, a ...any) (*sql.Rows, error) {
	return t.Tx.QueryContext(ctx, t.sql(q), args(a)...)
}
func (t *dbTx) QueryRowContext(ctx context.Context, q string, a ...any) *sql.Row {
	return t.Tx.QueryRowContext(ctx, t.sql(q), args(a)...)
}

// tx runs f completely or not at all. Changes happen one after the other:
// SQLite does that by itself (_txlock), PostgreSQL gets a lock of ours. Checks
// such as "is there still an admin?" are then safe in both.
func (s *Store) tx(ctx context.Context, f func(*dbTx) error) error {
	t, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer t.Rollback()
	tx := &dbTx{t, s.db.dialect}
	if s.db.dialect == postgresDB {
		// The number only has to be ours: "hidvedo" as bytes.
		if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(29389277781910639)"); err != nil {
			return err
		}
	}
	if err := f(tx); err != nil {
		return err
	}
	return t.Commit()
}

// conflict turns a broken rule of the database (twice, still used) into ErrConflict.
func conflict(err error) error {
	var e *sqlite.Error
	if errors.As(err, &e) && e.Code()&0xff == sqlite3.SQLITE_CONSTRAINT {
		return ErrConflict
	}
	var p *pgconn.PgError
	if errors.As(err, &p) && strings.HasPrefix(p.Code, "23") {
		return ErrConflict
	}
	return err
}

func openSQLite(path string) (*sql.DB, error) {
	// SQLite would make a file that others may read.
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()
	q := url.Values{"_txlock": {"immediate"}, "_pragma": {"busy_timeout(5000)", "journal_mode(WAL)", "synchronous(FULL)", "foreign_keys(1)"}}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Opaque: (&url.URL{Path: path}).EscapedPath(), RawQuery: q.Encode()}).String())
	if err == nil {
		db.SetMaxOpenConns(4)
	}
	return db, err
}

// Postgres says how to reach a PostgreSQL server.
type Postgres struct {
	URL      string // postgres://user@host/database?sslmode=verify-full, without a password
	Password string
}

// Check finds mistakes and dangerous settings before anything is sent.
func (p Postgres) Check() error { _, err := p.config(); return err }

func (p Postgres) config() (*pgx.ConnConfig, error) {
	u, err := url.Parse(p.URL)
	if err != nil || u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return nil, errors.New("the address of PostgreSQL must look like postgres://hidvedo@db.example.com/hidvedo?sslmode=verify-full")
	}
	if _, has := u.User.Password(); has || u.Query().Has("password") {
		return nil, errors.New("the address of PostgreSQL must not contain the password; put it into a file")
	}
	c, err := pgx.ParseConfig(p.URL)
	if err != nil {
		return nil, errors.New("the address of PostgreSQL can't be used: " + err.Error())
	}
	// Without sslmode, PostgreSQL programs silently go on without encryption.
	mode := u.Query().Get("sslmode")
	hosts := []string{c.Host}
	for _, f := range c.Fallbacks {
		hosts = append(hosts, f.Host)
	}
	for _, h := range hosts {
		local := strings.HasPrefix(h, "/") || h == "localhost" || h == "127.0.0.1" || h == "::1"
		if !local && (mode == "" || mode == "allow" || mode == "prefer") {
			return nil, errors.New("PostgreSQL on another computer needs sslmode=verify-full in its address (or sslmode=disable, if the way there is already protected)")
		}
	}
	if p.Password != "" {
		c.Password = p.Password
	}
	c.ConnectTimeout = 10 * time.Second
	c.RuntimeParams["application_name"] = "hidvedo"
	return c, nil
}

func openPostgres(c *pgx.ConnConfig) *sql.DB {
	db := stdlib.OpenDB(*c)
	db.SetMaxOpenConns(8)
	db.SetConnMaxIdleTime(5 * time.Minute)
	return db
}
