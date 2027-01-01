// SPDX-License-Identifier: MPL-2.0

package store

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
)

// A backup is a gzip file with one JSON value per line: head, records, end. It
// is the same for both databases, so it also moves data from one to the other.
// Secrets in it are encrypted as in the database. The master key isn't in it.

// tables in the order in which they refer to each other. Sessions and start
// codes are left out: a restored backup must not make old ones valid again.
var tables = []string{"tenant", "users", "identity", "second_factor", "session", "change_log", "api_token", "setting", "start_code",
	"user_group", "group_member", "host", "wg_interface", "peer", "peer_group", "peer_address", "network", "service", "access", "secret", "secret_cleanup",
	"interface_secret", "share_link"}

var notInBackup = []string{"session", "start_code"}

const backupFormat = "hidvedo-backup"

type backupHead struct {
	Format  string    `json:"format"`
	Version int       `json:"version"` // of the format
	Schema  int       `json:"schema"`  // of the tables
	At      time.Time `json:"at"`
}

type backupLine struct {
	Table string         `json:"table,omitempty"`
	Row   map[string]any `json:"row,omitempty"`
	End   bool           `json:"end,omitempty"`
	Rows  int            `json:"rows,omitempty"`
}

// Backup is a checked backup in memory.
type Backup struct {
	head   backupHead
	rows   []backupLine
	Tenant Tenant
}

// At is when the backup was made.
func (b *Backup) At() time.Time { return b.head.At }

// Size is the number of records.
func (b *Backup) Size() int { return len(b.rows) }

// Backup reads everything at one moment.
func (s *Store) Backup(ctx context.Context) (*Backup, error) {
	b := &Backup{head: backupHead{Format: backupFormat, Version: 1, At: time.Now().UTC().Truncate(time.Second)}}
	err := s.tx(ctx, func(tx *dbTx) error {
		if err := tx.QueryRowContext(ctx, "SELECT MAX(version) FROM schema_version").Scan(&b.head.Schema); err != nil {
			return err
		}
		for _, t := range tables {
			if slices.Contains(notInBackup, t) {
				continue
			}
			rows, err := readTable(ctx, tx, t)
			if err != nil {
				return fmt.Errorf("%s: %w", t, err)
			}
			b.rows = append(b.rows, rows...)
		}
		return nil
	})
	if err == nil {
		err = b.findTenant()
	}
	return b, err
}

func readTable(ctx context.Context, tx *dbTx, table string) (out []backupLine, err error) {
	rows, err := tx.QueryContext(ctx, "SELECT * FROM "+table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	names, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		v, p := make([]any, len(names)), make([]any, len(names))
		for i := range v {
			p[i] = &v[i]
		}
		if err := rows.Scan(p...); err != nil {
			return nil, err
		}
		r := map[string]any{}
		for i, n := range names {
			if t, ok := v[i].([]byte); ok {
				v[i] = string(t)
			}
			if v[i] != nil {
				r[n] = v[i]
			}
		}
		out = append(out, backupLine{Table: table, Row: r})
	}
	return out, rows.Err()
}

func (b *Backup) findTenant() error {
	text := func(r map[string]any, k string) string { s, _ := r[k].(string); return s }
	n := 0
	for _, l := range b.rows {
		if l.Table == "tenant" {
			n++
			b.Tenant = Tenant{ID: text(l.Row, "id"), Name: text(l.Row, "name"), WrappedKey: text(l.Row, "wrapped_key")}
		}
	}
	if n != 1 || b.Tenant.ID == "" {
		return errors.New("there is no data yet, or it doesn't belong to exactly one tenant")
	}
	return nil
}

// Write writes the backup to a file.
func (b *Backup) Write(w io.Writer) error {
	z := gzip.NewWriter(w)
	e := json.NewEncoder(z)
	if err := e.Encode(b.head); err != nil {
		return err
	}
	for _, l := range b.rows {
		if err := e.Encode(l); err != nil {
			return err
		}
	}
	if err := e.Encode(backupLine{End: true, Rows: len(b.rows)}); err != nil {
		return err
	}
	return z.Close()
}

var column = regexp.MustCompile(`^[a-z][a-z_]*$`)

// ReadBackup reads and checks a whole backup, before anything is changed.
func ReadBackup(r io.Reader) (*Backup, error) {
	z, err := gzip.NewReader(bufio.NewReader(r))
	if err != nil {
		return nil, errors.New("this isn't a backup of HídVédő")
	}
	d := json.NewDecoder(z)
	d.UseNumber()
	b := &Backup{}
	if err := d.Decode(&b.head); err != nil || b.head.Format != backupFormat {
		return nil, errors.New("this isn't a backup of HídVédő")
	}
	files, err := migrations.ReadDir("migrations")
	if err != nil {
		return nil, err
	}
	if b.head.Version != 1 || b.head.Schema > len(files) || b.head.Schema < 1 {
		return nil, errors.New("the backup is from a newer version of HídVédő")
	}
	for {
		var l backupLine
		if err := d.Decode(&l); err != nil {
			return nil, fmt.Errorf("the backup is damaged or not complete: %w", err)
		}
		if l.End {
			if l.Rows != len(b.rows) {
				return nil, errors.New("the backup is damaged: records are missing")
			}
			break
		}
		if !slices.Contains(tables, l.Table) || slices.Contains(notInBackup, l.Table) {
			return nil, fmt.Errorf("the backup is damaged: unknown table %q", l.Table)
		}
		for k, v := range l.Row {
			if !column.MatchString(k) {
				return nil, fmt.Errorf("the backup is damaged: unknown field %q", k)
			}
			if n, ok := v.(json.Number); ok {
				if l.Row[k], err = n.Int64(); err != nil {
					return nil, fmt.Errorf("the backup is damaged: %w", err)
				}
			} else if _, ok := v.(string); !ok {
				return nil, fmt.Errorf("the backup is damaged: field %q", k)
			}
		}
		b.rows = append(b.rows, l)
	}
	// Reads to the end, so that the checksum of the file is checked too.
	if _, err := io.Copy(io.Discard, io.MultiReader(d.Buffered(), z)); err != nil {
		return nil, fmt.Errorf("the backup is damaged: %w", err)
	}
	return b, b.findTenant()
}

// Restore replaces everything in the database, completely or not at all. An
// older backup gets its old tables first and is then brought up to date. API tokens
// and open links don't come back: they may have been withdrawn after the backup.
func (s *Store) Restore(ctx context.Context, b *Backup, c Change) error {
	return s.tx(ctx, func(tx *dbTx) error {
		for _, t := range slices.Backward(append(tables[:len(tables):len(tables)], "schema_version")) {
			if _, err := tx.ExecContext(ctx, "DROP TABLE IF EXISTS "+t); err != nil {
				return err
			}
		}
		if err := s.migrateTo(ctx, tx, b.head.Schema); err != nil {
			return err
		}
		for _, l := range b.rows {
			var names []string
			var values []any
			if l.Table == "api_token" {
				continue
			}
			for k, v := range l.Row {
				if l.Table == "share_link" && k == "state" && v == "open" {
					v = "withdrawn"
				}
				names, values = append(names, k), append(values, v)
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO "+l.Table+" ("+strings.Join(names, ", ")+") VALUES (?"+strings.Repeat(", ?", len(names)-1)+")", values...); err != nil {
				return fmt.Errorf("%s: %w", l.Table, err)
			}
		}
		if err := s.migrateTo(ctx, tx, 0); err != nil {
			return err
		}
		return log(ctx, tx, b.Tenant.ID, c)
	})
}

// Empty says whether the database was never used.
func (s *Store) Empty(ctx context.Context) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM tenant").Scan(&n)
	return n == 0, err
}
