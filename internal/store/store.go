// SPDX-License-Identifier: MPL-2.0

// Package store is the only part that talks to the database.
//
// Every function needs the tenant. Changes and their entry in the change log
// are always written together or not at all.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"hidvedo/internal/ids"
)

// Migrations are the same for both databases and never change afterwards. The
// rules are written in the language of each one and are set again every time.
var (
	//go:embed migrations/*.sql
	migrations embed.FS
	//go:embed rules/sqlite.sql
	sqliteRules string
	//go:embed rules/postgres.sql
	postgresRules string
)

// Errors that callers can tell apart.
var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("doesn't fit the current state")
)

// Store is an open database.
type Store struct {
	db    conn
	where []Fact
}

// Fact is one line about the database, for the page with the state of all parts.
type Fact struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Open opens the SQLite file, makes it if needed and brings it up to date.
func Open(ctx context.Context, path string) (*Store, error) {
	db, err := openSQLite(path)
	if err != nil {
		return nil, err
	}
	return start(ctx, conn{db, sqliteDB}, Fact{"file", path})
}

// OpenPostgres uses a database on a PostgreSQL server. Only the empty database
// must exist; its tables are made here.
func OpenPostgres(ctx context.Context, p Postgres) (*Store, error) {
	c, err := p.config()
	if err != nil {
		return nil, err
	}
	return start(ctx, conn{openPostgres(c), postgresDB},
		Fact{"host", c.Host}, Fact{"port", strconv.Itoa(int(c.Port))}, Fact{"database", c.Database}, Fact{"user", c.User})
}

func start(ctx context.Context, c conn, where ...Fact) (*Store, error) {
	s := &Store{db: c}
	s.where = append([]Fact{{"engine", s.Kind()}}, where...)
	if err := s.migrate(ctx); err != nil {
		c.Close()
		return nil, err
	}
	return s, nil
}

// Kind is the name of the database, for people.
func (s *Store) Kind() string {
	if s.db.dialect == postgresDB {
		return "PostgreSQL"
	}
	return "SQLite"
}

// Where says which database this is: the file, or the server and the name there.
// Never the password.
func (s *Store) Where() []Fact { return slices.Clone(s.where) }

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Ping says whether the database answers.
func (s *Store) Ping(ctx context.Context) error {
	var n int
	return s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM schema_version").Scan(&n)
}

func (s *Store) migrate(ctx context.Context) error {
	return s.tx(ctx, func(tx *dbTx) error { return s.migrateTo(ctx, tx, 0) })
}

// migrateTo makes or changes the tables up to a version; 0 is the newest one.
func (s *Store) migrateTo(ctx context.Context, tx *dbTx, last int) error {
	files, err := migrations.ReadDir("migrations")
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS schema_version (version BIGINT PRIMARY KEY, at BIGINT NOT NULL)"); err != nil {
		return err
	}
	var have int
	if err := tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(version), 0) FROM schema_version").Scan(&have); err != nil {
		return err
	}
	if have > len(files) {
		return fmt.Errorf("the database is from a newer version (%d, this program knows %d)", have, len(files))
	}
	newest := last == 0
	if newest {
		last = len(files)
	}
	for i := have; i < last; i++ {
		b, err := migrations.ReadFile("migrations/" + files[i].Name())
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, string(b)); err != nil {
			return fmt.Errorf("%s: %w", files[i].Name(), err)
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO schema_version (version, at) VALUES (?, ?)", i+1, micro(time.Now())); err != nil {
			return err
		}
	}
	if !newest {
		return nil
	}
	rules := sqliteRules
	if s.db.dialect == postgresDB {
		rules = postgresRules
	}
	if _, err := tx.ExecContext(ctx, rules); err != nil {
		return fmt.Errorf("rules: %w", err)
	}
	return nil
}

func micro(t time.Time) int64 { return t.UnixMicro() }

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// one checks that a change hit exactly one record.
func one(r sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := r.RowsAffected()
	if err == nil && n != 1 {
		return ErrNotFound
	}
	return err
}

// Change is an entry in the change log. It must never contain secrets.
type Change struct {
	ActorType, ActorName, Address, Action, RecordID string
	Detail                                          map[string]any // what is new, for people
}

func log(ctx context.Context, tx *dbTx, tenant string, c Change) error {
	detail := ""
	if len(c.Detail) > 0 {
		detail = toJSON(c.Detail)
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO change_log (tenant_id, id, at, actor_type, actor_name, address, action, record_id, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
		tenant, ids.New(), micro(time.Now()), c.ActorType, c.ActorName, c.Address, c.Action, c.RecordID, detail)
	if err == nil {
		// Also to the system log, so that it can be collected elsewhere.
		slog.Info("change", "action", c.Action, "by", c.ActorName, "from", c.Address, "record", c.RecordID)
	}
	return err
}

// Log adds an entry that doesn't belong to another change, such as a login.
func (s *Store) Log(ctx context.Context, tenant string, c Change) error {
	return s.tx(ctx, func(tx *dbTx) error { return log(ctx, tx, tenant, c) })
}

// Tenant is one organisation.
type Tenant struct{ ID, Name, WrappedKey string }

// OnlyTenant returns the tenant of an installation with one tenant.
func (s *Store) OnlyTenant(ctx context.Context) (t Tenant, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT id, name, wrapped_key FROM tenant").Scan(&t.ID, &t.Name, &t.WrappedKey)
	return t, notFound(err)
}

// CreateTenant adds a tenant.
func (s *Store) CreateTenant(ctx context.Context, t Tenant) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO tenant (id, name, wrapped_key, created_at) VALUES (?, ?, ?, ?)", t.ID, t.Name, t.WrappedKey, micro(time.Now()))
	return err
}

// User is a person.
type User struct {
	ID, Name, Mail, Role, State, Language, Theme string
	Area                                         string // in the secret management tool; empty: ID
	Sources                                      []string
}

// HasUsers says whether the first admin already exists.
func (s *Store) HasUsers(ctx context.Context, tenant string) (yes bool, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM users WHERE tenant_id = ?)", tenant).Scan(&yes)
	return yes, err
}

// CreateFirstAdmin only works while there are no users.
func (s *Store) CreateFirstAdmin(ctx context.Context, tenant string, u User, hash string, c Change) error {
	return s.tx(ctx, func(tx *dbTx) error {
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE tenant_id = ?", tenant).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrConflict
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO users (tenant_id, id, name, role, created_at) VALUES (?, ?, ?, 'admin', ?)", tenant, u.ID, u.Name, micro(time.Now())); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO identity (tenant_id, user_id, source, subject, password_hash) VALUES (?, ?, 'local', ?, ?)", tenant, u.ID, LoginName(u.Name), hash); err != nil {
			return err
		}
		return log(ctx, tx, tenant, c)
	})
}

// LoginName is how a name is compared at login.
func LoginName(name string) string { return strings.ToLower(strings.TrimSpace(name)) }

// User returns a person.
func (s *Store) User(ctx context.Context, tenant, id string) (u User, err error) {
	var mail sql.NullString
	err = s.db.QueryRowContext(ctx, "SELECT id, name, mail, role, state, language, theme, area FROM users WHERE tenant_id = ? AND id = ?", tenant, id).
		Scan(&u.ID, &u.Name, &mail, &u.Role, &u.State, &u.Language, &u.Theme, &u.Area)
	if err != nil {
		return User{}, notFound(err)
	}
	u.Mail = mail.String
	rows, err := s.db.QueryContext(ctx, "SELECT DISTINCT source FROM identity WHERE tenant_id = ? AND user_id = ? ORDER BY source", tenant, id)
	if err != nil {
		return User{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var src string
		if err := rows.Scan(&src); err != nil {
			return User{}, err
		}
		u.Sources = append(u.Sources, src)
	}
	return u, rows.Err()
}

// LocalUser returns ID and stored password for a login name.
func (s *Store) LocalUser(ctx context.Context, tenant, name string) (id, hash string, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT i.user_id, COALESCE(i.password_hash, '') FROM identity i JOIN users u ON u.tenant_id = i.tenant_id AND u.id = i.user_id
		WHERE i.tenant_id = ? AND i.source = 'local' AND i.issuer = '' AND i.subject = ? AND u.state = 'active'`, tenant, LoginName(name)).Scan(&id, &hash)
	return id, hash, notFound(err)
}

// ExternalUser returns the person behind a login of a login service and makes
// them at the first login. Name and mail follow the service; the role too, if
// one is given. A person with the same name or mail is never taken over.
// ErrConflict: the person is locked.
func (s *Store) ExternalUser(ctx context.Context, tenant, source, issuer, subject string, u User, addr string) (User, error) {
	err := s.tx(ctx, func(tx *dbTx) error {
		var id, state string
		err := tx.QueryRowContext(ctx, `SELECT u.id, u.state FROM identity i JOIN users u ON u.tenant_id = i.tenant_id AND u.id = i.user_id
			WHERE i.tenant_id = ? AND i.source = ? AND i.issuer = ? AND i.subject = ?`, tenant, source, issuer, subject).Scan(&id, &state)
		if err == nil {
			if state != "active" {
				return ErrConflict
			}
			u.ID = id
			return one(tx.ExecContext(ctx, "UPDATE users SET name = ?, mail = NULLIF(?, ''), role = COALESCE(NULLIF(?, ''), role) WHERE tenant_id = ? AND id = ?", u.Name, u.Mail, u.Role, tenant, id))
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO users (tenant_id, id, name, mail, role, created_at) VALUES (?, ?, ?, NULLIF(?, ''), COALESCE(NULLIF(?, ''), 'member'), ?)", tenant, u.ID, u.Name, u.Mail, u.Role, micro(time.Now())); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO identity (tenant_id, user_id, source, issuer, subject) VALUES (?, ?, ?, ?, ?)", tenant, u.ID, source, issuer, subject); err != nil {
			return err
		}
		return log(ctx, tx, tenant, Change{ActorType: "system", ActorName: "login service", Address: addr, Action: "user.created", RecordID: u.ID})
	})
	if err != nil {
		return User{}, err
	}
	return s.User(ctx, tenant, u.ID)
}

// SetPreferences changes language and theme; empty values stay as they are.
func (s *Store) SetPreferences(ctx context.Context, tenant, user, language, theme string) error {
	return one(s.db.ExecContext(ctx, "UPDATE users SET language = COALESCE(NULLIF(?, ''), language), theme = COALESCE(NULLIF(?, ''), theme) WHERE tenant_id = ? AND id = ?", language, theme, tenant, user))
}

// Factor is a second factor. Secret is encrypted.
type Factor struct {
	ID, UserID, Type, Name, Secret string
	Confirmed                      bool
	LastStep                       int64
}

// AddFactor stores a factor that still has to be confirmed. Older ones that
// were never confirmed are removed.
func (s *Store) AddFactor(ctx context.Context, tenant string, f Factor) error {
	return s.tx(ctx, func(tx *dbTx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM second_factor WHERE tenant_id = ? AND user_id = ? AND confirmed_at IS NULL", tenant, f.UserID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO second_factor (tenant_id, id, user_id, type, name, secret, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
			tenant, f.ID, f.UserID, f.Type, f.Name, f.Secret, micro(time.Now()))
		return err
	})
}

// Factors lists the factors of a person, also those not confirmed yet.
func (s *Store) Factors(ctx context.Context, tenant, user string) (out []Factor, err error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, user_id, type, name, secret, confirmed_at IS NOT NULL, last_step FROM second_factor WHERE tenant_id = ? AND user_id = ? ORDER BY id", tenant, user)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var f Factor
		if err := rows.Scan(&f.ID, &f.UserID, &f.Type, &f.Name, &f.Secret, &f.Confirmed, &f.LastStep); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// ConfirmFactor makes a factor count and remembers the code used for it. first is
// the token of a session that only knows the password. It may only add the very
// first factor (otherwise ErrConflict), and all others like it end.
func (s *Store) ConfirmFactor(ctx context.Context, tenant, user, id, secret string, step int64, first string, c Change) error {
	return s.tx(ctx, func(tx *dbTx) error {
		if first != "" {
			var has bool
			if err := tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM second_factor WHERE tenant_id = ? AND user_id = ? AND confirmed_at IS NOT NULL)", tenant, user).Scan(&has); err != nil {
				return err
			}
			if has {
				return ErrConflict
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM session WHERE tenant_id = ? AND user_id = ? AND level = ? AND token_hash <> ?", tenant, user, LevelEnrol, ids.Hash(first)); err != nil {
				return err
			}
		}
		if err := one(tx.ExecContext(ctx, "UPDATE second_factor SET confirmed_at = ?, last_step = ?, secret = ? WHERE tenant_id = ? AND user_id = ? AND id = ? AND confirmed_at IS NULL", micro(time.Now()), step, secret, tenant, user, id)); err != nil {
			return err
		}
		return log(ctx, tx, tenant, c)
	})
}

// UpdateFactor stores the new state of a passkey or hardware key, such as its counter.
func (s *Store) UpdateFactor(ctx context.Context, tenant, id, secret string) error {
	return one(s.db.ExecContext(ctx, "UPDATE second_factor SET secret = ? WHERE tenant_id = ? AND id = ? AND confirmed_at IS NOT NULL", secret, tenant, id))
}

// UseStep notes that a one-time code was used. ErrNotFound: it was used before.
func (s *Store) UseStep(ctx context.Context, tenant, id string, step int64) error {
	return one(s.db.ExecContext(ctx, "UPDATE second_factor SET last_step = ? WHERE tenant_id = ? AND id = ? AND confirmed_at IS NOT NULL AND last_step < ?", step, tenant, id, step))
}

// DeleteFactor removes a factor. Who logs in with a password here must keep one.
func (s *Store) DeleteFactor(ctx context.Context, tenant, user, id string, c Change) error {
	return s.tx(ctx, func(tx *dbTx) error {
		if err := one(tx.ExecContext(ctx, "DELETE FROM second_factor WHERE tenant_id = ? AND user_id = ? AND id = ?", tenant, user, id)); err != nil {
			return err
		}
		var bad bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users u JOIN identity i ON i.tenant_id = u.tenant_id AND i.user_id = u.id AND i.source IN ('local', 'ldap')
			WHERE u.tenant_id = ? AND u.id = ?) AND NOT EXISTS (SELECT 1 FROM second_factor WHERE tenant_id = ? AND user_id = ? AND confirmed_at IS NOT NULL)`,
			tenant, user, tenant, user).Scan(&bad); err != nil {
			return err
		}
		if bad {
			return ErrConflict
		}
		return log(ctx, tx, tenant, c)
	})
}

// Levels of a session.
const (
	LevelSecondFactor = "second_factor" // password was right, second factor missing
	LevelEnrol        = "enrol"         // must add a second factor first
	LevelFull         = "full"
)

// Session belongs to a browser. The database only knows the hash of its token.
type Session struct {
	TenantID, UserID, Level       string
	Challenge                     string // encrypted question for a passkey, only for a login
	LoginAt, LastSeenAt, ExpireAt time.Time
}

// CreateSession stores a new session and removes expired ones.
func (s *Store) CreateSession(ctx context.Context, token string, n Session) error {
	return s.tx(ctx, func(tx *dbTx) error { return createSession(ctx, tx, token, n) })
}

func createSession(ctx context.Context, tx *dbTx, token string, n Session) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM session WHERE expires_at < ?", micro(time.Now())); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO session (token_hash, tenant_id, user_id, level, challenge, login_at, last_seen_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
		ids.Hash(token), n.TenantID, n.UserID, n.Level, n.Challenge, micro(n.LoginAt), micro(n.LastSeenAt), micro(n.ExpireAt))
	return err
}

// Session finds a session that hasn't expired and whose user isn't locked.
func (s *Store) Session(ctx context.Context, token string) (n Session, err error) {
	var a, b, c int64
	err = s.db.QueryRowContext(ctx, `SELECT s.tenant_id, s.user_id, s.level, s.login_at, s.last_seen_at, s.expires_at FROM session s
		JOIN users u ON u.tenant_id = s.tenant_id AND u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ? AND u.state = 'active'`, ids.Hash(token), micro(time.Now())).
		Scan(&n.TenantID, &n.UserID, &n.Level, &a, &b, &c)
	n.LoginAt, n.LastSeenAt, n.ExpireAt = time.UnixMicro(a), time.UnixMicro(b), time.UnixMicro(c)
	return n, notFound(err)
}

// TakeChallenge returns the question of a session and forgets it.
func (s *Store) TakeChallenge(ctx context.Context, token string) (c string, err error) {
	err = s.tx(ctx, func(tx *dbTx) error {
		if err := tx.QueryRowContext(ctx, "SELECT challenge FROM session WHERE token_hash = ?", ids.Hash(token)).Scan(&c); err != nil {
			return notFound(err)
		}
		_, err := tx.ExecContext(ctx, "UPDATE session SET challenge = '' WHERE token_hash = ?", ids.Hash(token))
		return err
	})
	return c, err
}

// TouchSession notes that a session is still used.
func (s *Store) TouchSession(ctx context.Context, token string, seen time.Time) error {
	return one(s.db.ExecContext(ctx, "UPDATE session SET last_seen_at = ? WHERE token_hash = ?", micro(seen), ids.Hash(token)))
}

// ReplaceSession swaps a session for one with more rights and a new token. An
// old token that someone else knows is then worth nothing.
func (s *Store) ReplaceSession(ctx context.Context, old, token string, n Session, c Change) error {
	return s.tx(ctx, func(tx *dbTx) error {
		if err := one(tx.ExecContext(ctx, "DELETE FROM session WHERE token_hash = ?", ids.Hash(old))); err != nil {
			return err
		}
		if err := createSession(ctx, tx, token, n); err != nil {
			return err
		}
		return log(ctx, tx, n.TenantID, c)
	})
}

// DeleteSession ends a session. It doesn't matter if it is already gone.
func (s *Store) DeleteSession(ctx context.Context, token string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM session WHERE token_hash = ?", ids.Hash(token))
	return err
}

// SetPassword replaces the password and ends all other sessions of the person.
// ErrNotFound: someone else changed it meanwhile.
func (s *Store) SetPassword(ctx context.Context, tenant, user, old, hash, token string, c Change) error {
	return s.tx(ctx, func(tx *dbTx) error {
		if err := one(tx.ExecContext(ctx, "UPDATE identity SET password_hash = ? WHERE tenant_id = ? AND user_id = ? AND source = 'local' AND password_hash = ?", hash, tenant, user, old)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM session WHERE tenant_id = ? AND user_id = ? AND token_hash <> ?", tenant, user, ids.Hash(token)); err != nil {
			return err
		}
		return log(ctx, tx, tenant, c)
	})
}
