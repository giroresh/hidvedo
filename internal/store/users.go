// SPDX-License-Identifier: MPL-2.0

package store

import (
	"context"
	"time"

	"hidvedo/internal/ids"
)

// Users lists people, after the ID "after".
func (s *Store) Users(ctx context.Context, tenant, after string, limit int) ([]User, error) {
	list, err := query(ctx, s.db, func(scan func(...any) error) (id string, err error) { err = scan(&id); return id, err },
		"SELECT id FROM users WHERE tenant_id = ? AND id > ? ORDER BY id LIMIT ?", tenant, after, limit)
	if err != nil {
		return nil, err
	}
	out := []User{}
	for _, id := range list {
		u, err := s.User(ctx, tenant, id)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, nil
}

// CreateUser adds a local person who sets a password with the code. ErrConflict:
// the login name exists.
func (s *Store) CreateUser(ctx context.Context, tenant string, u User, code string, until time.Time, c Change) error {
	return conflict(s.tx(ctx, func(tx *dbTx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO users (tenant_id, id, name, mail, role, language, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)", tenant, u.ID, u.Name, null(u.Mail), u.Role, u.Language, micro(time.Now())); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO identity (tenant_id, user_id, source, subject) VALUES (?, ?, 'local', ?)", tenant, u.ID, LoginName(u.Name)); err != nil {
			return err
		}
		if err := putCode(ctx, tx, tenant, u.ID, code, until); err != nil {
			return err
		}
		return log(ctx, tx, tenant, c)
	}))
}

func putCode(ctx context.Context, tx *dbTx, tenant, user, code string, until time.Time) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO start_code (tenant_id, user_id, code_hash, expires_at) VALUES (?, ?, ?, ?) ON CONFLICT (tenant_id, user_id) DO UPDATE SET code_hash = excluded.code_hash, expires_at = excluded.expires_at",
		tenant, user, ids.Hash(code), micro(until))
	return err
}

// NewStartCode lets a local person set a new password. Until then the old one works.
func (s *Store) NewStartCode(ctx context.Context, tenant, user, code string, until time.Time, c Change) error {
	return s.tx(ctx, func(tx *dbTx) error {
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM identity WHERE tenant_id = ? AND user_id = ? AND source = 'local'", tenant, user).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		if err := putCode(ctx, tx, tenant, user, code, until); err != nil {
			return err
		}
		return log(ctx, tx, tenant, c)
	})
}

// UseStartCode sets the password. Old second factors and sessions end, because
// the reason may be a lost phone or a stolen password.
func (s *Store) UseStartCode(ctx context.Context, tenant, name, code, hash, addr string) (user string, err error) {
	err = s.tx(ctx, func(tx *dbTx) error {
		if err := tx.QueryRowContext(ctx, `SELECT c.user_id FROM start_code c JOIN identity i ON i.tenant_id = c.tenant_id AND i.user_id = c.user_id JOIN users u ON u.tenant_id = c.tenant_id AND u.id = c.user_id
			WHERE c.tenant_id = ? AND c.code_hash = ? AND c.expires_at > ? AND i.source = 'local' AND i.subject = ? AND u.state = 'active'`, tenant, ids.Hash(code), micro(time.Now()), LoginName(name)).Scan(&user); err != nil {
			return notFound(err)
		}
		if err := one(tx.ExecContext(ctx, "UPDATE identity SET password_hash = ? WHERE tenant_id = ? AND user_id = ? AND source = 'local'", hash, tenant, user)); err != nil {
			return err
		}
		for _, table := range []string{"start_code", "second_factor", "session"} {
			if _, err := tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE tenant_id = ? AND user_id = ?", tenant, user); err != nil {
				return err
			}
		}
		return log(ctx, tx, tenant, Change{ActorType: "user", ActorName: name, Address: addr, Action: "user.password_set", RecordID: user})
	})
	return user, err
}

// UpdateUser changes name, role and state. ErrConflict: nobody would be left who
// can log in as a local admin.
func (s *Store) UpdateUser(ctx context.Context, tenant string, u User, c Change) error {
	return s.tx(ctx, func(tx *dbTx) error {
		if err := one(tx.ExecContext(ctx, "UPDATE users SET name = ?, role = ?, state = ? WHERE tenant_id = ? AND id = ?", u.Name, u.Role, u.State, tenant, u.ID)); err != nil {
			return err
		}
		if err := adminLeft(ctx, tx, tenant); err != nil {
			return err
		}
		return log(ctx, tx, tenant, c)
	})
}

// DeleteUser removes a person. Their devices must already belong to someone else.
func (s *Store) DeleteUser(ctx context.Context, tenant, id string, c Change) error {
	return conflict(s.tx(ctx, func(tx *dbTx) error {
		if err := one(tx.ExecContext(ctx, "DELETE FROM users WHERE tenant_id = ? AND id = ?", tenant, id)); err != nil {
			return err
		}
		if err := adminLeft(ctx, tx, tenant); err != nil {
			return err
		}
		return log(ctx, tx, tenant, c)
	}))
}

func adminLeft(ctx context.Context, tx *dbTx, tenant string) error {
	var yes bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users u JOIN identity i ON i.tenant_id = u.tenant_id AND i.user_id = u.id
		WHERE u.tenant_id = ? AND u.role = 'admin' AND u.state = 'active' AND i.source = 'local' AND i.password_hash IS NOT NULL)`, tenant).Scan(&yes)
	if err == nil && !yes {
		return ErrConflict
	}
	return err
}

// ResetFactors lets a person of LDAP add a new second factor at the next login.
func (s *Store) ResetFactors(ctx context.Context, tenant, user string, c Change) error {
	return s.tx(ctx, func(tx *dbTx) error {
		var yes bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM identity WHERE tenant_id = ? AND user_id = ? AND source = 'ldap')", tenant, user).Scan(&yes); err != nil {
			return err
		}
		if !yes {
			return ErrNotFound
		}
		for _, table := range []string{"second_factor", "session"} {
			if _, err := tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE tenant_id = ? AND user_id = ?", tenant, user); err != nil {
				return err
			}
		}
		return log(ctx, tx, tenant, c)
	})
}
