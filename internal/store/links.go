// SPDX-License-Identifier: MPL-2.0

package store

import (
	"context"
	"database/sql"
	"time"
)

// Link is a one-time link. Whether it is too old is decided by ExpiresAt, not by State.
type Link struct {
	ID, PeerID, State, CreatedBy string // State: open, used, withdrawn, blocked
	TokenHash, CodeHash          string
	AttemptsLeft                 int
	CreatedAt, ExpiresAt         time.Time
	UsedAt                       *time.Time
}

const linkFields = "id, peer_id, state, created_by, token_hash, code_hash, attempts_left, created_at, expires_at, used_at"

func scanLink(scan func(...any) error) (l Link, err error) {
	var created, expires int64
	var used sql.NullInt64
	err = scan(&l.ID, &l.PeerID, &l.State, &l.CreatedBy, &l.TokenHash, &l.CodeHash, &l.AttemptsLeft, &created, &expires, &used)
	l.CreatedAt, l.ExpiresAt, l.UsedAt = time.UnixMicro(created).UTC(), time.UnixMicro(expires).UTC(), toTime(used)
	return l, err
}

// CreateLink stores a link. The other open links of the device stop working.
func (s *Store) CreateLink(ctx context.Context, tenant string, l Link, c Change) error {
	return s.tx(ctx, func(tx *dbTx) error {
		if err := withdrawLinks(ctx, tx, tenant, l.PeerID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO share_link (tenant_id, id, peer_id, token_hash, code_hash, attempts_left, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
			tenant, l.ID, l.PeerID, l.TokenHash, l.CodeHash, l.AttemptsLeft, l.CreatedBy, micro(l.CreatedAt), micro(l.ExpiresAt)); err != nil {
			return err
		}
		return log(ctx, tx, tenant, c)
	})
}

func withdrawLinks(ctx context.Context, tx *dbTx, tenant, peer string) error {
	_, err := tx.ExecContext(ctx, "UPDATE share_link SET state = 'withdrawn' WHERE tenant_id = ? AND peer_id = ? AND state = 'open'", tenant, peer)
	return err
}

// Links lists the links of a device, the newest first.
func (s *Store) Links(ctx context.Context, tenant, peer string) ([]Link, error) {
	return query(ctx, s.db, scanLink, "SELECT "+linkFields+" FROM share_link WHERE tenant_id = ? AND peer_id = ? ORDER BY id DESC", tenant, peer)
}

// Link finds a link by its secret part.
func (s *Store) Link(ctx context.Context, tenant, tokenHash string) (Link, error) {
	l, err := scanLink(s.db.QueryRowContext(ctx, "SELECT "+linkFields+" FROM share_link WHERE tenant_id = ? AND token_hash = ?", tenant, tokenHash).Scan)
	return l, notFound(err)
}

// WrongCode takes one attempt away. After the last one the link is dead.
func (s *Store) WrongCode(ctx context.Context, tenant, id string, c Change) (left int, err error) {
	err = s.tx(ctx, func(tx *dbTx) error {
		if err := one(tx.ExecContext(ctx, `UPDATE share_link SET attempts_left = attempts_left - 1, state = CASE WHEN attempts_left <= 1 AND state = 'open' THEN 'blocked' ELSE state END
			WHERE tenant_id = ? AND id = ? AND attempts_left > 0`, tenant, id)); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, "SELECT attempts_left FROM share_link WHERE tenant_id = ? AND id = ?", tenant, id).Scan(&left); err != nil {
			return err
		}
		return log(ctx, tx, tenant, c)
	})
	return left, err
}

// UseLink takes an open link. ErrNotFound: somebody was faster.
func (s *Store) UseLink(ctx context.Context, tenant, id string, at time.Time, c Change) error {
	return s.closeLink(ctx, "UPDATE share_link SET state = 'used', used_at = ? WHERE tenant_id = ? AND id = ? AND state = 'open' AND attempts_left > 0", tenant, c, micro(at), tenant, id)
}

// WithdrawLink makes an open link useless.
func (s *Store) WithdrawLink(ctx context.Context, tenant, id string, c Change) error {
	return s.closeLink(ctx, "UPDATE share_link SET state = 'withdrawn' WHERE tenant_id = ? AND id = ? AND state = 'open'", tenant, c, tenant, id)
}

func (s *Store) closeLink(ctx context.Context, q, tenant string, c Change, args ...any) error {
	return s.tx(ctx, func(tx *dbTx) error {
		if err := one(tx.ExecContext(ctx, q, args...)); err != nil {
			return err
		}
		return log(ctx, tx, tenant, c)
	})
}

// ForgetLinks deletes links that ended before this time. What happened with them
// stays in the change log.
func (s *Store) ForgetLinks(ctx context.Context, tenant string, before time.Time) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM share_link WHERE tenant_id = ? AND expires_at < ?", tenant, micro(before))
	return err
}
