// SPDX-License-Identifier: MPL-2.0

package store

import (
	"context"
	"database/sql"
	"time"

	"hidvedo/internal/ids"
)

// Token lets another program use the API. Its value is never stored.
type Token struct {
	ID, Name, CreatedBy  string
	Scopes               []string
	CreatedAt, ExpiresAt time.Time
	LastUsedAt           *time.Time
}

const tokenFields = "id, name, created_by, scopes, created_at, expires_at, last_used_at"

func scanToken(scan func(...any) error) (t Token, err error) {
	var scopes string
	var created, expires int64
	var used sql.NullInt64
	err = scan(&t.ID, &t.Name, &t.CreatedBy, &scopes, &created, &expires, &used)
	t.Scopes, t.CreatedAt, t.ExpiresAt = fromJSON[[]string](scopes), time.UnixMicro(created).UTC(), time.UnixMicro(expires).UTC()
	t.LastUsedAt = toTime(used)
	return t, err
}

// Tokens lists all, also expired ones.
func (s *Store) Tokens(ctx context.Context, tenant string) ([]Token, error) {
	return query(ctx, s.db, scanToken, "SELECT "+tokenFields+" FROM api_token WHERE tenant_id = ? ORDER BY name, id", tenant)
}

// TokenByValue finds the token that somebody sent. The caller checks its end.
func (s *Store) TokenByValue(ctx context.Context, tenant, value string) (Token, error) {
	t, err := scanToken(s.db.QueryRowContext(ctx, "SELECT "+tokenFields+" FROM api_token WHERE tenant_id = ? AND value_hash = ?", tenant, ids.Hash(value)).Scan)
	return t, notFound(err)
}

// CreateToken stores a token.
func (s *Store) CreateToken(ctx context.Context, tenant string, t Token, value string, c Change) error {
	return conflict(s.tx(ctx, func(tx *dbTx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO api_token (tenant_id, id, name, value_hash, scopes, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
			tenant, t.ID, t.Name, ids.Hash(value), toJSON(t.Scopes), t.CreatedBy, micro(t.CreatedAt), micro(t.ExpiresAt)); err != nil {
			return err
		}
		return log(ctx, tx, tenant, c)
	}))
}

// UsedToken notes when a token was used.
func (s *Store) UsedToken(ctx context.Context, tenant, id string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, "UPDATE api_token SET last_used_at = ? WHERE tenant_id = ? AND id = ?", micro(at), tenant, id)
	return err
}

// DeleteToken withdraws a token at once.
func (s *Store) DeleteToken(ctx context.Context, tenant, id string, c Change) error {
	return s.tx(ctx, func(tx *dbTx) error {
		if err := one(tx.ExecContext(ctx, "DELETE FROM api_token WHERE tenant_id = ? AND id = ?", tenant, id)); err != nil {
			return err
		}
		return log(ctx, tx, tenant, c)
	})
}
