// SPDX-License-Identifier: MPL-2.0

package store

import (
	"context"
	"time"
)

// KeyCopy is a copy of the private key of an interface.
type KeyCopy struct {
	PublicKey   string // the key it belongs to
	Place, Path string // as for a device
	Value       string // encrypted, only with the place "database"
	CopiedAt    time.Time
}

// KeyCopy returns the copy for an interface.
func (s *Store) KeyCopy(ctx context.Context, tenant, iface string) (k KeyCopy, err error) {
	var at int64
	err = s.db.QueryRowContext(ctx, "SELECT public_key, place, path, value, copied_at FROM interface_secret WHERE tenant_id = ? AND interface_id = ?", tenant, iface).Scan(&k.PublicKey, &k.Place, &k.Path, &k.Value, &at)
	k.CopiedAt = time.UnixMicro(at).UTC()
	return k, notFound(err)
}

// SetKeyCopy replaces the copy; nil removes it. What the old one had in the
// secret management tool is deleted there later.
func (s *Store) SetKeyCopy(ctx context.Context, tenant, iface string, k *KeyCopy, c Change) error {
	keep := ""
	if k != nil {
		keep = k.Path
	}
	return s.tx(ctx, func(tx *dbTx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO secret_cleanup (tenant_id, path) SELECT tenant_id, path FROM interface_secret WHERE tenant_id = ? AND interface_id = ? AND place = 'manager' AND path <> ? ON CONFLICT DO NOTHING", tenant, iface, keep); err != nil {
			return err
		}
		r, err := tx.ExecContext(ctx, "DELETE FROM interface_secret WHERE tenant_id = ? AND interface_id = ?", tenant, iface)
		if k == nil {
			err = one(r, err)
		}
		if err != nil {
			return err
		}
		if k != nil {
			if _, err := tx.ExecContext(ctx, "DELETE FROM secret_cleanup WHERE tenant_id = ? AND path = ?", tenant, k.Path); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO interface_secret (tenant_id, interface_id, public_key, place, path, value, copied_at) VALUES (?, ?, ?, ?, ?, ?, ?)", tenant, iface, k.PublicKey, k.Place, k.Path, k.Value, micro(k.CopiedAt)); err != nil {
				return err
			}
		}
		return log(ctx, tx, tenant, c)
	})
}
