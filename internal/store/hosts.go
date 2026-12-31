// SPDX-License-Identifier: MPL-2.0

package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Host is a computer with WireGuard.
type Host struct {
	ID, Name string
	Remote   bool       // its agent calls us; otherwise it is on this computer
	AgentKey string     // recognises the agent; empty: it never joined
	JoinEnd  *time.Time // a code for joining is open until then
	LastSeen *time.Time
}

const hostFields = "id, name, remote, agent_key, join_until, last_seen"

func scanHost(scan func(...any) error) (h Host, err error) {
	var until int64
	var seen sql.NullInt64
	err = scan(&h.ID, &h.Name, &h.Remote, &h.AgentKey, &until, &seen)
	if until > 0 {
		t := time.UnixMicro(until).UTC()
		h.JoinEnd = &t
	}
	if seen.Valid {
		t := time.UnixMicro(seen.Int64).UTC()
		h.LastSeen = &t
	}
	return h, err
}

// LocalHost returns the host with the agent on this computer, and makes its entry the first time.
func (s *Store) LocalHost(ctx context.Context, tenant string, h Host) (Host, error) {
	err := s.tx(ctx, func(tx *dbTx) error {
		found, err := scanHost(tx.QueryRowContext(ctx, "SELECT "+hostFields+" FROM host WHERE tenant_id = ? AND remote = 0", tenant).Scan)
		if errors.Is(err, sql.ErrNoRows) {
			_, err = tx.ExecContext(ctx, "INSERT INTO host (tenant_id, id, name) VALUES (?, ?, ?)", tenant, h.ID, h.Name)
			return err
		}
		h = found
		return err
	})
	return h, err
}

// Hosts lists all, the one on this computer first.
func (s *Store) Hosts(ctx context.Context, tenant string) ([]Host, error) {
	return query(ctx, s.db, scanHost, "SELECT "+hostFields+" FROM host WHERE tenant_id = ? ORDER BY remote, name, id", tenant)
}

// Host returns one.
func (s *Store) Host(ctx context.Context, tenant, id string) (Host, error) {
	h, err := scanHost(s.db.QueryRowContext(ctx, "SELECT "+hostFields+" FROM host WHERE tenant_id = ? AND id = ?", tenant, id).Scan)
	return h, notFound(err)
}

// HostByAgent returns the host whose agent has this key.
func (s *Store) HostByAgent(ctx context.Context, tenant, key string) (Host, error) {
	if key == "" {
		return Host{}, ErrNotFound
	}
	h, err := scanHost(s.db.QueryRowContext(ctx, "SELECT "+hostFields+" FROM host WHERE tenant_id = ? AND remote = 1 AND agent_key = ?", tenant, key).Scan)
	return h, notFound(err)
}

// CreateHost adds a host whose agent will call. joinHash belongs to the code it brings.
func (s *Store) CreateHost(ctx context.Context, tenant string, h Host, joinHash string, until time.Time, c Change) error {
	return s.put(ctx, tenant, true, c, "INSERT INTO host (name, remote, join_hash, join_until, tenant_id, id) VALUES (?, 1, ?, ?, ?, ?)", "", h.Name, joinHash, micro(until), tenant, h.ID)
}

// NewJoinCode replaces the code. The agent that joined before stays until the new one is used.
func (s *Store) NewJoinCode(ctx context.Context, tenant, id, joinHash string, until time.Time, c Change) error {
	return s.put(ctx, tenant, false, c, "", "UPDATE host SET join_hash = ?, join_until = ? WHERE tenant_id = ? AND id = ? AND remote = 1", joinHash, micro(until), tenant, id)
}

// RenameHost changes the shown name.
func (s *Store) RenameHost(ctx context.Context, tenant, id, name string, c Change) error {
	return s.put(ctx, tenant, false, c, "", "UPDATE host SET name = ? WHERE tenant_id = ? AND id = ?", name, tenant, id)
}

// JoinHost uses up a code: from now on, the agent with this key is the one of that
// host. c gets the host as its record. ErrNotFound: no such code, or it is over.
func (s *Store) JoinHost(ctx context.Context, tenant, joinHash, key string, now time.Time, c Change) (h Host, err error) {
	if joinHash == "" || key == "" {
		return h, ErrNotFound
	}
	err = s.tx(ctx, func(tx *dbTx) error {
		h, err = scanHost(tx.QueryRowContext(ctx, "UPDATE host SET agent_key = ?, join_hash = '', join_until = 0, last_seen = ? WHERE tenant_id = ? AND remote = 1 AND join_hash = ? AND join_until > ? RETURNING "+hostFields,
			key, micro(now), tenant, joinHash, micro(now)).Scan)
		if err != nil {
			return notFound(err)
		}
		c.RecordID = h.ID
		return log(ctx, tx, tenant, c)
	})
	return h, err
}

// HostSeen notes the last contact.
func (s *Store) HostSeen(ctx context.Context, tenant, id string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, "UPDATE host SET last_seen = ? WHERE tenant_id = ? AND id = ?", micro(at), tenant, id)
	return err
}

// DeleteHost forgets a host with its networks and services. ErrConflict: we still
// look after one of its interfaces.
func (s *Store) DeleteHost(ctx context.Context, tenant, id string, c Change) error {
	return conflict(s.tx(ctx, func(tx *dbTx) error {
		for _, q := range []string{"DELETE FROM service WHERE tenant_id = ? AND host_id = ?", "DELETE FROM network WHERE tenant_id = ? AND host_id = ?"} {
			if _, err := tx.ExecContext(ctx, q, tenant, id); err != nil {
				return err
			}
		}
		if err := one(tx.ExecContext(ctx, "DELETE FROM host WHERE tenant_id = ? AND id = ? AND remote = 1", tenant, id)); err != nil {
			return err
		}
		return log(ctx, tx, tenant, c)
	}))
}
