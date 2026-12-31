// SPDX-License-Identifier: MPL-2.0

package store

import (
	"context"
	"database/sql"
	"slices"
)

// Group is a team. Its members see the devices that belong to it.
type Group struct {
	ID, Name, ExternalName string // ExternalName: members come from the login service
	Members                []string
}

const groupFields = `id, name, COALESCE(external_name, ''), (SELECT COALESCE(string_agg(user_id, ','), '') FROM group_member m WHERE m.tenant_id = user_group.tenant_id AND m.group_id = user_group.id)`

func scanGroup(scan func(...any) error) (g Group, err error) {
	var members string
	err = scan(&g.ID, &g.Name, &g.ExternalName, &members)
	g.Members = list(members)
	slices.Sort(g.Members)
	return g, err
}

// Groups lists all.
func (s *Store) Groups(ctx context.Context, tenant string) ([]Group, error) {
	return query(ctx, s.db, scanGroup, "SELECT "+groupFields+" FROM user_group WHERE tenant_id = ? ORDER BY name, id", tenant)
}

// Group returns one.
func (s *Store) Group(ctx context.Context, tenant, id string) (Group, error) {
	g, err := scanGroup(s.db.QueryRowContext(ctx, "SELECT "+groupFields+" FROM user_group WHERE tenant_id = ? AND id = ?", tenant, id).Scan)
	return g, notFound(err)
}

// PutGroup adds or changes a group with its members. ErrConflict: the name exists
// or a member doesn't.
func (s *Store) PutGroup(ctx context.Context, tenant string, g Group, isNew bool, c Change) error {
	q := "UPDATE user_group SET name = ?, external_name = ? WHERE tenant_id = ? AND id = ?"
	if isNew {
		q = "INSERT INTO user_group (name, external_name, tenant_id, id) VALUES (?, ?, ?, ?)"
	}
	return conflict(s.tx(ctx, func(tx *dbTx) error {
		if err := one(tx.ExecContext(ctx, q, g.Name, null(g.ExternalName), tenant, g.ID)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM group_member WHERE tenant_id = ? AND group_id = ?", tenant, g.ID); err != nil {
			return err
		}
		for _, u := range g.Members {
			if _, err := tx.ExecContext(ctx, "INSERT INTO group_member (tenant_id, group_id, user_id) VALUES (?, ?, ?)", tenant, g.ID, u); err != nil {
				return err
			}
		}
		return log(ctx, tx, tenant, c)
	}))
}

// DeleteGroup removes a group. ErrConflict: devices still belong to it.
func (s *Store) DeleteGroup(ctx context.Context, tenant, id string, c Change) error {
	return s.put(ctx, tenant, false, c, "", "DELETE FROM user_group WHERE tenant_id = ? AND id = ?", tenant, id)
}

// InGroup says whether a person belongs to a group.
func (s *Store) InGroup(ctx context.Context, tenant, group, user string) (yes bool, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM group_member WHERE tenant_id = ? AND group_id = ? AND user_id = ?)", tenant, group, user).Scan(&yes)
	return yes, err
}

// SyncGroups takes over what the login service says about a person. Groups that
// aren't linked to it stay as they are.
func (s *Store) SyncGroups(ctx context.Context, tenant, user string, external []string, c Change) error {
	gs, err := s.Groups(ctx, tenant)
	if err != nil {
		return err
	}
	return s.tx(ctx, func(tx *dbTx) error {
		for _, g := range gs {
			in, should := slices.Contains(g.Members, user), slices.Contains(external, g.ExternalName)
			if g.ExternalName == "" || in == should {
				continue
			}
			q, action := "INSERT INTO group_member (tenant_id, group_id, user_id) VALUES (?, ?, ?) ON CONFLICT DO NOTHING", "group.joined"
			if in {
				q, action = "DELETE FROM group_member WHERE tenant_id = ? AND group_id = ? AND user_id = ?", "group.left"
			}
			if _, err := tx.ExecContext(ctx, q, tenant, g.ID, user); err != nil {
				return err
			}
			c := c
			c.Action, c.RecordID, c.Detail = action, g.ID, map[string]any{"name": g.Name, "user": user}
			if err := log(ctx, tx, tenant, c); err != nil {
				return err
			}
		}
		return nil
	})
}

func setPeerGroup(ctx context.Context, tx *dbTx, tenant string, p Peer) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM peer_group WHERE tenant_id = ? AND peer_id = ?", tenant, p.ID); err != nil || p.GroupID == "" {
		return err
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO peer_group (tenant_id, peer_id, group_id) VALUES (?, ?, ?)", tenant, p.ID, p.GroupID)
	return err
}

// SetArea names the area of a person in the secret management tool. ErrConflict: it
// belongs to someone else.
func (s *Store) SetArea(ctx context.Context, tenant, user, area string, c Change) error {
	return conflict(s.tx(ctx, func(tx *dbTx) error {
		var id string
		err := tx.QueryRowContext(ctx, "SELECT id FROM users WHERE tenant_id = ? AND id = ? AND id <> ?", tenant, area, user).Scan(&id)
		if err == nil {
			return ErrConflict // the default area of another person
		}
		if err != sql.ErrNoRows {
			return err
		}
		if err := one(tx.ExecContext(ctx, "UPDATE users SET area = ? WHERE tenant_id = ? AND id = ?", area, tenant, user)); err != nil {
			return err
		}
		return log(ctx, tx, tenant, c)
	}))
}
