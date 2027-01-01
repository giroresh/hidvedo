// SPDX-License-Identifier: MPL-2.0

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

func toJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func fromJSON[T any](s string) (v T) { json.Unmarshal([]byte(s), &v); return v }

// list splits addresses or IDs that the database joined; they never contain a comma.
func list(s string) []string {
	if s == "" {
		return []string{}
	}
	return strings.Split(s, ",")
}

func null(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func nullTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return micro(*t)
}

func toTime(n sql.NullInt64) *time.Time {
	if !n.Valid {
		return nil
	}
	t := time.UnixMicro(n.Int64).UTC()
	return &t
}

func query[T any](ctx context.Context, db interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, scan func(func(...any) error) (T, error), q string, args ...any) ([]T, error) {
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		v, err := scan(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// Setting returns an encrypted setting, ErrNotFound if it was never made.
func (s *Store) Setting(ctx context.Context, tenant, name string) (v string, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT value FROM setting WHERE tenant_id = ? AND name = ?", tenant, name).Scan(&v)
	return v, notFound(err)
}

// SetSetting stores an encrypted setting.
func (s *Store) SetSetting(ctx context.Context, tenant, name, value string, c Change) error {
	return s.tx(ctx, func(tx *dbTx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO setting (tenant_id, name, value) VALUES (?, ?, ?) ON CONFLICT (tenant_id, name) DO UPDATE SET value = excluded.value", tenant, name, value); err != nil {
			return err
		}
		return log(ctx, tx, tenant, c)
	})
}

// SetWrappedKey stores the setting and the tenant key, encrypted by another master key.
func (s *Store) SetWrappedKey(ctx context.Context, tenant, wrapped, name, value string, c Change) error {
	return s.tx(ctx, func(tx *dbTx) error {
		if _, err := tx.ExecContext(ctx, "UPDATE tenant SET wrapped_key = ? WHERE id = ?", wrapped, tenant); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO setting (tenant_id, name, value) VALUES (?, ?, ?) ON CONFLICT (tenant_id, name) DO UPDATE SET value = excluded.value", tenant, name, value); err != nil {
			return err
		}
		return log(ctx, tx, tenant, c)
	})
}

// LogEntry is a line of the change log.
type LogEntry struct {
	ID string
	At time.Time
	Change
}

// Changes returns the newest entries, or older ones than before.
func (s *Store) Changes(ctx context.Context, tenant, record, before string, limit int) ([]LogEntry, error) {
	return query(ctx, s.db, func(scan func(...any) error) (e LogEntry, err error) {
		var at int64
		var detail string
		err = scan(&e.ID, &at, &e.ActorType, &e.ActorName, &e.Address, &e.Action, &e.RecordID, &detail)
		e.At = time.UnixMicro(at).UTC()
		if detail != "" {
			e.Detail = fromJSON[map[string]any](detail)
		}
		return e, err
	}, `SELECT id, at, actor_type, actor_name, address, action, record_id, detail FROM change_log
		WHERE tenant_id = ? AND (? = '' OR record_id = ?) AND (? = '' OR id < ?) ORDER BY id DESC LIMIT ?`, tenant, record, record, before, before, limit)
}

// Interface is a WireGuard interface that we look after.
type Interface struct {
	ID, HostID, Name, PublicKey, Endpoint string
	ListenPort                            int
	Addresses, Commands, DNS              []string
}

const interfaceFields = "id, host_id, name, public_key, listen_port, endpoint, addresses, commands, dns"

func scanInterface(scan func(...any) error) (i Interface, err error) {
	var a, c, d string
	err = scan(&i.ID, &i.HostID, &i.Name, &i.PublicKey, &i.ListenPort, &i.Endpoint, &a, &c, &d)
	i.Addresses, i.Commands, i.DNS = fromJSON[[]string](a), fromJSON[[]string](c), fromJSON[[]string](d)
	return i, err
}

// Interfaces lists all.
func (s *Store) Interfaces(ctx context.Context, tenant string) ([]Interface, error) {
	return query(ctx, s.db, scanInterface, "SELECT "+interfaceFields+" FROM wg_interface WHERE tenant_id = ? ORDER BY name", tenant)
}

// Interface returns one.
func (s *Store) Interface(ctx context.Context, tenant, id string) (Interface, error) {
	i, err := scanInterface(s.db.QueryRowContext(ctx, "SELECT "+interfaceFields+" FROM wg_interface WHERE tenant_id = ? AND id = ?", tenant, id).Scan)
	return i, notFound(err)
}

// CreateInterface stores an interface with its devices. Networks that already
// exist are left out.
func (s *Store) CreateInterface(ctx context.Context, tenant string, i Interface, peers []Peer, networks []Network, c Change) error {
	return conflict(s.tx(ctx, func(tx *dbTx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO wg_interface (tenant_id, "+interfaceFields+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
			tenant, i.ID, i.HostID, i.Name, i.PublicKey, i.ListenPort, i.Endpoint, toJSON(i.Addresses), toJSON(i.Commands), toJSON(append([]string{}, i.DNS...))); err != nil {
			return err
		}
		for _, n := range networks {
			if _, err := tx.ExecContext(ctx, "INSERT INTO network (tenant_id, id, host_id, name, range) VALUES (?, ?, ?, ?, ?) ON CONFLICT (tenant_id, host_id, range) DO NOTHING", tenant, n.ID, i.HostID, n.Name, n.Range); err != nil {
				return err
			}
		}
		for _, p := range peers {
			if err := insertPeer(ctx, tx, tenant, p); err != nil {
				return err
			}
		}
		return log(ctx, tx, tenant, c)
	}))
}

// UpdateInterface stores endpoint, port, key, addresses, commands and DNS servers.
func (s *Store) UpdateInterface(ctx context.Context, tenant string, i Interface, c Change) error {
	return s.tx(ctx, func(tx *dbTx) error {
		if err := one(tx.ExecContext(ctx, "UPDATE wg_interface SET endpoint = ?, listen_port = ?, public_key = ?, addresses = ?, commands = ?, dns = ? WHERE tenant_id = ? AND id = ?", i.Endpoint, i.ListenPort, i.PublicKey, toJSON(i.Addresses), toJSON(i.Commands), toJSON(append([]string{}, i.DNS...)), tenant, i.ID)); err != nil {
			return err
		}
		return log(ctx, tx, tenant, c)
	})
}

// ReleaseInterface forgets an interface and its devices.
func (s *Store) ReleaseInterface(ctx context.Context, tenant, id string, c Change) error {
	return s.tx(ctx, func(tx *dbTx) error {
		for _, q := range []string{
			"INSERT INTO secret_cleanup (tenant_id, path) SELECT tenant_id, secret_path FROM peer WHERE tenant_id = ? AND interface_id = ? AND secret_place = 'manager' ON CONFLICT DO NOTHING",
			"INSERT INTO secret_cleanup (tenant_id, path) SELECT tenant_id, path FROM interface_secret WHERE tenant_id = ? AND interface_id = ? AND place = 'manager' ON CONFLICT DO NOTHING",
			"DELETE FROM peer_address WHERE tenant_id = ? AND interface_id = ?",
			"DELETE FROM peer WHERE tenant_id = ? AND interface_id = ?",
		} {
			if _, err := tx.ExecContext(ctx, q, tenant, id); err != nil {
				return err
			}
		}
		if err := one(tx.ExecContext(ctx, "DELETE FROM wg_interface WHERE tenant_id = ? AND id = ?", tenant, id)); err != nil {
			return err
		}
		return log(ctx, tx, tenant, c)
	})
}

// Peer is a device.
type Peer struct {
	ID, InterfaceID, Kind, Name, OwnerID, ExternalID string
	GroupID                                          string // instead of OwnerID
	PublicKey, KeyOrigin, State, PausedBy            string
	Keepalive                                        int
	OneWay                                           bool // a network that may not start connections to us
	Enforce                                          bool // the firewall holds this device to its access
	AccessMode                                       string
	ServiceIDs, NetworkIDs, Addresses                []string
	ExpiresAt, LastHandshake                         *time.Time
	SecretPlace, SecretPath                          string
	ProfileVersion, ConfirmedVersion                 int
	ProfileHash                                      string
	ProfileReasons                                   []string
	DeliveredAt, ConfirmedAt                         *time.Time
	Version                                          int
	CreatedAt                                        time.Time
}

const peerFields = `id, interface_id, kind, name, COALESCE(owner_id, ''), COALESCE(external_id, ''), public_key, key_origin, state, paused_by, keepalive, access_mode,
	expires_at, last_handshake, secret_place, secret_path, profile_version, confirmed_version, profile_hash, profile_reasons, delivered_at, confirmed_at, version, created_at, one_way, enforce,
	(SELECT COALESCE(string_agg(address, ','), '') FROM peer_address a WHERE a.tenant_id = peer.tenant_id AND a.peer_id = peer.id),
	(SELECT COALESCE(string_agg(service_id, ','), '') FROM access a WHERE a.tenant_id = peer.tenant_id AND a.peer_id = peer.id AND service_id IS NOT NULL),
	(SELECT COALESCE(string_agg(network_id, ','), '') FROM access a WHERE a.tenant_id = peer.tenant_id AND a.peer_id = peer.id AND network_id IS NOT NULL),
	COALESCE((SELECT group_id FROM peer_group g WHERE g.tenant_id = peer.tenant_id AND g.peer_id = peer.id), '')`

func scanPeer(scan func(...any) error) (p Peer, err error) {
	var expires, heard, delivered, confirmed sql.NullInt64
	var created int64
	var reasons, addresses, services, networks string
	err = scan(&p.ID, &p.InterfaceID, &p.Kind, &p.Name, &p.OwnerID, &p.ExternalID, &p.PublicKey, &p.KeyOrigin, &p.State, &p.PausedBy, &p.Keepalive, &p.AccessMode,
		&expires, &heard, &p.SecretPlace, &p.SecretPath, &p.ProfileVersion, &p.ConfirmedVersion, &p.ProfileHash, &reasons, &delivered, &confirmed, &p.Version, &created, &p.OneWay, &p.Enforce,
		&addresses, &services, &networks, &p.GroupID)
	p.ExpiresAt, p.LastHandshake, p.DeliveredAt, p.ConfirmedAt = toTime(expires), toTime(heard), toTime(delivered), toTime(confirmed)
	p.CreatedAt = time.UnixMicro(created).UTC()
	p.ProfileReasons, p.Addresses = fromJSON[[]string](reasons), list(addresses)
	p.ServiceIDs, p.NetworkIDs = list(services), list(networks)
	return p, err
}

// PeerFilter limits a list. Empty values don't.
type PeerFilter struct {
	InterfaceID, Kind, State, OwnerID, GroupID, Search, After string
	VisibleTo                                                 string // owner or member of the group
	NeedsImport                                               bool
	Limit                                                     int
}

// Peers lists devices, oldest first.
func (s *Store) Peers(ctx context.Context, tenant string, f PeerFilter) ([]Peer, error) {
	q, args := "SELECT "+peerFields+" FROM peer WHERE tenant_id = ?", []any{tenant}
	for _, c := range []struct{ field, value string }{{"interface_id =", f.InterfaceID}, {"kind =", f.Kind}, {"state =", f.State}, {"owner_id =", f.OwnerID}, {"id >", f.After}} {
		if c.value != "" {
			q, args = q+" AND "+c.field+" ?", append(args, c.value)
		}
	}
	const ofGroup = "id IN (SELECT peer_id FROM peer_group WHERE tenant_id = ? AND group_id "
	if f.GroupID != "" {
		q, args = q+" AND "+ofGroup+"= ?)", append(args, tenant, f.GroupID)
	}
	if f.VisibleTo != "" {
		q += " AND (owner_id = ? OR " + ofGroup + "IN (SELECT group_id FROM group_member WHERE tenant_id = ? AND user_id = ?)))"
		args = append(args, f.VisibleTo, tenant, tenant, f.VisibleTo)
	}
	if f.NeedsImport {
		q += " AND state <> 'waiting' AND (profile_version > confirmed_version OR profile_version = 0 AND profile_reasons NOT IN ('[]', 'null'))"
	}
	q += " ORDER BY id"
	if f.Limit > 0 && f.Search == "" {
		q, args = q+" LIMIT ?", append(args, f.Limit)
	}
	out, err := query(ctx, s.db, scanPeer, q, args...)
	if err != nil || f.Search == "" {
		return out, err
	}
	// Not in the database: SQLite only knows small letters from a to z.
	word := strings.ToLower(f.Search)
	out = slices.DeleteFunc(out, func(p Peer) bool { return !strings.Contains(strings.ToLower(p.Name), word) })
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

// Peer returns one device.
func (s *Store) Peer(ctx context.Context, tenant, id string) (Peer, error) {
	p, err := scanPeer(s.db.QueryRowContext(ctx, "SELECT "+peerFields+" FROM peer WHERE tenant_id = ? AND id = ?", tenant, id).Scan)
	return p, notFound(err)
}

// PeerByExternalID finds a device by the ID that another program gave it.
func (s *Store) PeerByExternalID(ctx context.Context, tenant, id string) (Peer, error) {
	p, err := scanPeer(s.db.QueryRowContext(ctx, "SELECT "+peerFields+" FROM peer WHERE tenant_id = ? AND external_id = ?", tenant, id).Scan)
	return p, notFound(err)
}

func insertPeer(ctx context.Context, tx *dbTx, tenant string, p Peer) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO peer (tenant_id, id, interface_id, kind, name, owner_id, external_id, public_key, key_origin, state, keepalive, access_mode, expires_at,
		last_handshake, secret_place, secret_path, profile_version, profile_hash, created_at, one_way, enforce) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		tenant, p.ID, p.InterfaceID, p.Kind, p.Name, null(p.OwnerID), null(p.ExternalID), p.PublicKey, p.KeyOrigin, p.State, p.Keepalive, p.AccessMode, nullTime(p.ExpiresAt),
		nullTime(p.LastHandshake), p.SecretPlace, p.SecretPath, p.ProfileVersion, p.ProfileHash, micro(time.Now()), p.OneWay, p.Enforce); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM peer_address WHERE tenant_id = ? AND interface_id = ? AND peer_id IS NULL AND blocked_until < ?", tenant, p.InterfaceID, micro(time.Now())); err != nil {
		return err
	}
	for _, a := range p.Addresses {
		if _, err := tx.ExecContext(ctx, "INSERT INTO peer_address (tenant_id, interface_id, address, peer_id) VALUES (?, ?, ?, ?)", tenant, p.InterfaceID, a, p.ID); err != nil {
			return err
		}
	}
	if err := setPeerGroup(ctx, tx, tenant, p); err != nil {
		return err
	}
	return insertAccess(ctx, tx, tenant, p)
}

func insertAccess(ctx context.Context, tx *dbTx, tenant string, p Peer) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM access WHERE tenant_id = ? AND peer_id = ?", tenant, p.ID); err != nil {
		return err
	}
	for field, list := range map[string][]string{"service_id": p.ServiceIDs, "network_id": p.NetworkIDs} {
		for _, id := range list {
			if _, err := tx.ExecContext(ctx, "INSERT INTO access (tenant_id, peer_id, "+field+") VALUES (?, ?, ?)", tenant, p.ID, id); err != nil {
				return err
			}
		}
	}
	return nil
}

func putSecret(ctx context.Context, tx *dbTx, tenant, peer, secret string) error {
	if secret == "" {
		_, err := tx.ExecContext(ctx, "DELETE FROM secret WHERE tenant_id = ? AND peer_id = ?", tenant, peer)
		return err
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO secret (tenant_id, peer_id, value) VALUES (?, ?, ?) ON CONFLICT (tenant_id, peer_id) DO UPDATE SET value = excluded.value", tenant, peer, secret)
	return err
}

// CreatePeer stores a device. secret is encrypted, or empty if it is elsewhere.
func (s *Store) CreatePeer(ctx context.Context, tenant string, p Peer, secret string, c Change) error {
	return conflict(s.tx(ctx, func(tx *dbTx) error {
		if err := insertPeer(ctx, tx, tenant, p); err != nil {
			return err
		}
		if err := putSecret(ctx, tx, tenant, p.ID, secret); err != nil {
			return err
		}
		return log(ctx, tx, tenant, c)
	}))
}

// UpdatePeer stores everything that can change. ErrNotFound also means that
// someone else was faster (p.Version is old).
func (s *Store) UpdatePeer(ctx context.Context, tenant string, p Peer, c *Change) error {
	return conflict(s.tx(ctx, func(tx *dbTx) error { return updatePeer(ctx, tx, tenant, p, c) }))
}

// ReplaceKey stores a device with its new key and the secret that belongs to it,
// both or nothing.
func (s *Store) ReplaceKey(ctx context.Context, tenant string, p Peer, secret string, c Change) error {
	return conflict(s.tx(ctx, func(tx *dbTx) error {
		if err := updatePeer(ctx, tx, tenant, p, &c); err != nil {
			return err
		}
		return putSecret(ctx, tx, tenant, p.ID, secret)
	}))
}

func updatePeer(ctx context.Context, tx *dbTx, tenant string, p Peer, c *Change) error {
	// With another key, a link must not hand out the new one to whoever has the old link.
	if _, err := tx.ExecContext(ctx, "UPDATE share_link SET state = 'withdrawn' WHERE tenant_id = ? AND peer_id = ? AND state = 'open' AND NOT EXISTS (SELECT 1 FROM peer WHERE tenant_id = ? AND id = ? AND public_key = ?)", tenant, p.ID, tenant, p.ID, p.PublicKey); err != nil {
		return err
	}
	if err := one(tx.ExecContext(ctx, `UPDATE peer SET name = ?, owner_id = ?, external_id = ?, public_key = ?, key_origin = ?, state = ?, paused_by = ?, keepalive = ?, access_mode = ?, expires_at = ?,
			last_handshake = ?, secret_place = ?, secret_path = ?, profile_version = ?, confirmed_version = ?, profile_hash = ?, profile_reasons = ?, delivered_at = CASE WHEN public_key = ? THEN COALESCE(?, delivered_at) ELSE ? END, confirmed_at = ?, one_way = ?, enforce = ?, version = version + 1
			WHERE tenant_id = ? AND id = ? AND version = ?`,
		p.Name, null(p.OwnerID), null(p.ExternalID), p.PublicKey, p.KeyOrigin, p.State, p.PausedBy, p.Keepalive, p.AccessMode, nullTime(p.ExpiresAt),
		nullTime(p.LastHandshake), p.SecretPlace, p.SecretPath, p.ProfileVersion, p.ConfirmedVersion, p.ProfileHash, toJSON(p.ProfileReasons), p.PublicKey, nullTime(p.DeliveredAt), nullTime(p.DeliveredAt), nullTime(p.ConfirmedAt), p.OneWay, p.Enforce,
		tenant, p.ID, p.Version)); err != nil {
		return err
	}
	if err := setPeerGroup(ctx, tx, tenant, p); err != nil {
		return err
	}
	if err := insertAccess(ctx, tx, tenant, p); err != nil {
		return err
	}
	if c == nil {
		return nil
	}
	return log(ctx, tx, tenant, *c)
}

// SetAddresses takes over the addresses that a device has on the host.
func (s *Store) SetAddresses(ctx context.Context, tenant string, p Peer, addresses []string, c Change) error {
	return conflict(s.tx(ctx, func(tx *dbTx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM peer_address WHERE tenant_id = ? AND interface_id = ? AND peer_id = ?", tenant, p.InterfaceID, p.ID); err != nil {
			return err
		}
		for _, a := range addresses {
			if _, err := tx.ExecContext(ctx, "DELETE FROM peer_address WHERE tenant_id = ? AND interface_id = ? AND address = ? AND peer_id IS NULL", tenant, p.InterfaceID, a); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO peer_address (tenant_id, interface_id, address, peer_id) VALUES (?, ?, ?, ?)", tenant, p.InterfaceID, a, p.ID); err != nil {
				return err
			}
		}
		return log(ctx, tx, tenant, c)
	}))
}

// The next three are noted while others may be changing the device. They only count
// for the key that p has, and they leave its version alone: otherwise a change that
// is already in WireGuard couldn't be stored any more.

// Heard notes the time of the last handshake.
func (s *Store) Heard(ctx context.Context, tenant string, p Peer, at time.Time) error {
	_, err := s.db.ExecContext(ctx, "UPDATE peer SET last_handshake = ? WHERE tenant_id = ? AND id = ? AND public_key = ?", micro(at), tenant, p.ID, p.PublicKey)
	return err
}

// Connected notes that a device uses its present profile. c only counts for a
// device that was waiting, and only once.
func (s *Store) Connected(ctx context.Context, tenant string, p Peer, at, now time.Time, c Change) error {
	return s.tx(ctx, func(tx *dbTx) error {
		err := one(tx.ExecContext(ctx, "UPDATE peer SET state = 'active', last_handshake = ?, confirmed_version = profile_version, confirmed_at = ?, profile_reasons = '[]' WHERE tenant_id = ? AND id = ? AND public_key = ? AND state = 'waiting' AND profile_version = ?",
			micro(at), micro(now), tenant, p.ID, p.PublicKey, p.ProfileVersion))
		if err == nil {
			return log(ctx, tx, tenant, c)
		}
		if !errors.Is(err, ErrNotFound) {
			return err
		}
		// An imported device that connects again has the new key or port of the server.
		_, err = tx.ExecContext(ctx, "UPDATE peer SET last_handshake = ?, profile_reasons = '[]' WHERE tenant_id = ? AND id = ? AND public_key = ? AND state <> 'waiting' AND profile_version = 0", micro(at), tenant, p.ID, p.PublicKey)
		return err
	})
}

// Delivered notes when a profile was opened for the first time.
func (s *Store) Delivered(ctx context.Context, tenant string, p Peer, at time.Time) error {
	_, err := s.db.ExecContext(ctx, "UPDATE peer SET delivered_at = ? WHERE tenant_id = ? AND id = ? AND public_key = ? AND delivered_at IS NULL", micro(at), tenant, p.ID, p.PublicKey)
	return err
}

// Secret returns the encrypted secret of a device.
func (s *Store) Secret(ctx context.Context, tenant, peer string) (v string, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT value FROM secret WHERE tenant_id = ? AND peer_id = ?", tenant, peer).Scan(&v)
	return v, notFound(err)
}

// DeletePeer removes a device. Its addresses stay blocked for a while.
func (s *Store) DeletePeer(ctx context.Context, tenant, id string, blockedUntil time.Time, c Change) error {
	return s.tx(ctx, func(tx *dbTx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO secret_cleanup (tenant_id, path) SELECT tenant_id, secret_path FROM peer WHERE tenant_id = ? AND id = ? AND secret_place = 'manager' ON CONFLICT DO NOTHING", tenant, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE peer_address SET peer_id = NULL, blocked_until = ? WHERE tenant_id = ? AND peer_id = ?", micro(blockedUntil), tenant, id); err != nil {
			return err
		}
		if err := one(tx.ExecContext(ctx, "DELETE FROM peer WHERE tenant_id = ? AND id = ?", tenant, id)); err != nil {
			return err
		}
		return log(ctx, tx, tenant, c)
	})
}

// UsedAddresses returns all addresses of an interface that can't be given away.
func (s *Store) UsedAddresses(ctx context.Context, tenant, iface string) ([]string, error) {
	return query(ctx, s.db, func(scan func(...any) error) (a string, err error) { err = scan(&a); return a, err },
		"SELECT address FROM peer_address WHERE tenant_id = ? AND interface_id = ? AND (peer_id IS NOT NULL OR blocked_until >= ?)", tenant, iface, micro(time.Now()))
}

// Cleanup returns entries of the secret management tool that still have to be deleted.
func (s *Store) Cleanup(ctx context.Context, tenant string) ([]string, error) {
	return query(ctx, s.db, func(scan func(...any) error) (p string, err error) { err = scan(&p); return p, err }, "SELECT path FROM secret_cleanup WHERE tenant_id = ?", tenant)
}

// CleanedUp notes that an entry is gone.
func (s *Store) CleanedUp(ctx context.Context, tenant, path string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM secret_cleanup WHERE tenant_id = ? AND path = ?", tenant, path)
	return err
}

// Network is a range that devices may reach, through one host.
type Network struct{ ID, HostID, Name, Range string }

// Networks lists all.
func (s *Store) Networks(ctx context.Context, tenant string) ([]Network, error) {
	return query(ctx, s.db, func(scan func(...any) error) (n Network, err error) {
		err = scan(&n.ID, &n.HostID, &n.Name, &n.Range)
		return n, err
	},
		"SELECT id, host_id, name, range FROM network WHERE tenant_id = ? ORDER BY name, id", tenant)
}

// PutNetwork adds or changes a network.
func (s *Store) PutNetwork(ctx context.Context, tenant string, n Network, isNew bool, c Change) error {
	return s.put(ctx, tenant, isNew, c, "INSERT INTO network (name, range, tenant_id, id, host_id) VALUES (?, ?, ?, ?, ?)", "UPDATE network SET name = ?, range = ? WHERE tenant_id = ? AND id = ? AND host_id = ?", n.Name, n.Range, tenant, n.ID, n.HostID)
}

// Service is a program that devices may reach.
type Service struct {
	ID, HostID, Name, Address, Protocol string
	Port                                int
	Source                              string
}

// Services lists all.
func (s *Store) Services(ctx context.Context, tenant string) ([]Service, error) {
	return query(ctx, s.db, func(scan func(...any) error) (v Service, err error) {
		err = scan(&v.ID, &v.HostID, &v.Name, &v.Address, &v.Protocol, &v.Port, &v.Source)
		return v, err
	}, "SELECT id, host_id, name, address, protocol, port, source FROM service WHERE tenant_id = ? ORDER BY name, id", tenant)
}

// PutService adds or changes a service.
func (s *Store) PutService(ctx context.Context, tenant string, v Service, isNew bool, c Change) error {
	return s.put(ctx, tenant, isNew, c, "INSERT INTO service (name, address, protocol, port, tenant_id, id, host_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
		"UPDATE service SET name = ?, address = ?, protocol = ?, port = ? WHERE tenant_id = ? AND id = ? AND host_id = ?", v.Name, v.Address, v.Protocol, v.Port, tenant, v.ID, v.HostID)
}

func (s *Store) put(ctx context.Context, tenant string, isNew bool, c Change, insert, update string, args ...any) error {
	q := update
	if isNew {
		q = insert
	}
	return conflict(s.tx(ctx, func(tx *dbTx) error {
		if err := one(tx.ExecContext(ctx, q, args...)); err != nil {
			return err
		}
		return log(ctx, tx, tenant, c)
	}))
}

// DeleteNetwork removes a network. ErrConflict: it is still used.
func (s *Store) DeleteNetwork(ctx context.Context, tenant, id string, c Change) error {
	return s.put(ctx, tenant, false, c, "", "DELETE FROM network WHERE tenant_id = ? AND id = ?", tenant, id)
}

// DeleteService removes a service. ErrConflict: it is still used.
func (s *Store) DeleteService(ctx context.Context, tenant, id string, c Change) error {
	return s.put(ctx, tenant, false, c, "", "DELETE FROM service WHERE tenant_id = ? AND id = ?", tenant, id)
}
