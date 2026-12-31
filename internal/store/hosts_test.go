// SPDX-License-Identifier: MPL-2.0

package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"hidvedo/internal/store/storetest"
)

// both allows several tenants also with SQLite.
func both(t *testing.T) *Store {
	t.Helper()
	s, _ := open(t)
	if s.db.dialect == sqliteDB {
		_, err := s.db.ExecContext(t.Context(), "DROP TRIGGER one_tenant")
		must(t, err)
	}
	return s
}

// empty is a database without tables.
func empty(t *testing.T) *Store {
	t.Helper()
	s := &Store{}
	if u := storetest.Postgres(t); u != "" {
		c, err := Postgres{URL: u}.config()
		must(t, err)
		s.db = conn{openPostgres(c), postgresDB}
	} else {
		db, err := openSQLite(filepath.Join(t.TempDir(), "x.db"))
		must(t, err)
		s.db = conn{db, sqliteDB}
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestHosts(t *testing.T) {
	s, ctx := both(t), context.Background()
	must(t, s.CreateTenant(ctx, Tenant{ID: "t1", Name: "A"}))
	must(t, s.CreateTenant(ctx, Tenant{ID: "t2", Name: "B"}))
	near, err := s.LocalHost(ctx, "t1", Host{ID: "near", Name: "This server"})
	must(t, err)
	now := time.Now().Truncate(time.Microsecond).UTC()
	must(t, s.CreateHost(ctx, "t1", Host{ID: "far", Name: "Vienna"}, "hash1", now.Add(time.Hour), change))
	hs, err := s.Hosts(ctx, "t1")
	if must(t, err); len(hs) != 2 || hs[0].ID != near.ID || !hs[1].Remote || hs[1].JoinEnd == nil || hs[1].AgentKey != "" || hs[1].LastSeen != nil {
		t.Error(hs)
	}
	if h, err := s.LocalHost(ctx, "t1", Host{ID: "x"}); err != nil || h.ID != "near" {
		t.Error("another server was taken for this one:", h, err)
	}

	join := func(tenant, hash, key string, at time.Time) error {
		_, err := s.JoinHost(ctx, tenant, hash, key, at, change)
		return err
	}
	is(t, join("t2", "hash1", "k1", now), ErrNotFound) // the code of another customer
	is(t, join("t1", "", "k1", now), ErrNotFound)
	is(t, join("t1", "hash1", "", now), ErrNotFound)
	is(t, join("t1", "hash1", "k1", now.Add(2*time.Hour)), ErrNotFound)
	must(t, join("t1", "hash1", "k1", now))
	is(t, join("t1", "hash1", "k2", now), ErrNotFound)
	h, err := s.HostByAgent(ctx, "t1", "k1")
	if must(t, err); h.ID != "far" || h.JoinEnd != nil || h.LastSeen == nil || !h.LastSeen.Equal(now) {
		t.Error(h)
	}
	for _, x := range [][2]string{{"t2", "k1"}, {"t1", ""}, {"t1", "k2"}} {
		_, err := s.HostByAgent(ctx, x[0], x[1])
		is(t, err, ErrNotFound)
	}

	must(t, s.NewJoinCode(ctx, "t1", "far", "hash2", now.Add(time.Hour), change))
	is(t, s.NewJoinCode(ctx, "t1", "near", "hash3", now.Add(time.Hour), change), ErrNotFound)
	must(t, join("t1", "hash2", "k2", now))
	_, err = s.HostByAgent(ctx, "t1", "k1")
	is(t, err, ErrNotFound)
	must(t, s.RenameHost(ctx, "t1", "far", "Wien", change))
	must(t, s.HostSeen(ctx, "t1", "far", now.Add(time.Minute)))
	if h, err := s.Host(ctx, "t1", "far"); err != nil || h.Name != "Wien" || !h.LastSeen.Equal(now.Add(time.Minute)) {
		t.Error(h, err)
	}

	i := Interface{ID: "i", HostID: "far", Name: "wg0", PublicKey: "K", ListenPort: 1, Addresses: []string{"10.0.0.1/24"}}
	must(t, s.CreateInterface(ctx, "t1", i, nil, []Network{{ID: "n", Name: "wg0", Range: "10.0.0.0/24"}}, change))
	must(t, s.PutNetwork(ctx, "t1", Network{ID: "n2", HostID: "near", Name: "x", Range: "10.0.0.0/24"}, true, change)) // the same range elsewhere
	must(t, s.PutService(ctx, "t1", Service{ID: "s", HostID: "far", Name: "Wiki", Address: "10.0.0.9", Protocol: "tcp", Port: 443}, true, change))
	is(t, s.DeleteHost(ctx, "t1", "far", change), ErrConflict)
	if ns, _ := s.Networks(ctx, "t1"); len(ns) != 2 {
		t.Error("a refused removal took something away:", ns)
	}
	must(t, s.ReleaseInterface(ctx, "t1", "i", change))
	is(t, s.DeleteHost(ctx, "t2", "far", change), ErrNotFound)
	is(t, s.DeleteHost(ctx, "t1", "near", change), ErrNotFound)
	must(t, s.DeleteHost(ctx, "t1", "far", change))
	if ns, _ := s.Networks(ctx, "t1"); len(ns) != 1 || ns[0].ID != "n2" {
		t.Error(ns)
	}
}

// An older database keeps its networks, services and what devices may reach.
func TestHostsFromVersion8(t *testing.T) {
	s, ctx := empty(t), context.Background()
	must(t, s.tx(ctx, func(tx *dbTx) error { return s.migrateTo(ctx, tx, 8) }))
	for _, q := range []string{
		"INSERT INTO tenant (id, name, wrapped_key, created_at) VALUES ('t1', 'A', 'x', 1), ('t2', 'B', 'x', 1)",
		"INSERT INTO host (tenant_id, id, name) VALUES ('t1', 'h', 'This server')",
		"INSERT INTO wg_interface (tenant_id, id, host_id, name, public_key, listen_port, endpoint, addresses) VALUES ('t1', 'i', 'h', 'wg0', 'K', 1, 'e:1', '[]')",
		"INSERT INTO peer (tenant_id, id, interface_id, kind, name, public_key, key_origin, state, created_at) VALUES ('t1', 'p', 'i', 'phone', 'Anna', 'P', 'server', 'active', 1)",
		"INSERT INTO network (tenant_id, id, name, range) VALUES ('t1', 'n', 'Office', '10.1.0.0/16'), ('t2', 'n', 'Other', '10.1.0.0/16')",
		"INSERT INTO service (tenant_id, id, name, address, protocol, port, for_members) VALUES ('t1', 's', 'Wiki', '10.1.0.9', 'tcp', 443, 1)",
		"INSERT INTO access (tenant_id, peer_id, network_id) VALUES ('t1', 'p', 'n')",
		"INSERT INTO access (tenant_id, peer_id, service_id) VALUES ('t1', 'p', 's')",
	} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			t.Fatal(q, err)
		}
	}
	must(t, s.migrate(ctx))
	p, err := s.Peer(ctx, "t1", "p")
	if must(t, err); len(p.NetworkIDs) != 1 || p.NetworkIDs[0] != "n" || len(p.ServiceIDs) != 1 || p.ServiceIDs[0] != "s" {
		t.Error(p.NetworkIDs, p.ServiceIDs)
	}
	ns, err := s.Networks(ctx, "t1")
	if must(t, err); len(ns) != 1 || ns[0] != (Network{"n", "h", "Office", "10.1.0.0/16"}) {
		t.Error(ns)
	}
	vs, err := s.Services(ctx, "t1")
	if must(t, err); len(vs) != 1 || vs[0].HostID != "h" || vs[0].Port != 443 {
		t.Error(vs)
	}
	// Without a server of its own, a customer got one.
	ns, err = s.Networks(ctx, "t2")
	if must(t, err); len(ns) != 1 || ns[0].HostID == "" {
		t.Error(ns)
	}
	is(t, s.DeleteNetwork(ctx, "t1", "n", change), ErrConflict) // the old rules hold again
	if h, err := s.LocalHost(ctx, "t2", Host{ID: "new"}); err != nil || h.ID != ns[0].HostID {
		t.Error(h, err)
	}
}
