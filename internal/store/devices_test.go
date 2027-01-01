// SPDX-License-Identifier: MPL-2.0

package store

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// must stops at the first unexpected error.
func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func is(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("got %v, want %v", err, want)
	}
}

// withDevices has a second tenant with the same IDs: everything must stay apart.
func withDevices(t *testing.T) *Store {
	t.Helper()
	s, _ := withAdmin(t)
	ctx := t.Context()
	if s.db.dialect == sqliteDB {
		_, err := s.db.ExecContext(ctx, "DROP TRIGGER one_tenant") // only here: SQLite is limited to one tenant
		must(t, err)
	}
	must(t, s.CreateTenant(ctx, Tenant{ID: "t2", Name: "Other"}))
	for _, tenant := range []string{"t1", "t2"} {
		h, err := s.LocalHost(ctx, tenant, Host{ID: "h", Name: "vpn"})
		must(t, err)
		must(t, s.CreateInterface(ctx, tenant, Interface{ID: "i", HostID: h.ID, Name: "wg0", PublicKey: "S", ListenPort: 1, Addresses: []string{"10.0.0.1/24"}, Commands: []string{"PostUp = x"}},
			[]Peer{{ID: "old", InterfaceID: "i", Kind: "computer", Name: "Old", PublicKey: "OLD", KeyOrigin: "imported", State: "active", Addresses: []string{"10.0.0.2/32"}}},
			[]Network{{ID: "n", Name: "wg0", Range: "10.0.0.0/24"}}, change))
	}
	return s
}

func phone() Peer {
	return Peer{ID: "p", InterfaceID: "i", Kind: "phone", Name: "Phone", OwnerID: "u1", PublicKey: "P", KeyOrigin: "server", State: "waiting", AccessMode: "selected",
		ServiceIDs: []string{"s"}, NetworkIDs: []string{"n"}, Addresses: []string{"10.0.0.3/32"}, SecretPlace: "database", ProfileVersion: 1, ProfileReasons: []string{}, OneWay: true, Enforce: true}
}

func TestInterfaces(t *testing.T) {
	s, ctx := withDevices(t), t.Context()
	if h, err := s.LocalHost(ctx, "t1", Host{ID: "other", Name: "x"}); err != nil || h.ID != "h" {
		t.Errorf("second host: %v %v", h, err)
	}
	i, err := s.Interface(ctx, "t1", "i")
	if err != nil || i.Commands[0] != "PostUp = x" || i.Addresses[0] != "10.0.0.1/24" {
		t.Fatal(i, err)
	}
	_, err = s.Interface(ctx, "t1", "none")
	is(t, err, ErrNotFound)
	i.Endpoint, i.DNS = "a:1", []string{"10.0.0.1"}
	must(t, s.UpdateInterface(ctx, "t1", i, change))
	if l, _ := s.Interfaces(ctx, "t1"); len(l) != 1 || l[0].Endpoint != "a:1" || len(l[0].DNS) != 1 {
		t.Error(l)
	}
	if o, _ := s.Interface(ctx, "t2", "i"); o.Endpoint != "" {
		t.Error("changed the interface of another tenant")
	}
	i.ID = "none"
	is(t, s.UpdateInterface(ctx, "t1", i, change), ErrNotFound)
	is(t, s.ReleaseInterface(ctx, "t1", "none", change), ErrNotFound)
	must(t, s.ReleaseInterface(ctx, "t1", "i", change))
	if a, _ := s.Peers(ctx, "t1", PeerFilter{}); len(a) != 0 {
		t.Error("devices of a released interface are still here")
	}
	if b, _ := s.Peers(ctx, "t2", PeerFilter{}); len(b) != 1 {
		t.Error("another tenant lost its devices")
	}
}

func TestPeers(t *testing.T) {
	s, ctx := withDevices(t), t.Context()
	must(t, s.PutService(ctx, "t1", Service{ID: "s", HostID: "h", Name: "Wiki", Address: "10.0.0.9", Protocol: "tcp", Port: 443}, true, change))
	must(t, s.CreatePeer(ctx, "t1", phone(), "SECRET", change))
	p, err := s.Peer(ctx, "t1", "p")
	if err != nil || p.Name != "Phone" || !p.OneWay || !p.Enforce || !slices.Equal(p.ServiceIDs, []string{"s"}) || !slices.Equal(p.NetworkIDs, []string{"n"}) || !slices.Equal(p.Addresses, []string{"10.0.0.3/32"}) {
		t.Fatal(p, err)
	}
	_, err = s.Peer(ctx, "t2", "p")
	is(t, err, ErrNotFound)
	_, err = s.Secret(ctx, "t2", "p")
	is(t, err, ErrNotFound)
	if v, err := s.Secret(ctx, "t1", "p"); err != nil || v != "SECRET" {
		t.Error(v, err)
	}
	same := phone()
	same.ID, same.PublicKey = "p2", "P2"
	is(t, s.CreatePeer(ctx, "t1", same, "", change), ErrConflict) // address
	same.Addresses, same.PublicKey = []string{"10.0.0.4/32"}, "P"
	is(t, s.CreatePeer(ctx, "t1", same, "", change), ErrConflict) // key

	for want, f := range map[int]PeerFilter{2: {}, 1: {Search: "PHO"}, 0: {OwnerID: "u2"}} {
		if l, err := s.Peers(ctx, "t1", f); err != nil || len(l) != want {
			t.Errorf("%+v: %d %v", f, len(l), err)
		}
	}
	if l, _ := s.Peers(ctx, "t1", PeerFilter{After: "old", Limit: 1, Kind: "phone", State: "waiting", InterfaceID: "i"}); len(l) != 1 {
		t.Error(l)
	}

	at := time.Now().UTC().Truncate(time.Microsecond)
	must(t, s.Heard(ctx, "t1", Peer{ID: "p", PublicKey: "other"}, at.Add(time.Hour))) // from before a new key
	must(t, s.Heard(ctx, "t1", p, at))
	must(t, s.Delivered(ctx, "t1", p, at))
	must(t, s.Delivered(ctx, "t1", p, at.Add(time.Hour)))
	version := p.Version
	p, _ = s.Peer(ctx, "t1", "p")
	if p.Version != version || p.DeliveredAt == nil || !p.DeliveredAt.Equal(at) {
		t.Error("only the first time counts, and the version stays:", p.Version, p.DeliveredAt)
	}
	if p.LastHandshake == nil || !p.LastHandshake.Equal(at) {
		t.Error(p.LastHandshake)
	}
	p.Name, p.State, p.ServiceIDs, p.NetworkIDs, p.OneWay, p.Enforce = "Phone 2", "active", nil, []string{"n"}, false, false
	must(t, s.UpdatePeer(ctx, "t1", p, &change))
	is(t, s.UpdatePeer(ctx, "t1", p, nil), ErrNotFound) // p is older now
	p, _ = s.Peer(ctx, "t1", "p")
	if p.Name != "Phone 2" || p.OneWay || p.Enforce || len(p.ServiceIDs) != 0 {
		t.Error(p)
	}
	if l, _ := s.Peers(ctx, "t1", PeerFilter{NeedsImport: true}); len(l) != 1 {
		t.Error("new version isn't noticed")
	}
	must(t, s.SetAddresses(ctx, "t1", p, []string{"10.0.0.8/32"}, change))
	old := p
	old.Version--
	is(t, s.ReplaceKey(ctx, "t1", old, "NEW", change), ErrNotFound)
	if v, _ := s.Secret(ctx, "t1", "p"); v != "SECRET" {
		t.Error("the secret of a key that wasn't stored:", v)
	}
	p.PublicKey, p.DeliveredAt = "P3", nil
	must(t, s.ReplaceKey(ctx, "t1", p, "NEW", change))
	p, _ = s.Peer(ctx, "t1", "p")
	if v, _ := s.Secret(ctx, "t1", "p"); v != "NEW" || p.PublicKey != "P3" || p.DeliveredAt != nil {
		t.Error(v, p.PublicKey, p.DeliveredAt)
	}
	must(t, s.ReplaceKey(ctx, "t1", p, "", change))
	_, err = s.Secret(ctx, "t1", "p")
	is(t, err, ErrNotFound)

	is(t, s.DeletePeer(ctx, "t2", "p", at, change), ErrNotFound)
	must(t, s.DeletePeer(ctx, "t1", "p", time.Now().Add(time.Hour), change))
	if u, _ := s.UsedAddresses(ctx, "t1", "i"); !slices.Contains(u, "10.0.0.8/32") {
		t.Errorf("the address is free again too early: %v", u)
	}
}

func TestSecretsAreCleanedUp(t *testing.T) {
	s, ctx := withDevices(t), t.Context()
	p := phone()
	p.ServiceIDs, p.SecretPlace, p.SecretPath = nil, "manager", "secret/p"
	must(t, s.CreatePeer(ctx, "t1", p, "", change))
	must(t, s.DeletePeer(ctx, "t1", "p", time.Now().Add(-time.Hour), change))
	if u, _ := s.UsedAddresses(ctx, "t1", "i"); slices.Contains(u, "10.0.0.3/32") {
		t.Error("the address is still blocked")
	}
	l, err := s.Cleanup(ctx, "t1")
	if err != nil || !slices.Equal(l, []string{"secret/p"}) {
		t.Fatal(l, err)
	}
	if o, _ := s.Cleanup(ctx, "t2"); len(o) != 0 {
		t.Error(o)
	}
	must(t, s.CleanedUp(ctx, "t1", "secret/p"))
	if l, _ = s.Cleanup(ctx, "t1"); len(l) != 0 {
		t.Error(l)
	}
}

func TestCatalog(t *testing.T) {
	s, ctx := withDevices(t), t.Context()
	must(t, s.PutNetwork(ctx, "t1", Network{ID: "m", HostID: "h", Name: "Office", Range: "10.5.0.0/16"}, true, change))
	is(t, s.PutNetwork(ctx, "t1", Network{ID: "m2", HostID: "h", Name: "x", Range: "10.5.0.0/16"}, true, change), ErrConflict)
	must(t, s.PutNetwork(ctx, "t1", Network{ID: "m", HostID: "h", Name: "Office", Range: "10.6.0.0/16"}, false, change))
	is(t, s.PutNetwork(ctx, "t1", Network{ID: "none", HostID: "h", Range: "10.7.0.0/16"}, false, change), ErrNotFound)
	if l, _ := s.Networks(ctx, "t1"); len(l) != 2 || l[0].Range != "10.6.0.0/16" {
		t.Error(l)
	}
	v := Service{ID: "s", HostID: "h", Name: "Wiki", Address: "10.0.0.9", Protocol: "tcp", Port: 443}
	must(t, s.PutService(ctx, "t1", v, true, change))
	v.Port = 444
	must(t, s.PutService(ctx, "t1", v, false, change))
	if l, _ := s.Services(ctx, "t1"); len(l) != 1 || l[0].Port != 444 {
		t.Error(l)
	}
	if l, _ := s.Services(ctx, "t2"); len(l) != 0 {
		t.Error(l)
	}
	must(t, s.CreatePeer(ctx, "t1", phone(), "", change))
	is(t, s.DeleteService(ctx, "t1", "s", change), ErrConflict)
	is(t, s.DeleteNetwork(ctx, "t1", "n", change), ErrConflict)
	must(t, s.DeleteNetwork(ctx, "t1", "m", change))
	is(t, s.DeleteService(ctx, "t2", "s", change), ErrNotFound)
}

func TestSettingsAndLog(t *testing.T) {
	s, ctx := withDevices(t), t.Context()
	if v, err := s.Setting(ctx, "t1", "x"); v != "" && err == nil {
		t.Error(v)
	}
	must(t, s.SetSetting(ctx, "t1", "x", "1", change))
	must(t, s.SetSetting(ctx, "t1", "x", "2", Change{ActorType: "user", ActorName: "A", Action: "last", RecordID: "r", Detail: map[string]any{"a": "b"}}))
	if v, _ := s.Setting(ctx, "t1", "x"); v != "2" {
		t.Error(v)
	}
	all, err := s.Changes(ctx, "t1", "", "", 100)
	must(t, err)
	if all[0].Action != "last" || all[0].Detail["a"] != "b" {
		t.Error(all[0])
	}
	if l, _ := s.Changes(ctx, "t1", "r", "", 100); len(l) != 1 {
		t.Error(l)
	}
	if l, _ := s.Changes(ctx, "t1", "", all[0].ID, 1); len(l) != 1 || l[0].ID != all[1].ID {
		t.Error(l)
	}
}

func TestUsers(t *testing.T) {
	s, ctx := withDevices(t), t.Context()
	soon := time.Now().Add(time.Hour)
	b := User{ID: "u2", Name: "Béla", Role: "member", State: "active"}
	must(t, s.CreateUser(ctx, "t1", b, "CODE", soon, change))
	b.ID = "u3"
	is(t, s.CreateUser(ctx, "t1", b, "C", soon, change), ErrConflict)
	if l, _ := s.Users(ctx, "t1", "u1", 10); len(l) != 1 || l[0].ID != "u2" {
		t.Error(l)
	}
	for _, c := range [][3]string{{"t1", "Béla", "WRONG"}, {"t1", "Anna", "CODE"}, {"t2", "Béla", "CODE"}} {
		_, err := s.UseStartCode(ctx, c[0], c[1], c[2], "H", "")
		is(t, err, ErrNotFound)
	}
	if id, err := s.UseStartCode(ctx, "t1", "bÉLA", "CODE", "H", ""); err != nil || id != "u2" {
		t.Error(id, err)
	}
	_, err := s.UseStartCode(ctx, "t1", "Béla", "CODE", "H", "")
	is(t, err, ErrNotFound) // only once
	must(t, s.NewStartCode(ctx, "t1", "u2", "OLD", time.Now().Add(-time.Second), change))
	_, err = s.UseStartCode(ctx, "t1", "Béla", "OLD", "H", "")
	is(t, err, ErrNotFound)
	is(t, s.NewStartCode(ctx, "t1", "none", "X", soon, change), ErrNotFound)

	is(t, s.UpdateUser(ctx, "t1", User{ID: "u1", Name: "Anna", Role: "member", State: "active"}, change), ErrConflict)
	is(t, s.UpdateUser(ctx, "t1", User{ID: "u1", Name: "Anna", Role: "admin", State: "locked"}, change), ErrConflict)
	is(t, s.DeleteUser(ctx, "t1", "u1", change), ErrConflict)
	b.ID, b.Role = "u2", "admin"
	must(t, s.UpdateUser(ctx, "t1", b, change))
	must(t, s.DeleteUser(ctx, "t1", "u1", change))
	is(t, s.DeleteUser(ctx, "t1", "none", change), ErrNotFound)
}
