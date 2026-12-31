// SPDX-License-Identifier: MPL-2.0

package store

import (
	"errors"
	"slices"
	"testing"
	"time"
)

func TestGroups(t *testing.T) {
	s := full(t)
	ctx := t.Context()
	must(t, s.CreateUser(ctx, "t1", User{ID: "u2", Name: "Béla", Role: "member", Language: "hu"}, "C", time.Now(), change))
	must(t, s.PutGroup(ctx, "t1", Group{ID: "g", Name: "Ops", Members: []string{"u2", "u1"}}, true, change))
	for name, g := range map[string]Group{"name twice": {ID: "x", Name: "Ops"}, "unknown member": {ID: "x", Name: "X", Members: []string{"nobody"}}} {
		if err := s.PutGroup(ctx, "t1", g, true, change); !errors.Is(err, ErrConflict) {
			t.Error(name, err)
		}
	}
	if err := s.PutGroup(ctx, "t1", Group{ID: "nothing", Name: "N"}, false, change); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	g, err := s.Group(ctx, "t1", "g")
	if err != nil || !slices.Equal(g.Members, []string{"u1", "u2"}) {
		t.Error(g, err)
	}
	if _, err := s.Group(ctx, "t2", "g"); !errors.Is(err, ErrNotFound) {
		t.Error("visible for another tenant", err)
	}

	// The device moves from the person to the group.
	p, err := s.Peer(ctx, "t1", "p")
	must(t, err)
	p.OwnerID, p.GroupID = "", "g"
	must(t, s.UpdatePeer(ctx, "t1", p, &change))
	if p, _ = s.Peer(ctx, "t1", "p"); p.GroupID != "g" || p.OwnerID != "" {
		t.Error(p)
	}
	sees := func(user string) int {
		ps, err := s.Peers(ctx, "t1", PeerFilter{VisibleTo: user})
		must(t, err)
		return len(ps)
	}
	if sees("u2") != 1 || sees("nobody") != 0 {
		t.Error("members see the wrong devices")
	}
	if ps, err := s.Peers(ctx, "t1", PeerFilter{GroupID: "g"}); len(ps) != 1 || err != nil {
		t.Error(ps, err)
	}
	if ps, err := s.Peers(ctx, "t1", PeerFilter{OwnerID: "u2"}); len(ps) != 0 || err != nil {
		t.Error("a device of a group isn't one of the person", ps, err)
	}
	if err := s.DeleteGroup(ctx, "t1", "g", change); !errors.Is(err, ErrConflict) {
		t.Error("a group with devices was removed", err)
	}
	must(t, s.PutGroup(ctx, "t1", Group{ID: "g", Name: "Ops", Members: []string{"u1"}}, false, change))
	if sees("u2") != 0 || sees("u1") != 1 {
		t.Error("left the group but still sees its devices")
	}

	// Linked to the login service.
	must(t, s.PutGroup(ctx, "t1", Group{ID: "e", Name: "Team", ExternalName: "team"}, true, change))
	for _, c := range []struct {
		groups []string
		in     bool
	}{{[]string{"team", "x"}, true}, {[]string{"team"}, true}, {nil, false}} {
		must(t, s.SyncGroups(ctx, "t1", "u2", c.groups, change))
		if yes, err := s.InGroup(ctx, "t1", "e", "u2"); yes != c.in || err != nil {
			t.Error(c, yes, err)
		}
	}
	if yes, _ := s.InGroup(ctx, "t1", "g", "u1"); !yes {
		t.Error("another group changed")
	}
	if gs, err := s.Groups(ctx, "t1"); len(gs) != 2 || err != nil {
		t.Error(gs, err)
	}
	must(t, s.DeleteGroup(ctx, "t1", "e", change))
}

func TestArea(t *testing.T) {
	s, tn := withAdmin(t)
	ctx := t.Context()
	must(t, s.CreateUser(ctx, tn, User{ID: "u2", Name: "B", Role: "member", Language: "en"}, "C", time.Now(), change))
	must(t, s.SetArea(ctx, tn, "u1", "anna", change))
	if u, err := s.User(ctx, tn, "u1"); u.Area != "anna" || err != nil {
		t.Error(u, err)
	}
	for _, taken := range []string{"anna", "u1"} {
		if err := s.SetArea(ctx, tn, "u2", taken, change); !errors.Is(err, ErrConflict) {
			t.Error(taken, err)
		}
	}
	must(t, s.SetArea(ctx, tn, "u1", "", change))
	must(t, s.SetArea(ctx, tn, "u2", "", change))
	if err := s.SetArea(ctx, tn, "nobody", "x", change); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
}
