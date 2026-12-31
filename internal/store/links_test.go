// SPDX-License-Identifier: MPL-2.0

package store

import (
	"errors"
	"testing"
	"time"
)

func TestLinksAndKeyCopy(t *testing.T) {
	s := withDevices(t)
	i := Interface{ID: "i"}
	ctx, c, now := t.Context(), Change{ActorType: "system", ActorName: "t", Action: "x"}, time.Now().UTC().Truncate(time.Microsecond)
	p := Peer{ID: "l1", InterfaceID: i.ID, Kind: "phone", Name: "x", PublicKey: "k1", KeyOrigin: "server", State: "active", CreatedAt: now}
	if err := s.CreatePeer(ctx, "t1", p, "", c); err != nil {
		t.Fatal(err)
	}
	add := func(id string) {
		if err := s.CreateLink(ctx, "t1", Link{ID: id, PeerID: "l1", TokenHash: "h" + id, CodeHash: "c", AttemptsLeft: 2, CreatedBy: "a", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}, c); err != nil {
			t.Fatal(err)
		}
	}
	state := func(id string) string { l, _ := s.Link(ctx, "t1", "h"+id); return l.State }
	add("1")
	add("2")
	if state("1") != "withdrawn" || state("2") != "open" {
		t.Error("two open links")
	}
	if n, err := s.WrongCode(ctx, "t1", "2", c); n != 1 || err != nil || state("2") != "open" {
		t.Error(n, err)
	}
	if n, err := s.WrongCode(ctx, "t1", "2", c); n != 0 || err != nil || state("2") != "blocked" {
		t.Error(n, err)
	}
	if _, err := s.WrongCode(ctx, "t1", "2", c); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	if err := s.UseLink(ctx, "t1", "2", now, c); !errors.Is(err, ErrNotFound) {
		t.Error("a blocked link was used", err)
	}
	add("3")
	if err := s.UseLink(ctx, "t1", "3", now, c); err != nil {
		t.Error(err)
	}
	if err := s.UseLink(ctx, "t1", "3", now, c); !errors.Is(err, ErrNotFound) {
		t.Error("used twice", err)
	}
	if l, _ := s.Link(ctx, "t1", "h3"); l.UsedAt == nil || !l.UsedAt.Equal(now) || !l.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Error(l)
	}
	add("4")
	p.Version = 1
	if err := s.UpdatePeer(ctx, "t1", p, nil); err != nil || state("4") != "open" {
		t.Error("a small change withdrew the link", err)
	}
	p.Version, p.PublicKey = 2, "k2"
	if err := s.UpdatePeer(ctx, "t1", p, nil); err != nil || state("4") != "withdrawn" {
		t.Error("the link would give out the new key", err)
	}
	if l, err := s.Links(ctx, "t1", "l1"); len(l) != 4 || l[0].ID != "4" || err != nil {
		t.Error(l, err)
	}
	if err := s.ForgetLinks(ctx, "t1", now.Add(2*time.Hour)); err != nil {
		t.Error(err)
	}
	if l, _ := s.Links(ctx, "t1", "l1"); len(l) != 0 {
		t.Error(l)
	}

	// Copy of the server key: what is replaced is deleted in the secret management tool.
	put := func(k *KeyCopy) {
		if err := s.SetKeyCopy(ctx, "t1", i.ID, k, c); err != nil {
			t.Fatal(err)
		}
	}
	left := func() int { l, _ := s.Cleanup(ctx, "t1"); return len(l) }
	put(&KeyCopy{PublicKey: "a", Place: "manager", Path: "p", CopiedAt: now})
	put(&KeyCopy{PublicKey: "b", Place: "manager", Path: "p", CopiedAt: now})
	if k, err := s.KeyCopy(ctx, "t1", i.ID); k.PublicKey != "b" || !k.CopiedAt.Equal(now) || err != nil || left() != 0 {
		t.Error(k, err)
	}
	put(&KeyCopy{PublicKey: "b", Place: "database", Value: "v", CopiedAt: now})
	if left() != 1 {
		t.Error("the entry in the manager is forgotten")
	}
	put(&KeyCopy{PublicKey: "b", Place: "manager", Path: "p", CopiedAt: now})
	if left() != 0 {
		t.Error("the entry in use would be deleted")
	}
	put(nil)
	if err := s.SetKeyCopy(ctx, "t1", i.ID, nil, c); !errors.Is(err, ErrNotFound) || left() != 1 {
		t.Error(err)
	}
}
