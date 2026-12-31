// SPDX-License-Identifier: MPL-2.0

package store

import (
	"testing"
	"time"
)

func TestTokens(t *testing.T) {
	s, ctx := withDevices(t), t.Context()
	now := time.Now().UTC().Truncate(time.Microsecond)
	x := Token{ID: "k", Name: "Ansible", CreatedBy: "Anna", Scopes: []string{"peers:read"}, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	must(t, s.CreateToken(ctx, "t1", x, "hv_secret", change))
	x.ID = "k2"
	is(t, s.CreateToken(ctx, "t1", x, "hv_secret", change), ErrConflict)
	_, err := s.TokenByValue(ctx, "t2", "hv_secret")
	is(t, err, ErrNotFound) // another tenant
	_, err = s.TokenByValue(ctx, "t1", "k")
	is(t, err, ErrNotFound)
	must(t, s.UsedToken(ctx, "t1", "k", now))
	got, err := s.TokenByValue(ctx, "t1", "hv_secret")
	if err != nil || got.Name != "Ansible" || got.Scopes[0] != "peers:read" || !got.ExpiresAt.Equal(now.Add(time.Hour)) || got.LastUsedAt == nil {
		t.Error(got, err)
	}
	is(t, s.DeleteToken(ctx, "t2", "k", change), ErrNotFound)
	must(t, s.DeleteToken(ctx, "t1", "k", change))
	if l, err := s.Tokens(ctx, "t1"); err != nil || len(l) != 0 {
		t.Error(l, err)
	}
	p := phone()
	p.ExternalID, p.ServiceIDs = "mine", nil
	must(t, s.CreatePeer(ctx, "t1", p, "", change))
	if g, err := s.PeerByExternalID(ctx, "t1", "mine"); err != nil || g.ID != "p" {
		t.Error(g, err)
	}
	_, err = s.PeerByExternalID(ctx, "t2", "mine")
	is(t, err, ErrNotFound)
}
