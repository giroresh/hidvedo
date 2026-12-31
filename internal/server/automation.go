// SPDX-License-Identifier: MPL-2.0

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"time"

	"hidvedo/internal/store"
	"hidvedo/internal/wgconf"
)

// byExternalID lets other programs use their own ID for a device.
func (s *Server) byExternalID(h handler) handler {
	return func(w http.ResponseWriter, r *http.Request, q *request) error {
		p, err := s.Store.PeerByExternalID(r.Context(), s.Tenant.ID, r.PathValue("external_id"))
		if err != nil {
			return orNotFound(err)
		}
		r.SetPathValue("peer_id", p.ID)
		return h(w, r, q)
	}
}

// putPeer creates a device or brings it to the described state. Doing it twice
// changes nothing the second time.
func (s *Server) putPeer(w http.ResponseWriter, r *http.Request, q *request) error {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return problem{Status: http.StatusBadRequest, Code: "invalid_json"}
	}
	again := func(b []byte) { r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b)) }
	again(raw)
	var in struct {
		ExternalID  string     `json:"external_id"`
		InterfaceID string     `json:"interface_id"`
		Kind        string     `json:"kind"`
		Name        string     `json:"name"`
		Owner       *ownerOut  `json:"owner"`
		Access      accessIO   `json:"access"`
		Key         keyInput   `json:"key"`
		Addresses   []string   `json:"addresses"`
		Behind      []string   `json:"routed_networks,omitempty"`
		OneWay      bool       `json:"one_way,omitempty"`
		Enforce     bool       `json:"enforce,omitempty"`
		Preshared   *bool      `json:"use_preshared_key"`
		Keepalive   *int       `json:"persistent_keepalive"`
		ExpiresAt   *time.Time `json:"expires_at"`
	}
	if err := read(r, &in); err != nil {
		return err
	}
	id := r.PathValue("external_id")
	if in.ExternalID != "" && in.ExternalID != id || !validExternalID(id) {
		return invalid("external_id", "not_one_of")
	}
	old, err := s.Store.PeerByExternalID(r.Context(), s.Tenant.ID, id)
	if errors.Is(err, store.ErrNotFound) {
		in.ExternalID = id
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		again(b)
		return s.createPeer(w, r, q)
	}
	if err != nil {
		return err
	}

	ctx := r.Context()
	unlock := s.oneAtATime()
	defer unlock()
	if old, err = s.Store.Peer(ctx, s.Tenant.ID, old.ID); err != nil { // as it is now, with the lock
		return orNotFound(err)
	}
	i, err := s.Store.Interface(ctx, s.Tenant.ID, old.InterfaceID)
	if err != nil {
		return err
	}
	switch {
	case in.InterfaceID != i.ID:
		return invalid("interface_id", "cannot_change")
	case in.Kind != old.Kind:
		return invalid("kind", "cannot_change")
	case in.Addresses != nil && !sameSet(normal(in.Addresses), own(old)):
		return invalid("addresses", "cannot_change")
	case !sameSet(normal(in.Behind), behind(old)):
		return invalid("routed_networks", "cannot_change")
	}
	if err := checkName("name", in.Name); err != nil {
		return err
	}
	want := old
	if err := s.setOwner(ctx, &want, in.Owner); err != nil {
		return err
	}
	if err := s.setAccess(ctx, &want, in.Access); err != nil {
		return err
	}
	x := peerPatch{}
	different := false
	if name := wgconf.CleanName(in.Name); name != old.Name {
		x.Name, different = &name, true
	}
	if want.OwnerID != old.OwnerID || want.GroupID != old.GroupID {
		x.Owner, different = in.Owner, true
	}
	if want.AccessMode != old.AccessMode || !sameSet(want.NetworkIDs, old.NetworkIDs) || !sameSet(want.ServiceIDs, old.ServiceIDs) {
		x.Access, different = &in.Access, true
	}
	if k := keepalive; in.Keepalive == nil {
		in.Keepalive = &k
	}
	if in.OneWay != old.OneWay {
		x.OneWay, different = &in.OneWay, true
	}
	if (in.Enforce && !always(old.Kind)) != old.Enforce {
		x.Enforce, different = &in.Enforce, true
	}
	if *in.Keepalive != old.Keepalive {
		x.Keepalive, different = in.Keepalive, true
	}
	if (in.ExpiresAt == nil) != (old.ExpiresAt == nil) || in.ExpiresAt != nil && !in.ExpiresAt.Truncate(time.Microsecond).Equal(*old.ExpiresAt) {
		if x.ExpiresAt, err = json.Marshal(in.ExpiresAt); err != nil {
			return err
		}
		different = true
	}
	// Only a key that the device made can differ: nobody sends the others.
	key := in.Key.PublicKey != "" && in.Key.PublicKey != old.PublicKey
	out := map[string]any{"changed": different || key, "peer": s.showPeer(old)}
	if r.URL.Query().Get("dry_run") == "true" || !different && !key {
		return reply(w, r, http.StatusOK, out)
	}
	if different {
		if err := s.changePeer(ctx, q, old, i, x); err != nil {
			return err
		}
	}
	p, err := s.Store.Peer(ctx, s.Tenant.ID, old.ID)
	if err != nil {
		return err
	}
	if key {
		once := ""
		if p, once, err = s.renewKey(ctx, q, p, i, newKey{keyInput: in.Key}); err != nil {
			return err
		}
		if once != "" {
			out["profile_once"] = once
		}
	}
	out["peer"] = s.showPeer(p)
	w.Header().Set("ETag", etag(p))
	return reply(w, r, http.StatusOK, out)
}

// normal writes addresses as we keep them: 10.0.0.5 becomes 10.0.0.5/32.
func normal(in []string) (out []string) {
	for _, a := range in {
		if n, ok := wgconf.NormalizeRange(a); ok {
			a = n
		}
		out = append(out, a)
	}
	return out
}

// sameSet compares lists without order.
func sameSet(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}
