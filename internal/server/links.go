// SPDX-License-Identifier: MPL-2.0

package server

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"hidvedo/internal/ids"
	"hidvedo/internal/portal"
	"hidvedo/internal/store"
)

const (
	linkAttempts = 5
	linkShortest = 5 * time.Minute
	linkLongest  = 7 * 24 * time.Hour
	linkDefault  = 24 * time.Hour
	watchFor     = time.Hour // how long the page of a used link may ask whether it connects
	keepLinksFor = 30 * 24 * time.Hour
)

type linkOut struct {
	ID           string     `json:"id"`
	State        string     `json:"state"`
	CreatedAt    time.Time  `json:"created_at"`
	ExpiresAt    time.Time  `json:"expires_at"`
	UsedAt       *time.Time `json:"used_at"`
	AttemptsLeft int        `json:"attempts_left"`
}

func (s *Server) showLink(l store.Link) linkOut {
	return linkOut{l.ID, s.linkState(l), l.CreatedAt, l.ExpiresAt, l.UsedAt, l.AttemptsLeft}
}

func (s *Server) linkState(l store.Link) string {
	if l.State == "open" && !l.ExpiresAt.After(s.now()) {
		return "expired"
	}
	return l.State
}

func (s *Server) listLinks(w http.ResponseWriter, r *http.Request, q *request) error {
	p, _, err := s.peer(r, q)
	if err != nil {
		return err
	}
	ls, err := s.Store.Links(r.Context(), s.Tenant.ID, p.ID)
	if err != nil {
		return err
	}
	out := []linkOut{}
	for _, l := range ls {
		out = append(out, s.showLink(l))
	}
	return reply(w, r, http.StatusOK, out)
}

func (s *Server) createLink(w http.ResponseWriter, r *http.Request, q *request) error {
	var in struct {
		Seconds *int `json:"valid_for_seconds"`
	}
	if err := read(r, &in); err != nil {
		return err
	}
	valid := linkDefault
	if in.Seconds != nil {
		if *in.Seconds < int(linkShortest.Seconds()) || *in.Seconds > int(linkLongest.Seconds()) {
			return invalid("valid_for_seconds", "not_one_of")
		}
		valid = time.Duration(*in.Seconds) * time.Second
	}
	if err := alsoNeeds(q, "profiles:read"); err != nil {
		return err
	}
	// It gives away keys, so an open browser isn't enough.
	if err := s.confirmed(q); err != nil {
		return err
	}
	base := s.PortalURL
	if base == "" {
		base = s.PublicURL
	}
	if base == "" {
		return problem{Status: http.StatusConflict, Code: "public_url_missing"}
	}
	unlock := s.oneAtATime()
	defer unlock()
	p, _, err := s.peer(r, q)
	if err != nil {
		return err
	}
	switch {
	case p.ProfileVersion == 0:
		return problem{Status: http.StatusConflict, Code: "profile_unknown"}
	case p.SecretPlace == "":
		return notStored
	case p.State == "paused" || p.State == "expired":
		return problem{Status: http.StatusConflict, Code: "resume_first"}
	}
	token, code, now := ids.Token(), ids.Code(2), s.now()
	l := store.Link{ID: ids.New(), PeerID: p.ID, State: "open", CreatedBy: q.user.Name, TokenHash: ids.Hash(token), CodeHash: codeHash(token, code), AttemptsLeft: linkAttempts, CreatedAt: now.UTC(), ExpiresAt: now.Add(valid).UTC()}
	c := by(q.user, q, "link.created", p.ID)
	c.Detail = map[string]any{"name": p.Name, "expires_at": l.ExpiresAt}
	if err := s.Store.CreateLink(r.Context(), s.Tenant.ID, l, c); err != nil {
		return err
	}
	return reply(w, r, http.StatusCreated, map[string]any{"link": s.showLink(l), "url": strings.TrimSuffix(base, "/") + "/share#" + token, "code": code, "outside": s.PortalURL != ""})
}

// codeHash contains the token: with a copy of the database alone, nobody can try
// all codes.
func codeHash(token, code string) string {
	code = strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(code))
	return ids.Hash(token + "/" + code)
}

func (s *Server) withdrawLink(w http.ResponseWriter, r *http.Request, q *request) error {
	id := r.PathValue("link_id")
	c := by(q.user, q, "link.withdrawn", id)
	if err := s.Store.WithdrawLink(r.Context(), s.Tenant.ID, id, c); err != nil {
		return orNotFound(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// ---- what the other person can do. Everything here is public.

type linkKey struct {
	Token string `json:"token"`
	Code  string `json:"code"`
}

// linkOf finds the link and checks the code. A wrong one costs an attempt.
func (s *Server) linkOf(r *http.Request, q *request, in linkKey) (l store.Link, err error) {
	ctx := r.Context()
	l, err = s.Store.Link(ctx, s.Tenant.ID, ids.Hash(in.Token))
	if errors.Is(err, store.ErrNotFound) {
		return l, problem{Status: http.StatusNotFound, Code: "link_unknown"}
	}
	if err != nil {
		return l, err
	}
	if l.AttemptsLeft < 1 {
		return l, problem{Status: http.StatusGone, Code: "link_blocked"}
	}
	if subtle.ConstantTimeCompare([]byte(l.CodeHash), []byte(codeHash(in.Token, in.Code))) == 1 {
		return l, nil
	}
	if state := s.linkState(l); state != "open" { // no need to count any more
		return l, problem{Status: http.StatusGone, Code: "link_" + state}
	}
	c := store.Change{ActorType: "system", ActorName: "link", Address: q.addr, Action: "link.wrong_code", RecordID: l.PeerID}
	left, err := s.Store.WrongCode(ctx, s.Tenant.ID, l.ID, c)
	if errors.Is(err, store.ErrNotFound) || err == nil && left == 0 {
		return l, problem{Status: http.StatusGone, Code: "link_blocked"}
	}
	if err != nil {
		return l, err
	}
	return l, problem{Status: http.StatusUnprocessableEntity, Code: "link_code_wrong", Params: map[string]any{"left": left}}
}

func (s *Server) linkInfo(w http.ResponseWriter, r *http.Request, q *request) error {
	var in struct {
		Token string `json:"token"`
	}
	if err := read(r, &in); err != nil {
		return err
	}
	if err := s.attempt(q, ""); err != nil {
		return err
	}
	l, err := s.Store.Link(r.Context(), s.Tenant.ID, ids.Hash(in.Token))
	if errors.Is(err, store.ErrNotFound) {
		return problem{Status: http.StatusNotFound, Code: "link_unknown"}
	}
	if err != nil {
		return err
	}
	s.perAddr.Success(addrKey(q.addr))
	return reply(w, r, http.StatusOK, map[string]any{"state": s.linkState(l), "attempts_left": l.AttemptsLeft, "expires_at": l.ExpiresAt, "brand": s.brand.Load()})
}

func (s *Server) openLink(w http.ResponseWriter, r *http.Request, q *request) error {
	var in linkKey
	if err := read(r, &in); err != nil {
		return err
	}
	if err := s.attempt(q, ""); err != nil {
		return err
	}
	unlock := s.oneAtATime()
	defer unlock()
	l, err := s.linkOf(r, q, in)
	if err != nil {
		return err
	}
	if state := s.linkState(l); state != "open" {
		return problem{Status: http.StatusGone, Code: "link_" + state}
	}
	s.perAddr.Success(addrKey(q.addr))
	ctx := r.Context()
	p, err := s.Store.Peer(ctx, s.Tenant.ID, l.PeerID)
	if err != nil {
		return err
	}
	if p.State == "paused" || p.State == "expired" {
		return problem{Status: http.StatusConflict, Code: "link_device_off"}
	}
	i, err := s.Store.Interface(ctx, s.Tenant.ID, p.InterfaceID)
	if err != nil {
		return err
	}
	// First everything that can fail: a link must not be used up for nothing.
	k, err := s.stored(ctx, p)
	if err != nil {
		return err
	}
	pr, err := s.profileOf(ctx, p, i)
	if err != nil {
		return err
	}
	pr.PrivateKey, pr.PresharedKey = k.Private, k.Preshared
	out := map[string]any{"name": p.Name, "kind": p.Kind, "profile": pr.Text(), "qr": nil, "by": l.CreatedBy}
	if k.Private != "" {
		qr, err := pr.QR()
		if err != nil {
			return err
		}
		out["qr"] = string(qr)
	}
	now := s.now()
	c := store.Change{ActorType: "system", ActorName: "link", Address: q.addr, Action: "link.opened", RecordID: p.ID, Detail: map[string]any{"name": p.Name, "created_by": l.CreatedBy}}
	if err := s.Store.UseLink(ctx, s.Tenant.ID, l.ID, now, c); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return problem{Status: http.StatusGone, Code: "link_used"}
		}
		return err
	}
	if p.DeliveredAt == nil {
		if err := s.Store.Delivered(context.WithoutCancel(ctx), s.Tenant.ID, p, now); err != nil {
			return err
		}
	}
	return reply(w, r, http.StatusOK, out)
}

// linkConnection tells the person who used the link whether the device connects.
func (s *Server) linkConnection(w http.ResponseWriter, r *http.Request, q *request) error {
	var in linkKey
	if err := read(r, &in); err != nil {
		return err
	}
	if err := s.attempt(q, ""); err != nil {
		return err
	}
	l, err := s.linkOf(r, q, in)
	if err != nil {
		return err
	}
	s.perAddr.Success(addrKey(q.addr))
	if l.State != "used" || l.UsedAt == nil || s.now().Sub(*l.UsedAt) > watchFor {
		return problem{Status: http.StatusGone, Code: "link_" + s.linkState(l)}
	}
	p, err := s.Store.Peer(r.Context(), s.Tenant.ID, l.PeerID)
	if err != nil {
		return err
	}
	i, err := s.Store.Interface(r.Context(), s.Tenant.ID, p.InterfaceID)
	if err != nil {
		return err
	}
	st, err := s.live(r.Context(), i.HostID, false)
	if err != nil {
		return agentProblem(err)
	}
	ps := []store.Peer{p}
	if err := s.heard(r.Context(), i.HostID, st, ps); err != nil {
		return err
	}
	at := ps[0].LastHandshake
	return reply(w, r, http.StatusOK, map[string]any{"connected": at != nil && !at.Before(l.UsedAt.Truncate(time.Second))}) // WireGuard counts in seconds
}

// sharePaths are the only requests that the guest portal passes on.
var sharePaths = []string{"POST /share/info", "POST /share/open", "POST /share/connection"}

// PortalHandler answers the guest portal. It knows nothing but one-time links.
func (s *Server) PortalHandler() http.Handler {
	mux := http.NewServeMux()
	for _, rt := range s.routes() {
		if slices.Contains(sharePaths, rt.pattern) {
			mux.Handle(strings.Replace(rt.pattern, " ", " /api/v1", 1), s.wrap(rt))
		}
	}
	return s.common(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Only the portal can use this socket, so its word about the visitor counts.
		r.RemoteAddr = r.Header.Get(portal.VisitorHeader)
		mux.ServeHTTP(w, r)
	}))
}
