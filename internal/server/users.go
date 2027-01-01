// SPDX-License-Identifier: MPL-2.0

package server

import (
	"context"
	"errors"
	"net/http"
	"net/mail"
	"slices"
	"strings"
	"time"

	"hidvedo/internal/ids"
	"hidvedo/internal/password"
	"hidvedo/internal/store"
)

const startCodeFor = 7 * 24 * time.Hour

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request, _ *request) error {
	n := pageSize(r)
	us, err := s.Store.Users(r.Context(), s.Tenant.ID, r.URL.Query().Get("cursor"), n+1)
	if err != nil {
		return err
	}
	var next *string
	if len(us) > n {
		us = us[:n]
		next = &us[n-1].ID
	}
	out := []userOut{}
	for _, u := range us {
		out = append(out, showUser(u))
	}
	return reply(w, r, http.StatusOK, map[string]any{"items": out, "next_cursor": next})
}

func (s *Server) getUser(w http.ResponseWriter, r *http.Request, _ *request) error {
	u, err := s.Store.User(r.Context(), s.Tenant.ID, r.PathValue("user_id"))
	if err != nil {
		return orNotFound(err)
	}
	return reply(w, r, http.StatusOK, showUser(u))
}

func checkRole(role string) error {
	if role != "admin" && role != "member" {
		return invalid("role", "not_one_of")
	}
	return nil
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request, q *request) error {
	var in struct {
		Name     string `json:"name"`
		Mail     string `json:"mail"`
		Role     string `json:"role"`
		Language string `json:"language"`
	}
	if err := read(r, &in); err != nil {
		return err
	}
	if err := s.confirmed(q); err != nil {
		return err
	}
	if err := errors.Join(checkName("name", in.Name), checkRole(in.Role)); err != nil {
		return err
	}
	if err := notAdmins(q, in.Role); err != nil {
		return err
	}
	if in.Mail != "" {
		if a, err := mail.ParseAddress(in.Mail); err != nil || a.Address != in.Mail {
			return invalid("mail", "mail_invalid")
		}
	}
	if in.Language == "" {
		in.Language = "en"
	}
	if !slices.Contains(languages, in.Language) {
		return invalid("language", "not_one_of")
	}
	u, code := store.User{ID: ids.New(), Name: strings.TrimSpace(in.Name), Mail: in.Mail, Role: in.Role, Language: in.Language}, ids.Code(4)
	c := by(q.user, q, "user.created", u.ID)
	c.Detail = map[string]any{"name": u.Name, "role": u.Role}
	if err := s.Store.CreateUser(r.Context(), s.Tenant.ID, u, code, s.now().Add(startCodeFor), c); err != nil {
		return changed(err)
	}
	u, err := s.Store.User(r.Context(), s.Tenant.ID, u.ID)
	if err != nil {
		return err
	}
	return reply(w, r, http.StatusCreated, map[string]any{"user": showUser(u), "start_code": code})
}

func (s *Server) newStartCode(w http.ResponseWriter, r *http.Request, q *request) error {
	if err := s.fresh(q); err != nil {
		return err
	}
	id, code := r.PathValue("user_id"), ids.Code(4)
	if err := s.Store.NewStartCode(r.Context(), s.Tenant.ID, id, code, s.now().Add(startCodeFor), by(q.user, q, "user.start_code", id)); err != nil {
		return orNotFound(err)
	}
	return reply(w, r, http.StatusCreated, map[string]any{"start_code": code})
}

// start is the first login of a person, or the one after a lost password.
func (s *Server) start(w http.ResponseWriter, r *http.Request, q *request) error {
	var in struct {
		Name     string `json:"name"`
		Code     string `json:"code"`
		Password string `json:"password"`
	}
	if err := read(r, &in); err != nil {
		return err
	}
	key := "name:" + store.LoginName(in.Name)
	if len(key) > 1000 {
		return problem{Status: http.StatusForbidden, Code: "start_code_wrong"}
	}
	if !password.Acceptable(in.Password) { // before the code, so nothing was guessed
		return badPassword("password", in.Password)
	}
	if err := s.attempt(q, key); err != nil {
		return err
	}
	hash, err := password.Hash(r.Context(), in.Password)
	if err != nil {
		return err
	}
	id, err := s.Store.UseStartCode(r.Context(), s.Tenant.ID, in.Name, strings.ToUpper(strings.TrimSpace(in.Code)), hash, q.addr)
	if errors.Is(err, store.ErrNotFound) {
		return problem{Status: http.StatusForbidden, Code: "start_code_wrong"}
	}
	if err != nil {
		return err
	}
	s.succeeded(q, key)
	return s.startSession(w, r, id, store.LevelEnrol, loginStep{MustEnrol: true}, "")
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request, q *request) error {
	var in struct {
		Name  *string `json:"name"`
		Role  *string `json:"role"`
		State *string `json:"state"`
		Area  *string `json:"area_id"`
	}
	if err := read(r, &in); err != nil {
		return err
	}
	if err := s.confirmed(q); err != nil {
		return err
	}
	ctx := r.Context()
	unlock := s.oneAtATime()
	defer unlock()
	u, err := s.Store.User(ctx, s.Tenant.ID, r.PathValue("user_id"))
	if err != nil {
		return orNotFound(err)
	}
	if err := notAdmins(q, u.Role); err != nil {
		return err
	}
	if in.Role != nil {
		if err := notAdmins(q, *in.Role); err != nil {
			return err
		}
	}
	if in.Name != nil {
		if err := checkName("name", *in.Name); err != nil {
			return err
		}
	}
	if in.Role != nil {
		if err := checkRole(*in.Role); err != nil {
			return err
		}
	}
	if in.State != nil && *in.State != "active" && *in.State != "locked" {
		return invalid("state", "not_one_of")
	}
	if in.Area != nil {
		if err := s.moveArea(ctx, u, *in.Area, by(q.user, q, "user.area", u.ID)); err != nil {
			return err
		}
		if u, err = s.Store.User(ctx, s.Tenant.ID, u.ID); err != nil {
			return err
		}
	}
	if in.Name != nil {
		u.Name = strings.TrimSpace(*in.Name)
	}
	if in.Role != nil {
		u.Role = *in.Role
	}
	locked := false
	if in.State != nil {
		locked = *in.State == "locked" && u.State != "locked"
		u.State = *in.State
	}
	c := by(q.user, q, "user.changed", u.ID)
	c.Detail = map[string]any{"name": u.Name, "role": u.Role, "state": u.State}
	if err := s.Store.UpdateUser(ctx, s.Tenant.ID, u, c); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return problem{Status: http.StatusConflict, Code: "last_admin"}
		}
		return orNotFound(err)
	}
	if locked {
		// The account is locked in any case. If the agent is missing, the answer
		// says that the devices are still connected.
		ps, err := s.Store.Peers(ctx, s.Tenant.ID, store.PeerFilter{OwnerID: u.ID})
		if err != nil {
			return err
		}
		var left []string
		var errs []error
		for _, p := range ps { // all of them, also if one fails; Tick tries again later
			if p.State == "paused" || p.State == "expired" {
				continue
			}
			i, err := s.Store.Interface(ctx, s.Tenant.ID, p.InterfaceID)
			if err == nil {
				err = s.stop(ctx, p, i, "paused", "admin", by(q.user, q, "peer.paused", p.ID))
			}
			if err != nil {
				left, errs = append(left, p.Name), append(errs, err)
			}
		}
		if len(left) > 0 {
			return errors.Join(append([]error{problem{Status: http.StatusConflict, Code: "locked_but_connected", Params: map[string]any{"peer_name": strings.Join(left, ", ")}}}, errs...)...)
		}
	}
	return reply(w, r, http.StatusOK, showUser(u))
}

// moveArea gives a person another area in the secret management tool and moves the
// profiles there. If that fails halfway, the next try goes on.
func (s *Server) moveArea(ctx context.Context, u store.User, area string, c store.Change) error {
	if area == u.ID {
		area = ""
	}
	if len(area) > 128 || area == "none" || strings.ContainsFunc(area, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._@-", r))
	}) || strings.Trim(area, ".") != area {
		return invalid("area_id", "invalid_characters")
	}
	if area != u.Area {
		c.Detail = map[string]any{"name": u.Name, "area": area}
		if err := s.Store.SetArea(ctx, s.Tenant.ID, u.ID, area, c); errors.Is(err, store.ErrConflict) {
			return invalid("area_id", "already_exists")
		} else if err != nil {
			return orNotFound(err)
		}
	}
	ps, err := s.Store.Peers(ctx, s.Tenant.ID, store.PeerFilter{OwnerID: u.ID})
	if err != nil {
		return err
	}
	var errs []error
	for _, p := range ps {
		if p.SecretPlace != "manager" {
			continue
		}
		i, err := s.Store.Interface(ctx, s.Tenant.ID, p.InterfaceID)
		if err == nil {
			err = s.saveWithProfile(ctx, p, i, true, "networks", nil)
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request, q *request) error {
	if err := s.confirmed(q); err != nil {
		return err
	}
	ctx, id, v := r.Context(), r.PathValue("user_id"), r.URL.Query()
	unlock := s.oneAtATime()
	defer unlock()
	u, err := s.Store.User(ctx, s.Tenant.ID, id)
	if err != nil {
		return orNotFound(err)
	}
	if err := notAdmins(q, u.Role); err != nil {
		return err
	}
	if u.ID == q.user.ID {
		return problem{Status: http.StatusConflict, Code: "not_yourself"}
	}
	to := ""
	switch v.Get("peers") {
	case "delete":
	case "transfer":
		if err := alsoNeeds(q, "profiles:read"); err != nil { // the new owner can open them
			return err
		}
		to = v.Get("transfer_to")
		if err := s.setOwner(ctx, &store.Peer{}, &ownerOut{"user", to}); err != nil {
			return err
		}
		if to == id {
			return invalid("transfer_to", "not_one_of")
		}
	default:
		return invalid("peers", "not_one_of")
	}
	ps, err := s.Store.Peers(ctx, s.Tenant.ID, store.PeerFilter{OwnerID: id})
	if err != nil {
		return err
	}
	for _, p := range ps {
		i, err := s.Store.Interface(ctx, s.Tenant.ID, p.InterfaceID)
		if err != nil {
			return err
		}
		if to == "" {
			err = s.removePeer(ctx, p, i, by(q.user, q, "peer.removed", p.ID))
		} else {
			p.OwnerID = to
			c := by(q.user, q, "peer.changed", p.ID)
			c.Detail = map[string]any{"name": p.Name, "owner": to}
			err = s.saveWithProfile(ctx, p, i, true, "networks", &c)
		}
		if err != nil {
			return err
		}
	}
	c := by(q.user, q, "user.removed", id)
	c.Detail = map[string]any{"name": u.Name}
	if err := s.Store.DeleteUser(ctx, s.Tenant.ID, id, c); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return problem{Status: http.StatusConflict, Code: "last_admin"}
		}
		return orNotFound(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
