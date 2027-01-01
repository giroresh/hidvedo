// SPDX-License-Identifier: MPL-2.0

package server

import (
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/pquerna/otp/totp"

	"hidvedo/internal/crypt"
	"hidvedo/internal/ids"
	"hidvedo/internal/password"
	"hidvedo/internal/store"
)

type userOut struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Mail     *string  `json:"mail"`
	Role     string   `json:"role"`
	State    string   `json:"state"`
	Language string   `json:"language"`
	Theme    string   `json:"theme"`
	Sources  []string `json:"sources"`
	AreaID   string   `json:"area_id"`
}

func showUser(u store.User) userOut {
	o := userOut{ID: u.ID, Name: u.Name, Role: u.Role, State: u.State, Language: u.Language, Theme: u.Theme, Sources: u.Sources, AreaID: u.Area}
	if u.Area == "" {
		o.AreaID = u.ID
	}
	if u.Mail != "" {
		o.Mail = &u.Mail
	}
	return o
}

func (s *Server) me(r *http.Request, q *request) (store.User, error) {
	return s.Store.User(r.Context(), s.Tenant.ID, q.session.UserID)
}

func (s *Server) getMe(w http.ResponseWriter, r *http.Request, q *request) error {
	u, err := s.me(r, q)
	if err != nil {
		return err
	}
	return reply(w, r, http.StatusOK, map[string]any{"user": showUser(u), "token_name": nil, "scopes": []string{}})
}

func (s *Server) updateMe(w http.ResponseWriter, r *http.Request, q *request) error {
	var in struct {
		Language string `json:"language"`
		Theme    string `json:"theme"`
	}
	if err := read(r, &in); err != nil {
		return err
	}
	switch {
	case in.Language == "" && in.Theme == "":
		return invalid("language", "required")
	case in.Language != "" && !slices.Contains(languages, in.Language):
		return invalid("language", "not_one_of")
	case in.Theme != "" && !slices.Contains([]string{"auto", "light", "dark"}, in.Theme):
		return invalid("theme", "not_one_of")
	}
	if err := s.Store.SetPreferences(r.Context(), s.Tenant.ID, q.session.UserID, in.Language, in.Theme); err != nil {
		return err
	}
	u, err := s.me(r, q)
	if err != nil {
		return err
	}
	return reply(w, r, http.StatusOK, showUser(u))
}

var languages = []string{"en", "de", "hu"}

type factorOut struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	Name string `json:"name"`
}

func (s *Server) listFactors(w http.ResponseWriter, r *http.Request, q *request) error {
	fs, err := s.Store.Factors(r.Context(), s.Tenant.ID, q.session.UserID)
	if err != nil {
		return err
	}
	out := []factorOut{}
	for _, f := range fs {
		if f.Confirmed {
			out = append(out, factorOut{f.ID, f.Type, f.Name})
		}
	}
	return reply(w, r, http.StatusOK, out)
}

// fresh makes sure that a forgotten open page isn't enough to change the login.
func (s *Server) fresh(q *request) error {
	if q.program {
		return needsPerson
	}
	if s.now().Sub(q.session.LoginAt) > freshFor {
		return problem{Status: http.StatusForbidden, Code: "login_again_needed"}
	}
	return nil
}

// enrolledMeanwhile: this login only knew the password, but the account has a
// second factor by now. It has to be shown, like at every other login.
var enrolledMeanwhile = problem{Status: http.StatusForbidden, Code: "login_again_needed"}

// changePassword is for people with a password here. All their other sessions end.
func (s *Server) changePassword(w http.ResponseWriter, r *http.Request, q *request) error {
	var in struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}
	if err := read(r, &in); err != nil {
		return err
	}
	u, err := s.me(r, q)
	if err != nil {
		return err
	}
	if !slices.Contains(u.Sources, "local") {
		return problem{Status: http.StatusConflict, Code: "password_elsewhere"}
	}
	if !password.Acceptable(in.New) {
		return badPassword("new_password", in.New)
	}
	key := "name:" + store.LoginName(u.Name)
	if err := s.attempt(q, key); err != nil {
		return err
	}
	_, old, err := s.Store.LocalUser(r.Context(), s.Tenant.ID, u.Name)
	if err != nil {
		return err
	}
	ok, err := password.Check(r.Context(), in.Current, old)
	if err != nil {
		return err
	}
	if !ok {
		return invalid("current_password", "password_wrong")
	}
	s.succeeded(q, key)
	hash, err := password.Hash(r.Context(), in.New)
	if err != nil {
		return err
	}
	if err := s.Store.SetPassword(r.Context(), s.Tenant.ID, u.ID, old, hash, q.token, by(u, q, "password.changed", u.ID)); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return problem{Status: http.StatusConflict, Code: "changed_meanwhile"}
		}
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) addFactor(w http.ResponseWriter, r *http.Request, q *request) error {
	var in struct {
		Type string `json:"type"`
		Name string `json:"name"`
	}
	if err := read(r, &in); err != nil {
		return err
	}
	if err := s.fresh(q); err != nil {
		return err
	}
	if in.Type == "webauthn" && s.webAuthn == nil {
		return invalid("type", "second_factor_type_unavailable")
	}
	if in.Type != "totp" && in.Type != "webauthn" {
		return invalid("type", "not_one_of")
	}
	if err := checkName("name", in.Name); err != nil {
		return err
	}
	u, err := s.me(r, q)
	if err != nil {
		return err
	}
	if q.session.Level == store.LevelEnrol {
		fs, err := s.Store.Factors(r.Context(), s.Tenant.ID, u.ID)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(fs, func(f store.Factor) bool { return f.Confirmed }) {
			return enrolledMeanwhile
		}
	}
	if in.Type == "webauthn" {
		return s.addKey(w, r, u, strings.TrimSpace(in.Name))
	}
	k, err := totp.Generate(totp.GenerateOpts{Issuer: "HidVedo", AccountName: u.Name, SecretSize: 20, Period: totpPeriod})
	if err != nil {
		return err
	}
	id := ids.New()
	box := crypt.Seal(s.TenantKey, s.factorPurpose(id), []byte(k.Secret()))
	if err := s.Store.AddFactor(r.Context(), s.Tenant.ID, store.Factor{ID: id, UserID: u.ID, Type: in.Type, Name: strings.TrimSpace(in.Name), Secret: base64.StdEncoding.EncodeToString(box)}); err != nil {
		return err
	}
	return reply(w, r, http.StatusCreated, map[string]string{"id": id, "totp_uri": k.URL()})
}

func (s *Server) addKey(w http.ResponseWriter, r *http.Request, u store.User, name string) error {
	fs, err := s.Store.Factors(r.Context(), s.Tenant.ID, u.ID)
	if err != nil {
		return err
	}
	id := ids.New()
	options, secret, err := s.startKey(u, fs, id)
	if err != nil {
		return err
	}
	if err := s.Store.AddFactor(r.Context(), s.Tenant.ID, store.Factor{ID: id, UserID: u.ID, Type: "webauthn", Name: name, Secret: secret}); err != nil {
		return err
	}
	return reply(w, r, http.StatusCreated, map[string]any{"id": id, "webauthn_options": options})
}

func (s *Server) confirmFactor(w http.ResponseWriter, r *http.Request, q *request) error {
	var in proof
	if err := read(r, &in); err != nil {
		return err
	}
	if err := s.fresh(q); err != nil {
		return err
	}
	u, err := s.me(r, q)
	if err != nil {
		return err
	}
	fs, err := s.Store.Factors(r.Context(), s.Tenant.ID, u.ID)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(fs, func(f store.Factor) bool { return f.ID == r.PathValue("factor_id") && !f.Confirmed })
	if i < 0 {
		return problem{Status: http.StatusNotFound, Code: "not_found"}
	}
	key := "factor:" + u.ID
	if err := s.attempt(q, key); err != nil {
		return err
	}
	step, ok, secret := int64(0), false, fs[i].Secret
	if fs[i].Type == "webauthn" {
		secret, ok, err = s.finishKey(u, fs[i], in.WebAuthn)
	} else {
		step, ok, err = s.checkTOTP(fs[i], in.TOTPCode)
	}
	if err != nil {
		return err
	}
	if !ok {
		return codeWrong
	}
	s.succeeded(q, key)
	first := ""
	if q.session.Level == store.LevelEnrol {
		first = q.token
	}
	err = s.Store.ConfirmFactor(r.Context(), s.Tenant.ID, u.ID, fs[i].ID, secret, step, first, by(u, q, "second_factor.added", fs[i].ID))
	if errors.Is(err, store.ErrConflict) {
		return enrolledMeanwhile
	}
	if errors.Is(err, store.ErrNotFound) {
		return problem{Status: http.StatusNotFound, Code: "not_found"}
	}
	if err != nil {
		return err
	}
	if q.session.Level == store.LevelEnrol {
		if err := s.upgrade(w, r, q, by(u, q, "login.ok", u.ID)); err != nil {
			return err
		}
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) deleteFactor(w http.ResponseWriter, r *http.Request, q *request) error {
	if err := s.fresh(q); err != nil {
		return err
	}
	u, err := s.me(r, q)
	if err != nil {
		return err
	}
	id := r.PathValue("factor_id")
	err = s.Store.DeleteFactor(r.Context(), s.Tenant.ID, u.ID, id, by(u, q, "second_factor.removed", id))
	switch {
	case errors.Is(err, store.ErrNotFound):
		return problem{Status: http.StatusNotFound, Code: "not_found"}
	case errors.Is(err, store.ErrConflict):
		return problem{Status: http.StatusConflict, Code: "last_second_factor"}
	case err != nil:
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
