// SPDX-License-Identifier: MPL-2.0

package server

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"hidvedo/internal/crypt"
	"hidvedo/internal/ids"
	"hidvedo/internal/password"
	"hidvedo/internal/store"
)

type loginStep struct {
	Complete     bool     `json:"complete"`
	SecondFactor []string `json:"second_factor,omitempty"`
	MustEnrol    bool     `json:"must_enrol,omitempty"`
	WebAuthn     any      `json:"webauthn_options,omitempty"`
}

// attempt stops people who try too often. Without a name, only the address counts.
// Who has to wait isn't counted further: otherwise one visitor could lock the
// account of somebody else.
func (s *Server) attempt(q *request, name string) error {
	wait := s.perAddr.Begin(addrKey(q.addr))
	if name != "" && wait == 0 {
		if wait = s.perName.Begin(nameAt(q, name)); wait == 0 {
			wait = s.perNameAll.Begin(name)
		}
	}
	if wait > 0 {
		return problem{Status: http.StatusTooManyRequests, Code: "too_many_attempts", Params: map[string]any{"seconds": int(wait/time.Second) + 1}}
	}
	return nil
}

func (s *Server) succeeded(q *request, name string) {
	s.perAddr.Success(addrKey(q.addr))
	s.forgetName(q, name)
}

func (s *Server) forgetName(q *request, name string) {
	s.perName.Success(nameAt(q, name))
	s.perNameAll.Success(name)
}

func nameAt(q *request, name string) string { return addrKey(q.addr) + " " + name }

func by(u store.User, q *request, action, record string) store.Change {
	who := "user"
	if q.program {
		who = "token"
	}
	return store.Change{ActorType: who, ActorName: u.Name, Address: q.addr, Action: action, RecordID: record}
}

func (s *Server) getSetup(w http.ResponseWriter, r *http.Request, _ *request) error {
	yes, err := s.Store.HasUsers(r.Context(), s.Tenant.ID)
	if err != nil {
		return err
	}
	out := map[string]any{"finished": yes}
	// What is open is only told to an admin.
	if c, err := r.Cookie(cookieName); err == nil && yes {
		q := &request{token: c.Value}
		if s.admit(r, q, adminOnly) == nil {
			steps := []string{}
			if !s.secrets.Load().chosen {
				steps = append(steps, "secret_store")
			}
			if !s.anyLive(r.Context()) {
				steps = append(steps, "agent")
			}
			if is, err := s.Store.Interfaces(r.Context(), s.Tenant.ID); err == nil && len(is) == 0 {
				steps = append(steps, "interface")
			}
			out["open_steps"] = steps
		}
	}
	return reply(w, r, http.StatusOK, out)
}

// badPassword says what is wrong with a new password. It only looks at what was
// typed, so it tells nothing about an existing one.
func badPassword(field, pw string) problem {
	if len(pw) > password.MaxLength {
		return invalid(field, "too_long")
	}
	return invalid(field, "too_short")
}

func checkName(field, name string) error {
	switch n := utf8.RuneCountInString(strings.TrimSpace(name)); {
	case n == 0 || !utf8.ValidString(name):
		return invalid(field, "required")
	case n > 100:
		return invalid(field, "too_long")
	}
	return nil
}

func (s *Server) createFirstAdmin(w http.ResponseWriter, r *http.Request, q *request) error {
	var in struct {
		SetupCode string `json:"setup_code"`
		Name      string `json:"name"`
		Password  string `json:"password"`
	}
	if err := read(r, &in); err != nil {
		return err
	}
	s.setupLock <- struct{}{} // one at a time, the code works only once
	defer func() { <-s.setupLock }()
	if s.SetupCode == "" {
		return problem{Status: http.StatusConflict, Code: "already_set_up"}
	}
	if err := s.attempt(q, "setup"); err != nil {
		return err
	}
	code := strings.ToUpper(strings.TrimSpace(in.SetupCode))
	if subtle.ConstantTimeCompare([]byte(code), []byte(s.SetupCode)) != 1 {
		return problem{Status: http.StatusForbidden, Code: "setup_code_wrong"}
	}
	s.succeeded(q, "setup")
	if err := checkName("name", in.Name); err != nil {
		return err
	}
	if !password.Acceptable(in.Password) {
		return badPassword("password", in.Password)
	}
	hash, err := password.Hash(r.Context(), in.Password)
	if err != nil {
		return err
	}
	u := store.User{ID: ids.New(), Name: strings.TrimSpace(in.Name)}
	err = s.Store.CreateFirstAdmin(r.Context(), s.Tenant.ID, u, hash, by(u, q, "setup.admin_created", u.ID))
	if errors.Is(err, store.ErrConflict) {
		return problem{Status: http.StatusConflict, Code: "already_set_up"}
	}
	if err != nil {
		return err
	}
	s.SetupCode = ""
	if s.SetupDone != nil {
		s.SetupDone()
	}
	return s.startSession(w, r, u.ID, store.LevelEnrol, loginStep{MustEnrol: true}, "")
}

func (s *Server) loginMethods(w http.ResponseWriter, r *http.Request, _ *request) error {
	services := []map[string]string{}
	if l := s.service.Load(); l != nil {
		services = append(services, map[string]string{"id": oidcID, "name": l.Name})
	}
	return reply(w, r, http.StatusOK, map[string]any{"local": true, "oidc": services, "webauthn": s.webAuthn != nil})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request, q *request) error {
	var in struct {
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if err := read(r, &in); err != nil {
		return err
	}
	ctx, key := r.Context(), "name:"+store.LoginName(in.Name)
	if len(key) > 1000 {
		return problem{Status: http.StatusUnauthorized, Code: "login_failed"}
	}
	if err := s.attempt(q, key); err != nil {
		return err
	}
	id, hash, err := s.Store.LocalUser(ctx, s.Tenant.ID, in.Name)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	ok, ldap := false, s.ldap.Load()
	if id == "" && ldap != nil {
		// A local account always wins: nobody in LDAP can take its name.
		if id, err = s.ldapLogin(ctx, q, ldap, in.Name, in.Password); err != nil {
			return err
		}
		ok = id != ""
	} else if ok, err = password.Check(ctx, in.Password, hash); err != nil { // also for unknown names, so that the time doesn't tell them apart
		return err
	}
	if !ok {
		who := store.Change{ActorType: "system", ActorName: "login", Address: q.addr, Action: "login.failed", RecordID: id}
		if err := s.Store.Log(ctx, s.Tenant.ID, who); err != nil {
			return err
		}
		return problem{Status: http.StatusUnauthorized, Code: "login_failed"}
	}
	u, err := s.Store.User(ctx, s.Tenant.ID, id)
	if err != nil {
		return err
	}
	fs, err := s.Store.Factors(ctx, s.Tenant.ID, id)
	if err != nil {
		return err
	}
	step, level := loginStep{Complete: true}, store.LevelFull
	challenge := ""
	for _, f := range fs {
		if f.Confirmed {
			step.Complete, level = false, store.LevelSecondFactor
			if !slices.Contains(step.SecondFactor, f.Type) {
				step.SecondFactor = append(step.SecondFactor, f.Type)
			}
		}
	}
	if level == store.LevelSecondFactor {
		if step.WebAuthn, challenge, err = s.askForKey(u, fs); err != nil {
			return err
		}
	}
	if level == store.LevelFull {
		// Also for members: their account opens profiles. Without this, the strong
		// key of WireGuard would only be worth as much as a password.
		step, level = loginStep{MustEnrol: true}, store.LevelEnrol
	}
	if level != store.LevelSecondFactor || !slices.Contains(u.Sources, "local") {
		// The names in LDAP aren't known here later. With a second factor, the failures are only forgotten after it.
		s.succeeded(q, key)
	}
	return s.startSession(w, r, id, level, step, challenge)
}

func (s *Server) newSession(user, level string) (string, store.Session) {
	now, d := s.now(), fullFor
	if level != store.LevelFull {
		d = halfFor
	}
	return ids.Token(), store.Session{TenantID: s.Tenant.ID, UserID: user, Level: level, LoginAt: now, LastSeenAt: now, ExpireAt: now.Add(d)}
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, user, level string, step loginStep, challenge string) error {
	token, n := s.newSession(user, level)
	n.Challenge = challenge
	if err := s.Store.CreateSession(r.Context(), token, n); err != nil {
		return err
	}
	s.setCookie(w, token, n.ExpireAt)
	return reply(w, r, http.StatusOK, step)
}

// upgrade replaces a half session by a full one with a new token.
func (s *Server) upgrade(w http.ResponseWriter, r *http.Request, q *request, c store.Change) error {
	token, n := s.newSession(q.session.UserID, store.LevelFull)
	if err := s.Store.ReplaceSession(r.Context(), q.token, token, n, c); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return notLoggedIn
		}
		return err
	}
	s.setCookie(w, token, n.ExpireAt)
	return nil
}

type proof struct {
	TOTPCode string          `json:"totp_code"`
	WebAuthn json.RawMessage `json:"webauthn_response"`
}

var codeWrong = problem{Status: http.StatusUnprocessableEntity, Code: "code_wrong"}

func (s *Server) loginSecondFactor(w http.ResponseWriter, r *http.Request, q *request) error {
	var in proof
	if err := read(r, &in); err != nil {
		return err
	}
	key := "factor:" + q.session.UserID
	if err := s.attempt(q, key); err != nil {
		return err
	}
	u, err := s.Store.User(r.Context(), s.Tenant.ID, q.session.UserID)
	if err != nil {
		return err
	}
	fs, err := s.Store.Factors(r.Context(), s.Tenant.ID, u.ID)
	if err != nil {
		return err
	}
	done := func() error {
		s.succeeded(q, key)
		if slices.Contains(u.Sources, "local") { // others could have the name of somebody else
			s.forgetName(q, "name:"+store.LoginName(u.Name))
		}
		if err := s.upgrade(w, r, q, by(u, q, "login.ok", u.ID)); err != nil {
			return err
		}
		return reply(w, r, http.StatusOK, loginStep{Complete: true})
	}
	if len(in.WebAuthn) > 0 {
		// One question allows one answer, also a wrong one.
		challenge, err := s.Store.TakeChallenge(r.Context(), q.token)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		id, secret, ok, err := s.checkKey(u, fs, challenge, in.WebAuthn)
		if err != nil {
			return err
		}
		if ok {
			if err := s.Store.UpdateFactor(r.Context(), s.Tenant.ID, id, secret); err != nil {
				return err
			}
			return done()
		}
	}
	for _, f := range fs {
		if !f.Confirmed || f.Type != "totp" {
			continue
		}
		step, ok, err := s.checkTOTP(f, in.TOTPCode)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		err = s.Store.UseStep(r.Context(), s.Tenant.ID, f.ID, step)
		if errors.Is(err, store.ErrNotFound) {
			continue // used before
		}
		if err != nil {
			return err
		}
		return done()
	}
	if err := s.Store.Log(r.Context(), s.Tenant.ID, by(u, q, "login.second_factor_failed", u.ID)); err != nil {
		return err
	}
	return codeWrong
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, q *request) error {
	if err := s.Store.DeleteSession(r.Context(), q.token); err != nil {
		return err
	}
	s.clearCookie(w)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

const totpPeriod = 30

func (s *Server) factorPurpose(id string) string { return s.Tenant.ID + "/second_factor/" + id }

// checkTOTP returns the time step of a right code. One step before and after
// are fine, because clocks differ.
func (s *Server) checkTOTP(f store.Factor, code string) (int64, bool, error) {
	if len(code) != 6 {
		return 0, false, nil
	}
	box, err := base64.StdEncoding.DecodeString(f.Secret)
	if err != nil {
		return 0, false, err
	}
	secret, err := crypt.Open(s.TenantKey, s.factorPurpose(f.ID), box)
	if err != nil {
		return 0, false, err
	}
	now := s.now().Unix() / totpPeriod
	for _, step := range []int64{now, now - 1, now + 1} {
		want, err := totp.GenerateCodeCustom(string(secret), time.Unix(step*totpPeriod, 0), totp.ValidateOpts{Period: totpPeriod, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
		if err != nil {
			return 0, false, err
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return step, true, nil
		}
	}
	return 0, false, nil
}
