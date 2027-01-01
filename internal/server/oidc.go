// SPDX-License-Identifier: MPL-2.0

package server

import (
	"context"
	"crypto/subtle"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"hidvedo/internal/ids"
	"hidvedo/internal/store"
)

// OIDC describes the login service.
type OIDC struct {
	Name, Issuer, ClientID, ClientSecret string
	GroupsClaim                          string // where the groups are, usually "groups"
	AdminGroup                           string // members of it are admins. Empty: roles are set here
	UserGroup                            string // only its members and admins may log in. Empty: everyone
}

const (
	oidcID     = "main" // one login service for now
	oidcCookie = "hidvedo_oidc"
	oidcFor    = 10 * time.Minute
)

type loginService struct {
	OIDC
	lock     sync.Mutex
	provider *oidc.Provider
	client   *http.Client
}

// get asks the service for its addresses, once it is needed. The server also
// starts if the service is down.
func (l *loginService) get(ctx context.Context) (*oidc.Provider, error) {
	l.lock.Lock()
	defer l.lock.Unlock()
	if l.provider == nil {
		// Not the context of the visitor: the library keeps it for later requests.
		p, err := oidc.NewProvider(oidc.ClientContext(context.WithoutCancel(ctx), l.client), l.Issuer)
		if err != nil {
			return nil, err
		}
		l.provider = p
	}
	return l.provider, nil
}

var errSecretRefused = errors.New("the login service doesn't accept this client ID with this secret")

// trySecret asks for a token with a code that can't exist. A service looks at the
// secret first, so any answer except a refusal of the client means that it is right.
// Each way to send the secret is asked on its own: a service may take only one, and
// the library would only tell the answer to the last.
func (s *Server) trySecret(ctx context.Context, l *loginService, p *oidc.Provider) error {
	ctx = oidc.ClientContext(ctx, l.client)
	for _, style := range []oauth2.AuthStyle{oauth2.AuthStyleInHeader, oauth2.AuthStyleInParams} {
		c := s.oauth(l, p)
		c.Endpoint.AuthStyle = style
		_, err := c.Exchange(ctx, "check-of-the-client-secret", oauth2.VerifierOption(oauth2.GenerateVerifier()))
		var re *oauth2.RetrieveError
		if err != nil && !errors.As(err, &re) {
			return err // no answer
		}
		refused := re != nil && (re.Response.StatusCode == http.StatusUnauthorized || re.ErrorCode == "invalid_client" || re.ErrorCode == "unauthorized_client")
		if !refused {
			return nil
		}
	}
	return errSecretRefused
}

func (s *Server) oauth(l *loginService, p *oidc.Provider) *oauth2.Config {
	c := &oauth2.Config{ClientID: l.ClientID, ClientSecret: l.ClientSecret, Endpoint: p.Endpoint(), RedirectURL: s.callbackURL(),
		Scopes: []string{oidc.ScopeOpenID, "profile", "email"}}
	// Some services, such as Authelia, only tell the groups if asked for them. Others
	// refuse a scope they don't know.
	var knows struct {
		Scopes []string `json:"scopes_supported"`
	}
	if p.Claims(&knows) == nil && slices.Contains(knows.Scopes, "groups") {
		c.Scopes = append(c.Scopes, "groups")
	}
	return c
}

type oidcState struct {
	State, Nonce, Verifier string
	Until                  time.Time
}

func (s *Server) setOIDCCookie(w http.ResponseWriter, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Value: value, Path: "/api/v1/auth/oidc/", MaxAge: age, HttpOnly: true, Secure: s.secure(), SameSite: http.SameSiteLaxMode})
}

// back returns to the page. Browsers come here by a link, so an answer in JSON
// would help nobody.
func (s *Server) back(w http.ResponseWriter, r *http.Request, code string) error {
	to := "/"
	if code != "" {
		to = "/?login_error=" + url.QueryEscape(code)
	}
	http.Redirect(w, r, to, http.StatusFound)
	return nil
}

func (s *Server) oidcStart(w http.ResponseWriter, r *http.Request, _ *request) error {
	l := s.service.Load()
	if l == nil || r.PathValue("provider") != oidcID {
		return problem{Status: http.StatusNotFound, Code: "not_found"}
	}
	p, err := l.get(r.Context())
	if err != nil {
		slog.Error("the login service doesn't answer", "error", err)
		return s.back(w, r, "login_service_unavailable")
	}
	st := oidcState{State: ids.Token(), Nonce: ids.Token(), Verifier: oauth2.GenerateVerifier(), Until: s.now().Add(oidcFor)}
	box, err := s.sealJSON("oidc", st)
	if err != nil {
		return err
	}
	s.setOIDCCookie(w, box, int(oidcFor/time.Second))
	// With max_age, the service must tell when the person really logged in there.
	opts := []oauth2.AuthCodeOption{oidc.Nonce(st.Nonce), oauth2.S256ChallengeOption(st.Verifier), oauth2.SetAuthURLParam("max_age", strconv.Itoa(int(fullFor/time.Second)))}
	if r.URL.Query().Get("again") == "true" {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"))
	}
	http.Redirect(w, r, s.oauth(l, p).AuthCodeURL(st.State, opts...), http.StatusFound)
	return nil
}

func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request, q *request) error {
	l := s.service.Load()
	if l == nil || r.PathValue("provider") != oidcID {
		return problem{Status: http.StatusNotFound, Code: "not_found"}
	}
	var st oidcState
	c, err := r.Cookie(oidcCookie)
	if err != nil || s.openJSON("oidc", c.Value, &st) != nil || s.now().After(st.Until) ||
		subtle.ConstantTimeCompare([]byte(st.State), []byte(r.URL.Query().Get("state"))) != 1 {
		return s.back(w, r, "login_expired")
	}
	s.setOIDCCookie(w, "", -1)
	if e := r.URL.Query().Get("error"); e != "" {
		slog.Info("the login service refused a login", "error", e)
		return s.back(w, r, "login_refused")
	}
	who, err := s.askLoginService(r, l, st)
	if err != nil {
		slog.Error("login with the login service failed", "error", err)
		return s.back(w, r, "login_service_failed")
	}
	ctx := r.Context()
	// The first admin has to be a local one. Otherwise nobody gets in if the
	// login service is down.
	if ready, err := s.Store.HasUsers(ctx, s.Tenant.ID); err != nil || !ready {
		if err != nil {
			return err
		}
		return s.back(w, r, "setup_first")
	}
	role := ""
	if l.AdminGroup != "" {
		role = "member"
		if slices.Contains(who.groups, l.AdminGroup) {
			role = "admin"
		}
	}
	if role != "admin" && l.UserGroup != "" && !slices.Contains(who.groups, l.UserGroup) {
		slog.Info("login refused: not in the group for this tool", "group", l.UserGroup)
		return s.back(w, r, "not_in_group")
	}
	u, err := s.Store.ExternalUser(ctx, s.Tenant.ID, "oidc", l.Issuer, who.subject, store.User{ID: ids.New(), Name: who.name, Mail: who.mail, Role: role}, q.addr)
	if errors.Is(err, store.ErrConflict) {
		return s.back(w, r, "locked")
	}
	if err != nil {
		return err
	}
	if err := s.Store.SyncGroups(ctx, s.Tenant.ID, u.ID, who.groups, store.Change{ActorType: "system", ActorName: "login service", Address: q.addr}); err != nil {
		return err
	}
	if err := s.Store.Log(ctx, s.Tenant.ID, by(u, q, "login.ok", u.ID)); err != nil {
		return err
	}
	// A second factor is the task of the login service.
	token, n := s.newSession(u.ID, store.LevelFull)
	// The service often lets people in without asking anything. That doesn't
	// count as a fresh login, and neither does an answer without the time.
	if who.at.Before(n.LoginAt) {
		n.LoginAt = who.at
	}
	if err := s.Store.CreateSession(ctx, token, n); err != nil {
		return err
	}
	s.setCookie(w, token, n.ExpireAt)
	return s.back(w, r, "")
}

type person struct {
	subject, name, mail string
	groups              []string
	at                  time.Time // of the real login there
}

func (s *Server) askLoginService(r *http.Request, l *loginService, st oidcState) (who person, err error) {
	p, err := l.get(r.Context())
	if err != nil {
		return who, err
	}
	ctx := oidc.ClientContext(r.Context(), l.client)
	tok, err := s.oauth(l, p).Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(st.Verifier))
	if err != nil {
		var re *oauth2.RetrieveError
		if errors.As(err, &re) {
			err = errors.New("the login service answers " + re.ErrorCode) // without the whole answer
		}
		return who, err
	}
	raw, _ := tok.Extra("id_token").(string)
	id, err := p.VerifierContext(ctx, &oidc.Config{ClientID: l.ClientID, Now: s.now}).Verify(ctx, raw)
	if err != nil {
		return who, err
	}
	if subtle.ConstantTimeCompare([]byte(id.Nonce), []byte(st.Nonce)) != 1 {
		return who, errors.New("the answer belongs to another login")
	}
	claims := map[string]any{}
	if err := id.Claims(&claims); err != nil {
		return who, err
	}
	// Some services only tell name and groups when asked separately.
	if _, ok := claims[l.GroupsClaim]; !ok || claims["name"] == nil {
		if info, err := p.UserInfo(ctx, oauth2.StaticTokenSource(tok)); err == nil && info.Subject == id.Subject {
			more := map[string]any{}
			if info.Claims(&more) == nil {
				for k, v := range more {
					if _, ok := claims[k]; !ok {
						claims[k] = v
					}
				}
			}
		}
	}
	text := func(k string) string { v, _ := claims[k].(string); return strings.TrimSpace(v) }
	who = person{subject: id.Subject, name: text("name"), mail: text("email")}
	if at, ok := claims["auth_time"].(float64); ok {
		who.at = time.Unix(int64(at), 0)
	} else {
		slog.Warn("the login service doesn't tell when people logged in (auth_time). Important changes need a local admin")
	}
	for _, k := range []string{text("preferred_username"), who.mail, who.subject} {
		if who.name == "" {
			who.name = k
		}
	}
	if n := []rune(who.name); len(n) > 100 {
		who.name = string(n[:100])
	}
	list, _ := claims[l.GroupsClaim].([]any)
	for _, g := range list {
		if g, ok := g.(string); ok {
			who.groups = append(who.groups, g)
		}
	}
	return who, nil
}
