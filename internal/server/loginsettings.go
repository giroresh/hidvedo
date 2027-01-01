// SPDX-License-Identifier: MPL-2.0

package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"hidvedo/internal/store"
)

const loginSetting = "login_service"

func newLoginService(o OIDC) *loginService {
	return &loginService{OIDC: o, client: &http.Client{Timeout: 10 * time.Second}}
}

// loadLoginService uses what an admin entered in the page. The settings of the
// host win, then the page only shows them.
func (s *Server) loadLoginService(ctx context.Context) error {
	if s.OIDC != nil {
		return nil
	}
	box, err := s.Store.Setting(ctx, s.Tenant.ID, loginSetting)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	var o OIDC
	if err := s.openJSON("setting/"+loginSetting, box, &o); err != nil {
		return err
	}
	if o.Issuer != "" { // empty: it was switched off
		s.service.Store(newLoginService(o))
	}
	return nil
}

func (s *Server) callbackURL() string {
	if s.PublicURL == "" {
		return ""
	}
	return strings.TrimSuffix(s.PublicURL, "/") + "/api/v1/auth/oidc/" + oidcID + "/callback"
}

func (s *Server) getLoginService(w http.ResponseWriter, r *http.Request, _ *request) error {
	out := map[string]any{"active": false, "set_on_host": s.OIDC != nil, "callback_url": s.callbackURL()}
	if l := s.service.Load(); l != nil {
		out["active"], out["name"], out["issuer"], out["client_id"] = true, l.Name, l.Issuer, l.ClientID
		out["groups_claim"], out["admin_group"], out["user_group"] = l.GroupsClaim, l.AdminGroup, l.UserGroup
	}
	return reply(w, r, http.StatusOK, out)
}

var setOnHost = problem{Status: http.StatusConflict, Code: "set_on_host"}

func (s *Server) setLoginService(w http.ResponseWriter, r *http.Request, q *request) error {
	var in struct {
		Name         string `json:"name"`
		Issuer       string `json:"issuer"`
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
		GroupsClaim  string `json:"groups_claim"`
		AdminGroup   string `json:"admin_group"`
		UserGroup    string `json:"user_group"`
	}
	if err := read(r, &in); err != nil {
		return err
	}
	if s.OIDC != nil {
		return setOnHost
	}
	if err := s.fresh(q); err != nil {
		return err
	}
	unlock := s.oneAtATime()
	defer unlock()
	if s.PublicURL == "" {
		return problem{Status: http.StatusConflict, Code: "public_url_missing"}
	}
	o := OIDC{Name: strings.TrimSpace(in.Name), Issuer: strings.TrimSpace(in.Issuer), ClientID: strings.TrimSpace(in.ClientID), ClientSecret: strings.TrimSpace(in.ClientSecret),
		GroupsClaim: strings.TrimSpace(in.GroupsClaim), AdminGroup: strings.TrimSpace(in.AdminGroup), UserGroup: strings.TrimSpace(in.UserGroup)}
	if o.Name == "" {
		o.Name = "Single sign-on"
	}
	if o.GroupsClaim == "" {
		o.GroupsClaim = "groups"
	}
	for _, f := range [][2]string{{"name", o.Name}, {"groups_claim", o.GroupsClaim}, {"client_id", o.ClientID}} {
		if err := checkName(f[0], f[1]); err != nil {
			return err
		}
	}
	if !validIssuer(o.Issuer) {
		return invalid("issuer", "issuer_invalid")
	}
	if o.ClientSecret == "" {
		// Only for the same service: otherwise the old secret would go to another one.
		old := s.service.Load()
		if old == nil || old.Issuer != o.Issuer || old.ClientID != o.ClientID {
			return invalid("client_secret", "required")
		}
		o.ClientSecret = old.ClientSecret
	}
	l := newLoginService(o)
	p, err := l.get(r.Context())
	if err == nil {
		err = s.trySecret(r.Context(), l, p)
	}
	if errors.Is(err, errSecretRefused) {
		return invalid("client_secret", "client_secret_refused")
	}
	if err != nil {
		slog.Warn("the login service doesn't answer as expected", "error", err)
		return invalid("issuer", "issuer_unreachable")
	}
	warnings := []noticeOut{}
	if o.UserGroup == "" {
		warnings = append(warnings, note("login_for_everyone", nil))
	}
	if r.URL.Query().Get("dry_run") != "true" {
		if err := s.saveLoginService(r.Context(), q, o); err != nil {
			return err
		}
		s.service.Store(l)
	}
	return reply(w, r, http.StatusOK, map[string]any{"warnings": warnings})
}

func (s *Server) deleteLoginService(w http.ResponseWriter, r *http.Request, q *request) error {
	if s.OIDC != nil {
		return setOnHost
	}
	if err := s.fresh(q); err != nil {
		return err
	}
	unlock := s.oneAtATime()
	defer unlock()
	if err := s.saveLoginService(r.Context(), q, OIDC{}); err != nil {
		return err
	}
	s.service.Store(nil)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) saveLoginService(ctx context.Context, q *request, o OIDC) error {
	box, err := s.sealJSON("setting/"+loginSetting, o)
	if err != nil {
		return err
	}
	c := by(q.user, q, "settings.login_service", "")
	c.Detail = map[string]any{"address": o.Issuer, "client_id": o.ClientID, "admin_group": o.AdminGroup, "user_group": o.UserGroup}
	return s.Store.SetSetting(ctx, s.Tenant.ID, loginSetting, box, c)
}

// validIssuer allows plain HTTP only on this computer: the client secret goes there.
func validIssuer(a string) bool {
	u, err := url.Parse(a)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return u.Scheme == "https" || u.Scheme == "http" && err == nil && ip.IsLoopback()
}
