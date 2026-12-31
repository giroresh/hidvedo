// SPDX-License-Identifier: MPL-2.0

package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"hidvedo/internal/directory"
	"hidvedo/internal/ids"
	"hidvedo/internal/store"
)

const ldapSetting = "ldap"

// loadLDAP uses what an admin entered in the page. The settings of the host win.
func (s *Server) loadLDAP(ctx context.Context) error {
	if s.LDAP != nil {
		return nil
	}
	box, err := s.Store.Setting(ctx, s.Tenant.ID, ldapSetting)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	var c directory.Config
	if err := s.openJSON("setting/"+ldapSetting, box, &c); err != nil {
		return err
	}
	if c.Address != "" { // empty: it was switched off
		s.ldap.Store(&c)
	}
	return nil
}

// ldapLogin checks a name that no local account has. id is empty if name and
// password don't fit.
func (s *Server) ldapLogin(ctx context.Context, q *request, c *directory.Config, name, password string) (id string, err error) {
	who, ok, err := c.Login(ctx, name, password)
	if err != nil {
		slog.Error("login with LDAP failed", "error", err)
		return "", problem{Status: http.StatusServiceUnavailable, Code: "ldap_unavailable"}
	}
	if !ok {
		return "", nil
	}
	if !who.May {
		slog.Info("login refused: not in the group for this tool", "group", c.UserGroup)
		return "", problem{Status: http.StatusForbidden, Code: "not_in_group"}
	}
	// The first admin has to be a local one. Otherwise nobody gets in if LDAP is down.
	if ready, err := s.Store.HasUsers(ctx, s.Tenant.ID); err != nil {
		return "", err
	} else if !ready {
		return "", problem{Status: http.StatusConflict, Code: "setup_first"}
	}
	role := ""
	if c.AdminGroup != "" {
		role = "member"
		if who.Admin {
			role = "admin"
		}
	}
	u, err := s.Store.ExternalUser(ctx, s.Tenant.ID, "ldap", c.Issuer(), who.ID, store.User{ID: ids.New(), Name: who.Name, Mail: who.Mail, Role: role}, q.addr)
	if errors.Is(err, store.ErrConflict) {
		return "", problem{Status: http.StatusForbidden, Code: "locked"}
	}
	if err != nil {
		return "", err
	}
	return u.ID, s.Store.SyncGroups(ctx, s.Tenant.ID, u.ID, who.Groups, store.Change{ActorType: "system", ActorName: "LDAP", Address: q.addr})
}

func (s *Server) getLDAP(w http.ResponseWriter, r *http.Request, _ *request) error {
	out := map[string]any{"active": false, "set_on_host": s.LDAP != nil}
	if c := s.ldap.Load(); c != nil {
		out["active"], out["address"], out["start_tls"], out["ca_file"] = true, c.Address, c.StartTLS, c.CAFile
		out["bind_dn"], out["base_dn"], out["login_attribute"] = c.BindDN, c.BaseDN, c.LoginField
		out["group_base_dn"], out["admin_group"], out["user_group"] = c.GroupBaseDN, c.AdminGroup, c.UserGroup
	}
	return reply(w, r, http.StatusOK, out)
}

func (s *Server) setLDAP(w http.ResponseWriter, r *http.Request, q *request) error {
	var c directory.Config
	if err := read(r, &c); err != nil {
		return err
	}
	if s.LDAP != nil {
		return setOnHost
	}
	if err := s.fresh(q); err != nil {
		return err
	}
	unlock := s.oneAtATime()
	defer unlock()
	for _, v := range []*string{&c.Address, &c.BindDN, &c.BaseDN, &c.LoginField, &c.GroupBaseDN, &c.AdminGroup, &c.UserGroup, &c.CAFile} {
		*v = strings.TrimSpace(*v)
	}
	if c.LoginField == "" {
		c.LoginField = "uid"
	}
	for _, f := range [][2]string{{"bind_dn", c.BindDN}, {"base_dn", c.BaseDN}} {
		if !directory.IsDN(f[1]) {
			return invalid(f[0], "dn_invalid")
		}
	}
	if c.Password == "" {
		// Only for the same server: otherwise the old password would go to another one.
		old := s.ldap.Load()
		if old == nil || old.Address != c.Address || old.StartTLS != c.StartTLS || old.CAFile != c.CAFile || old.BindDN != c.BindDN {
			return invalid("password", "required")
		}
		c.Password = old.Password
	}
	if err := c.Check(r.Context()); err != nil {
		slog.Warn("LDAP doesn't answer as expected", "error", err)
		for _, x := range []struct {
			err         error
			field, code string
		}{{directory.ErrAddress, "address", "ldap_address_invalid"}, {directory.ErrUnreachable, "address", "ldap_unreachable"}, {directory.ErrBind, "password", "ldap_bind_refused"},
			{directory.ErrBase, "base_dn", "ldap_base_missing"}, {directory.ErrDN, "group_base_dn", "dn_invalid"}, {directory.ErrField, "login_attribute", "attribute_invalid"}, {directory.ErrCA, "ca_file", "store_ca_unreadable"}} {
			if errors.Is(err, x.err) {
				return invalid(x.field, x.code)
			}
		}
		return err
	}
	warnings := []noticeOut{}
	if c.UserGroup == "" {
		warnings = append(warnings, note("login_for_everyone", nil))
	}
	if r.URL.Query().Get("dry_run") != "true" {
		if err := s.saveLDAP(r.Context(), q, c); err != nil {
			return err
		}
		s.ldap.Store(&c)
	}
	return reply(w, r, http.StatusOK, map[string]any{"warnings": warnings})
}

func (s *Server) deleteLDAP(w http.ResponseWriter, r *http.Request, q *request) error {
	if s.LDAP != nil {
		return setOnHost
	}
	if err := s.fresh(q); err != nil {
		return err
	}
	unlock := s.oneAtATime()
	defer unlock()
	if err := s.saveLDAP(r.Context(), q, directory.Config{}); err != nil {
		return err
	}
	s.ldap.Store(nil)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) saveLDAP(ctx context.Context, q *request, c directory.Config) error {
	box, err := s.sealJSON("setting/"+ldapSetting, c)
	if err != nil {
		return err
	}
	x := by(q.user, q, "settings.ldap", "")
	x.Detail = map[string]any{"address": c.Address, "bind_dn": c.BindDN, "base_dn": c.BaseDN, "admin_group": c.AdminGroup, "user_group": c.UserGroup}
	return s.Store.SetSetting(ctx, s.Tenant.ID, ldapSetting, box, x)
}

// resetFactors is for people of LDAP who lost their phone. Local ones get a start
// code instead, which also asks for a new password.
func (s *Server) resetFactors(w http.ResponseWriter, r *http.Request, q *request) error {
	if err := s.fresh(q); err != nil {
		return err
	}
	id := r.PathValue("user_id")
	if err := s.Store.ResetFactors(r.Context(), s.Tenant.ID, id, by(q.user, q, "user.factors_reset", id)); err != nil {
		return orNotFound(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
