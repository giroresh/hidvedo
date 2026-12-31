// SPDX-License-Identifier: MPL-2.0

package server

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"hidvedo/internal/masterkey"
	"hidvedo/internal/profile"
	"hidvedo/internal/store"
	"hidvedo/internal/vault"
)

// Where profiles are stored.
const (
	modeDatabase = "database"
	modeManager  = "secret_manager"
	modeNone     = "none"
)

type storeSettings struct {
	Mode  string        `json:"mode"`
	Vault *vault.Config `json:"vault,omitempty"` // kept after a change, for profiles that are still there
}

// secretStore is the current choice. A new one replaces it as a whole.
type secretStore struct {
	storeSettings
	vault  *vault.Client
	chosen bool // an admin decided; before that it is the database
}

const storeSetting = "secret_store"

// Load reads the settings from the database. It must be called once before use.
func (s *Server) Load(ctx context.Context) error {
	if err := s.loadBrand(ctx); err != nil {
		return err
	}
	if err := s.loadLDAP(ctx); err != nil {
		return err
	}
	if err := s.loadLoginService(ctx); err != nil {
		return err
	}
	n := &secretStore{storeSettings: storeSettings{Mode: modeDatabase}}
	box, err := s.Store.Setting(ctx, s.Tenant.ID, storeSetting)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if err == nil {
		n.chosen = true
		if err := s.openJSON("setting/"+storeSetting, box, &n.storeSettings); err != nil {
			return err
		}
		if n.Vault != nil {
			if n.vault, err = vault.New(*n.Vault); err != nil {
				// The page must still open, so that it can be corrected.
				s.secrets.Store(n)
				return nil
			}
		}
	}
	s.secrets.Store(n)
	return nil
}

// keys are the secrets of one device.
type keys struct {
	Private   string `json:"private_key,omitempty"`
	Preshared string `json:"preshared_key,omitempty"`
}

// The public key is part of it: an older secret of the same device, put back
// into the database by someone, can't be opened.
func secretPurpose(p store.Peer) string { return "secret/" + p.ID + "/" + p.PublicKey }

// keep stores keys and profile and notes the place in p. sealed is for the database.
func (s *Server) keep(ctx context.Context, p *store.Peer, k keys, pr profile.Profile) (sealed string, err error) {
	n := s.secrets.Load()
	switch n.Mode {
	case modeNone:
		p.SecretPlace, p.SecretPath = "", ""
		return "", nil
	case modeDatabase:
		p.SecretPlace, p.SecretPath = "database", ""
		return s.sealJSON(secretPurpose(*p), k)
	}
	return "", s.keepInManager(ctx, p, k, pr)
}

func (s *Server) keepInManager(ctx context.Context, p *store.Peer, k keys, pr profile.Profile) error {
	v := s.secrets.Load().vault
	if v == nil {
		return storeProblem(vault.ErrUnreachable)
	}
	owner := "users/none"
	switch {
	case p.GroupID != "":
		owner = "groups/" + p.GroupID
	case p.OwnerID != "":
		u, err := s.Store.User(ctx, s.Tenant.ID, p.OwnerID)
		if err != nil {
			return err
		}
		if owner = "users/" + u.ID; u.Area != "" {
			owner = "users/" + u.Area
		}
	}
	path := s.Tenant.ID + "/" + owner + "/" + p.ID
	pr.PrivateKey, pr.PresharedKey = k.Private, k.Preshared
	if err := v.Put(ctx, path, map[string]string{
		"name": p.Name, "private_key": k.Private, "preshared_key": k.Preshared, "address": strings.Join(pr.Addresses, ", "), "dns": strings.Join(pr.DNS, ", "), "endpoint": pr.Endpoint,
		"server_public_key": pr.ServerPublicKey, "allowed_ips": strings.Join(pr.AllowedIPs, ", "), "profile": pr.Text(),
	}); err != nil {
		return storeProblem(err)
	}
	p.SecretPlace, p.SecretPath = "manager", path
	return nil
}

var notStored = problem{Status: http.StatusConflict, Code: "profile_not_stored"}

func (s *Server) stored(ctx context.Context, p store.Peer) (k keys, err error) {
	switch p.SecretPlace {
	case "database":
		box, err := s.Store.Secret(ctx, s.Tenant.ID, p.ID)
		if err != nil {
			return k, err
		}
		return k, s.openJSON(secretPurpose(p), box, &k)
	case "manager":
		v := s.secrets.Load().vault
		if v == nil {
			return k, storeProblem(vault.ErrUnreachable)
		}
		d, err := v.Get(ctx, p.SecretPath)
		if err != nil {
			return k, storeProblem(err)
		}
		return keys{d["private_key"], d["preshared_key"]}, nil
	}
	return k, notStored
}

// storeProblem tells people what is wrong with the secret management tool.
func storeProblem(err error) error {
	for _, e := range []error{vault.ErrUnreachable, vault.ErrSealed, vault.ErrLogin, vault.ErrForbidden, vault.ErrNotFound, vault.ErrUnexpected} {
		if errors.Is(err, e) {
			return errors.Join(problem{Status: http.StatusServiceUnavailable, Code: "secret_store_unavailable", Params: map[string]any{"reason": e.Error()}}, err)
		}
	}
	return err
}

func (s *Server) getSecretStore(w http.ResponseWriter, r *http.Request, _ *request) error {
	n := s.secrets.Load()
	unlock := s.oneAtATime()
	defer unlock()
	out := map[string]any{"mode": n.Mode, "chosen": n.chosen, "master_key": "file"}
	if masterkey.InManager(s.Tenant.WrappedKey) {
		out["master_key"] = "secret_manager"
		if c, err := masterkey.Login(s.KeyDir, s.Tenant.WrappedKey); err == nil {
			out["transit"] = map[string]string{"address": c.Address, "key_name": c.Path, "role_id": c.RoleID, "ca_file": c.CAFile}
		}
	}
	if n.Vault != nil {
		out["address"], out["path"], out["role_id"], out["ca_file"] = n.Vault.Address, n.Vault.Path, n.Vault.RoleID, n.Vault.CAFile
	}
	return reply(w, r, http.StatusOK, out)
}

func (s *Server) setSecretStore(w http.ResponseWriter, r *http.Request, q *request) error {
	var in struct {
		Mode            string        `json:"mode"`
		Address         string        `json:"address"`
		Path            string        `json:"path"`
		RoleID          string        `json:"role_id"`
		SecretID        string        `json:"secret_id"`
		CAFile          string        `json:"ca_file"`
		MasterKey       string        `json:"master_key"`
		BackupConfirmed bool          `json:"backup_confirmed"`
		Transit         *transitInput `json:"transit"`
	}
	if err := read(r, &in); err != nil {
		return err
	}
	if err := s.fresh(q); err != nil {
		return err
	}
	unlock := s.oneAtATime()
	defer unlock()
	old := s.secrets.Load()
	n := &secretStore{storeSettings: storeSettings{Mode: in.Mode, Vault: old.Vault}, vault: old.vault, chosen: true}
	warnings := []string{}
	wrapped, dry := "", r.URL.Query().Get("dry_run") == "true" // the tenant key, if the master key changes
	switch in.Mode {
	case modeNone:
	case modeDatabase:
		var err error
		switch in.MasterKey {
		case "file":
			if masterkey.InManager(s.Tenant.WrappedKey) {
				var isNew bool
				if wrapped, isNew, err = masterkey.ToFile(s.KeyDir, s.Tenant.ID, s.TenantKey); err != nil {
					return err
				}
				if isNew { // nobody can have a backup of it yet
					return invalid("backup_confirmed", "master_key_new")
				}
			}
			if !in.BackupConfirmed {
				return invalid("backup_confirmed", "required")
			}
		case "secret_manager":
			if wrapped, warnings, err = s.keyToManager(r.Context(), in.Transit, dry); err != nil {
				return err
			}
		default:
			return invalid("master_key", "not_one_of")
		}
	case modeManager:
		c := vault.Config{Address: in.Address, Path: in.Path, RoleID: in.RoleID, SecretID: in.SecretID, CAFile: in.CAFile}
		v, err := vault.New(c)
		if err != nil {
			return storeField("", "path", err)
		}
		if old.Vault != nil && (old.Vault.Address != c.Address || old.Vault.Path != c.Path) {
			ps, err := s.Store.Peers(r.Context(), s.Tenant.ID, store.PeerFilter{})
			if err != nil {
				return err
			}
			used := slices.ContainsFunc(ps, func(p store.Peer) bool { return p.SecretPlace == "manager" })
			is, err := s.Store.Interfaces(r.Context(), s.Tenant.ID)
			if err != nil {
				return err
			}
			for _, i := range is {
				k, err := s.Store.KeyCopy(r.Context(), s.Tenant.ID, i.ID)
				used = used || err == nil && k.Place == "manager"
			}
			if used {
				return problem{Status: http.StatusConflict, Code: "store_in_use"}
			}
		}
		if warnings, err = v.Check(r.Context()); err != nil {
			return storeField("", "path", err)
		}
		n.Vault, n.vault = &c, v
	default:
		return invalid("mode", "not_one_of")
	}
	out := []noticeOut{}
	for _, c := range warnings {
		out = append(out, note(c, nil))
	}
	if !dry {
		box, err := s.sealJSON("setting/"+storeSetting, n.storeSettings)
		if err != nil {
			return err
		}
		c := by(q.user, q, "settings.secret_store", "")
		c.Detail = map[string]any{"mode": in.Mode, "address": in.Address, "path": in.Path}
		if in.Mode == modeDatabase {
			c.Detail = map[string]any{"mode": in.Mode, "master_key": in.MasterKey}
			if in.Transit != nil {
				c.Detail["address"], c.Detail["path"] = in.Transit.Address, in.Transit.KeyName
			}
		}
		if wrapped == "" {
			err = s.Store.SetSetting(r.Context(), s.Tenant.ID, storeSetting, box, c)
		} else {
			err = s.Store.SetWrappedKey(r.Context(), s.Tenant.ID, wrapped, storeSetting, box, c)
		}
		if err != nil {
			masterkey.Tidy(s.KeyDir, s.Tenant.WrappedKey) // the login that isn't used now
			return err
		}
		if wrapped != "" {
			s.Tenant.WrappedKey = wrapped
			masterkey.Tidy(s.KeyDir, wrapped)
		}
		s.secrets.Store(n)
	}
	return reply(w, r, http.StatusOK, map[string]any{"warnings": out})
}

type transitInput struct {
	Address  string `json:"address"`
	KeyName  string `json:"key_name"`
	RoleID   string `json:"role_id"`
	SecretID string `json:"secret_id"`
	CAFile   string `json:"ca_file"`
}

// keyToManager lets the secret management tool encrypt the tenant key.
func (s *Server) keyToManager(ctx context.Context, in *transitInput, dry bool) (string, []string, error) {
	if in == nil {
		return "", nil, invalid("transit", "required")
	}
	path := strings.Trim(in.KeyName, "/")
	if !strings.Contains(path, "/") {
		path = "transit/" + path
	}
	wrapped, warnings, err := masterkey.ToManager(ctx, s.KeyDir, s.Tenant.ID, s.TenantKey, vault.Config{Address: in.Address, Path: path, RoleID: in.RoleID, SecretID: in.SecretID, CAFile: in.CAFile}, !dry)
	if err != nil {
		return "", nil, storeField("transit.", "key_name", err)
	}
	return wrapped, warnings, nil
}

// storeField says which field of the form is wrong.
func storeField(prefix, path string, err error) error {
	for _, x := range []struct {
		err   error
		field string
	}{{vault.ErrLogin, "secret_id"}, {vault.ErrForbidden, path}, {vault.ErrNotFound, path}, {vault.ErrPath, path}, {vault.ErrCA, "ca_file"},
		{vault.ErrAddress, "address"}, {vault.ErrUnreachable, "address"}, {vault.ErrSealed, "address"}, {vault.ErrUnexpected, "address"}} {
		if errors.Is(err, x.err) {
			code := x.err.Error()
			if prefix != "" && x.field == path && x.err != vault.ErrNotFound {
				code = "store_key_unusable"
			}
			return invalid(prefix+x.field, code)
		}
	}
	return err
}

type noticeOut struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
	Params any    `json:"params,omitempty"`
}

func note(code string, params map[string]any) noticeOut {
	n := noticeOut{Code: code, Detail: details[code]}
	if params != nil {
		n.Params = params
	}
	return n
}
