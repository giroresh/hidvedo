// SPDX-License-Identifier: MPL-2.0

package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"hidvedo/internal/profile"
	"hidvedo/internal/store"
	"hidvedo/internal/vault"
)

// A copy of the server key: with it, a lost host can be set up again without a
// new profile for every device. Whoever has it can pretend to be the server.

type keyCopyOut struct {
	CopiedAt   time.Time `json:"copied_at"`
	Current    bool      `json:"current"` // false: the interface has another key now
	SecretPath *string   `json:"secret_path"`
}

func (s *Server) showKeyCopy(ctx context.Context, i store.Interface) (*keyCopyOut, error) {
	k, err := s.Store.KeyCopy(ctx, s.Tenant.ID, i.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	o := &keyCopyOut{CopiedAt: k.CopiedAt, Current: k.PublicKey == i.PublicKey}
	if v := s.secrets.Load().vault; k.Place == "manager" && v != nil {
		path := v.Show(k.Path)
		o.SecretPath = &path
	}
	return o, nil
}

func keyCopyPurpose(iface, public string) string { return "interface-key/" + iface + "/" + public }

// copyKey asks the agent for the key and stores it where profiles are stored.
func (s *Server) copyKey(ctx context.Context, i store.Interface, c store.Change) error {
	n := s.secrets.Load()
	if n.Mode == modeNone {
		return problem{Status: http.StatusConflict, Code: "key_storage_disabled"}
	}
	private, err := s.agent(ctx, i.HostID).PrivateKey(ctx, i.Name)
	if err != nil {
		return agentProblem(err)
	}
	if public, ok := profile.PublicKey(private); !ok || public != i.PublicKey {
		// Somebody changed the key on the host. First decide about that difference.
		return problem{Status: http.StatusConflict, Code: "changed_meanwhile"}
	}
	k := store.KeyCopy{PublicKey: i.PublicKey, Place: "database", CopiedAt: s.now()}
	if n.Mode == modeManager {
		if n.vault == nil {
			return storeProblem(vault.ErrUnreachable)
		}
		k.Place, k.Path = "manager", s.Tenant.ID+"/interfaces/"+i.ID
		if err := n.vault.Put(ctx, k.Path, map[string]string{"name": i.Name, "private_key": private, "public_key": i.PublicKey}); err != nil {
			return storeProblem(err)
		}
	} else if k.Value, err = s.sealJSON(keyCopyPurpose(i.ID, i.PublicKey), private); err != nil {
		return err
	}
	c.Action, c.Detail = "interface.key_copied", map[string]any{"name": i.Name}
	if err := s.Store.SetKeyCopy(context.WithoutCancel(ctx), s.Tenant.ID, i.ID, &k, c); err != nil {
		return err
	}
	s.cleanUp(ctx)
	return nil
}

func (s *Server) makeKeyCopy(w http.ResponseWriter, r *http.Request, q *request) error {
	if err := s.fresh(q); err != nil {
		return err
	}
	unlock := s.oneAtATime()
	defer unlock()
	i, err := s.iface(r)
	if err != nil {
		return err
	}
	if err := s.copyKey(r.Context(), i, by(q.user, q, "", i.ID)); err != nil {
		return err
	}
	o, err := s.showKeyCopy(r.Context(), i)
	if err != nil {
		return err
	}
	return reply(w, r, http.StatusOK, o)
}

func (s *Server) getKeyCopy(w http.ResponseWriter, r *http.Request, q *request) error {
	if err := s.fresh(q); err != nil {
		return err
	}
	i, err := s.iface(r)
	if err != nil {
		return err
	}
	k, err := s.Store.KeyCopy(r.Context(), s.Tenant.ID, i.ID)
	if err != nil {
		return orNotFound(err)
	}
	var private string
	if k.Place == "database" {
		if err := s.openJSON(keyCopyPurpose(i.ID, k.PublicKey), k.Value, &private); err != nil {
			return err
		}
	} else {
		v := s.secrets.Load().vault
		if v == nil {
			return storeProblem(vault.ErrUnreachable)
		}
		d, err := v.Get(r.Context(), k.Path)
		if err != nil {
			return storeProblem(err)
		}
		private = d["private_key"]
	}
	// First the log, then the secret.
	c := by(q.user, q, "interface.key_opened", i.ID)
	c.Detail = map[string]any{"name": i.Name}
	if err := s.Store.Log(r.Context(), s.Tenant.ID, c); err != nil {
		return err
	}
	return reply(w, r, http.StatusOK, map[string]string{"private_key": private, "public_key": k.PublicKey})
}

func (s *Server) deleteKeyCopy(w http.ResponseWriter, r *http.Request, q *request) error {
	unlock := s.oneAtATime()
	defer unlock()
	i, err := s.iface(r)
	if err != nil {
		return err
	}
	c := by(q.user, q, "interface.key_copy_deleted", i.ID)
	c.Detail = map[string]any{"name": i.Name}
	if err := s.Store.SetKeyCopy(r.Context(), s.Tenant.ID, i.ID, nil, c); err != nil {
		return orNotFound(err)
	}
	s.cleanUp(r.Context())
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// renewKeyCopy follows a new server key. Without it, the copy would be useless
// on the day it is needed.
func (s *Server) renewKeyCopy(ctx context.Context, i store.Interface, c store.Change) (ok bool) {
	k, err := s.Store.KeyCopy(ctx, s.Tenant.ID, i.ID)
	if errors.Is(err, store.ErrNotFound) || err == nil && k.PublicKey == i.PublicKey {
		return true
	}
	if err == nil {
		err = s.copyKey(ctx, i, c)
	}
	if err != nil {
		slog.Error("the copy of the server key is outdated", "interface", i.Name, "error", err)
	}
	return err == nil
}
