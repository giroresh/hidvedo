// SPDX-License-Identifier: MPL-2.0

package server

import (
	"net/http"
	"slices"
	"strings"

	"hidvedo/internal/ids"
	"hidvedo/internal/store"
)

type groupOut struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	MemberIDs    []string `json:"member_ids"`
	External     bool     `json:"external"`
	ExternalName string   `json:"external_name,omitempty"`
}

func showGroup(g store.Group) groupOut {
	return groupOut{g.ID, g.Name, append([]string{}, g.Members...), g.ExternalName != "", g.ExternalName}
}

func (s *Server) listGroups(w http.ResponseWriter, r *http.Request, _ *request) error {
	gs, err := s.Store.Groups(r.Context(), s.Tenant.ID)
	if err != nil {
		return err
	}
	out := []groupOut{}
	for _, g := range gs {
		out = append(out, showGroup(g))
	}
	return reply(w, r, http.StatusOK, out)
}

func (s *Server) putGroup(w http.ResponseWriter, r *http.Request, q *request) error {
	var in struct {
		Name         string   `json:"name"`
		MemberIDs    []string `json:"member_ids"`
		ExternalName string   `json:"external_name"`
	}
	if err := read(r, &in); err != nil {
		return err
	}
	// Whoever joins a group can open its profiles.
	if err := s.confirmed(q); err != nil {
		return err
	}
	if err := checkName("name", in.Name); err != nil {
		return err
	}
	if len(in.ExternalName) > 200 {
		return invalid("external_name", "too_long")
	}
	unlock := s.oneAtATime()
	defer unlock()
	g := store.Group{ID: r.PathValue("group_id"), Name: strings.TrimSpace(in.Name), ExternalName: strings.TrimSpace(in.ExternalName)}
	status, action := http.StatusOK, "group.changed"
	if g.ID == "" {
		g.ID, status, action = ids.New(), http.StatusCreated, "group.added"
	} else {
		old, err := s.Store.Group(r.Context(), s.Tenant.ID, g.ID)
		if err != nil {
			return orNotFound(err)
		}
		if g.ExternalName != "" && g.ExternalName == old.ExternalName {
			g.Members = old.Members // they come from the login service
		}
		joins := g.ExternalName != old.ExternalName || slices.ContainsFunc(in.MemberIDs, func(id string) bool { return !slices.Contains(old.Members, id) })
		if joins {
			if err := alsoNeeds(q, "profiles:read"); err != nil {
				return err
			}
		}
	}
	if g.ExternalName == "" {
		slices.Sort(in.MemberIDs)
		g.Members = slices.Compact(in.MemberIDs)
		for _, id := range g.Members {
			if _, err := s.Store.User(r.Context(), s.Tenant.ID, id); err != nil {
				return invalid("member_ids", "not_one_of")
			}
		}
	}
	c := by(q.user, q, action, g.ID)
	c.Detail = map[string]any{"name": g.Name, "members": len(g.Members), "external_name": g.ExternalName}
	if err := s.Store.PutGroup(r.Context(), s.Tenant.ID, g, status == http.StatusCreated, c); err != nil {
		return changed(err)
	}
	return reply(w, r, status, showGroup(g))
}

func (s *Server) deleteGroup(w http.ResponseWriter, r *http.Request, q *request) error {
	id := r.PathValue("group_id")
	unlock := s.oneAtATime()
	defer unlock()
	g, err := s.Store.Group(r.Context(), s.Tenant.ID, id)
	if err != nil {
		return orNotFound(err)
	}
	c := by(q.user, q, "group.removed", id)
	c.Detail = map[string]any{"name": g.Name}
	if err := s.Store.DeleteGroup(r.Context(), s.Tenant.ID, id, c); err != nil {
		return removed(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
