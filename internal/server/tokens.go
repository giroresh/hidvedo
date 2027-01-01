// SPDX-License-Identifier: MPL-2.0

package server

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"hidvedo/internal/ids"
	"hidvedo/internal/store"
)

const (
	tokenPrefix  = "hv_" // programs that look for leaked secrets can find it
	tokenLongest = 366 * 24 * time.Hour
	maxTokens    = 200
)

// scopes says which request a token may use, and with which permission. What isn't
// here needs a person: logins, settings, second factors, tokens and copies of keys.
var scopes = map[string]string{
	"GET /peers": "peers:read", "GET /peers/{peer_id}": "peers:read", "GET /peers/{peer_id}/connection": "peers:read", "GET /peers/{peer_id}/share-links": "share:write",
	"GET /peers-by-external-id/{external_id}": "peers:read", "PUT /peers-by-external-id/{external_id}": "peers:write", "DELETE /peers-by-external-id/{external_id}": "peers:write",
	"POST /peers": "peers:write", "PATCH /peers/{peer_id}": "peers:write", "DELETE /peers/{peer_id}": "peers:write",
	"POST /peers/{peer_id}/pause": "peers:write", "POST /peers/{peer_id}/resume": "peers:write", "POST /peers/{peer_id}/replace-key": "peers:write",
	"POST /peers/{peer_id}/profile/confirm": "peers:write",
	"GET /peers/{peer_id}/profile":          "profiles:read",
	"POST /peers/{peer_id}/share-links":     "share:write", "DELETE /share-links/{link_id}": "share:write",
	"POST /peers/{peer_id}/diagnoses": "diagnoses:write", "GET /diagnoses/{diagnosis_id}": "diagnoses:write", "DELETE /diagnoses/{diagnosis_id}": "diagnoses:write",
	"GET /hosts": "interfaces:read", "GET /interfaces": "interfaces:read", "GET /interfaces/{interface_id}": "interfaces:read", "GET /interfaces/{interface_id}/drift": "interfaces:read",
	"GET /interfaces/{interface_id}/firewall-suggestion": "interfaces:read",
	"GET /status":             "interfaces:read",
	"POST /interfaces/import": "interfaces:write", "PATCH /interfaces/{interface_id}": "interfaces:write", "POST /interfaces/{interface_id}/drift": "interfaces:write",
	"GET /networks": "services:read", "GET /services": "services:read",
	"POST /networks": "services:write", "PUT /networks/{network_id}": "services:write", "DELETE /networks/{network_id}": "services:write",
	"POST /services": "services:write", "PUT /services/{service_id}": "services:write", "DELETE /services/{service_id}": "services:write",
	"GET /users": "users:read", "GET /users/{user_id}": "users:read", "GET /groups": "users:read",
	"POST /users": "users:write", "PATCH /users/{user_id}": "users:write", "DELETE /users/{user_id}": "users:write",
	"POST /groups": "users:write", "PUT /groups/{group_id}": "users:write", "DELETE /groups/{group_id}": "users:write",
	"GET /changes": "changes:read",
}

var needsPerson = problem{Status: http.StatusForbidden, Code: "not_with_token"}

// admitToken lets a program in. It acts for the organisation, not for a person.
func (s *Server) admitToken(ctx context.Context, q *request, header string, rt route) error {
	value, ok := strings.CutPrefix(header, "Bearer ")
	if !ok || !strings.HasPrefix(value, tokenPrefix) {
		return problem{Status: http.StatusUnauthorized, Code: "token_invalid"}
	}
	t, err := s.Store.TokenByValue(ctx, s.Tenant.ID, value)
	if errors.Is(err, store.ErrNotFound) || err == nil && !t.ExpiresAt.After(s.now()) {
		return problem{Status: http.StatusUnauthorized, Code: "token_invalid"}
	}
	if err != nil {
		return err
	}
	need := scopes[rt.pattern]
	if need == "" {
		return needsPerson
	}
	if !slices.Contains(t.Scopes, need) {
		return problem{Status: http.StatusForbidden, Code: "scope_missing", Params: map[string]any{"scope": need}}
	}
	q.program, q.scopes, q.user = true, t.Scopes, store.User{Name: t.Name, Role: "admin"}
	if t.LastUsedAt == nil || s.now().Sub(*t.LastUsedAt) > time.Minute {
		return s.Store.UsedToken(ctx, s.Tenant.ID, t.ID, s.now())
	}
	return nil
}

// confirmed is for changes where a person signs in once more. A token has no login;
// its permission is the consent.
func (s *Server) confirmed(q *request) error {
	if q.program {
		return nil
	}
	return s.fresh(q)
}

// alsoNeeds is for requests that give somebody access to existing profiles. A
// token must not get keys in a roundabout way that it can't read directly.
func alsoNeeds(q *request, scope string) error {
	if q.program && !slices.Contains(q.scopes, scope) {
		return problem{Status: http.StatusForbidden, Code: "scope_missing", Params: map[string]any{"scope": scope}}
	}
	return nil
}

// notAdmins keeps tokens away from the accounts of admins. Otherwise a token for
// people would be as good as one for everything.
func notAdmins(q *request, roles ...string) error {
	if q.program && slices.Contains(roles, "admin") {
		return needsPerson
	}
	return nil
}

type tokenOut struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Scopes     []string   `json:"scopes"`
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
}

func showToken(t store.Token) tokenOut {
	return tokenOut{t.ID, t.Name, t.Scopes, t.CreatedBy, t.CreatedAt, t.ExpiresAt, t.LastUsedAt}
}

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request, _ *request) error {
	ts, err := s.Store.Tokens(r.Context(), s.Tenant.ID)
	if err != nil {
		return err
	}
	out := []tokenOut{}
	for _, t := range ts {
		out = append(out, showToken(t))
	}
	return reply(w, r, http.StatusOK, out)
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request, q *request) error {
	var in struct {
		Name      string    `json:"name"`
		Scopes    []string  `json:"scopes"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := read(r, &in); err != nil {
		return err
	}
	if err := s.fresh(q); err != nil {
		return err
	}
	if err := checkName("name", in.Name); err != nil {
		return err
	}
	if len(in.Scopes) == 0 {
		return invalid("scopes", "required")
	}
	slices.Sort(in.Scopes)
	in.Scopes = slices.Compact(in.Scopes)
	for _, x := range in.Scopes {
		if !knownScope(x) {
			return invalid("scopes", "not_one_of")
		}
	}
	now := s.now()
	if !in.ExpiresAt.After(now) {
		return invalid("expires_at", "in_the_past")
	}
	if in.ExpiresAt.Sub(now) > tokenLongest {
		return invalid("expires_at", "at_most_a_year")
	}
	have, err := s.Store.Tokens(r.Context(), s.Tenant.ID)
	if err != nil {
		return err
	}
	if len(have) >= maxTokens {
		return invalid("name", "too_many")
	}
	t := store.Token{ID: ids.New(), Name: strings.TrimSpace(in.Name), Scopes: in.Scopes, CreatedBy: q.user.Name, CreatedAt: now.UTC(), ExpiresAt: in.ExpiresAt.UTC()}
	value := tokenPrefix + ids.Token()
	c := by(q.user, q, "token.created", t.ID)
	c.Detail = map[string]any{"name": t.Name, "scopes": t.Scopes, "expires_at": t.ExpiresAt}
	if err := s.Store.CreateToken(r.Context(), s.Tenant.ID, t, value, c); err != nil {
		return err
	}
	return reply(w, r, http.StatusCreated, map[string]any{"token": showToken(t), "value": value})
}

func knownScope(x string) bool {
	for _, y := range scopes {
		if x == y {
			return true
		}
	}
	return false
}

func (s *Server) deleteToken(w http.ResponseWriter, r *http.Request, q *request) error {
	id := r.PathValue("token_id")
	c := by(q.user, q, "token.withdrawn", id)
	ts, err := s.Store.Tokens(r.Context(), s.Tenant.ID)
	if err != nil {
		return err
	}
	for _, t := range ts {
		if t.ID == id {
			c.Detail = map[string]any{"name": t.Name}
		}
	}
	if err := s.Store.DeleteToken(r.Context(), s.Tenant.ID, id, c); err != nil {
		return orNotFound(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
