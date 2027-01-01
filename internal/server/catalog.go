// SPDX-License-Identifier: MPL-2.0

package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"hidvedo/internal/ids"
	"hidvedo/internal/profile"
	"hidvedo/internal/store"
	"hidvedo/internal/tlscert"
	"hidvedo/internal/visitor"
)

// Version of this program.
const Version = "0.0.2"

type networkIO struct {
	ID     string `json:"id"`
	HostID string `json:"host_id"`
	Name   string `json:"name"`
	Range  string `json:"range"`
}

func (s *Server) listNetworks(w http.ResponseWriter, r *http.Request, _ *request) error {
	ns, err := s.Store.Networks(r.Context(), s.Tenant.ID)
	if err != nil {
		return err
	}
	out := []networkIO{}
	for _, n := range ns {
		out = append(out, networkIO(n))
	}
	return reply(w, r, http.StatusOK, out)
}

func changed(err error) error {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return notFound
	case errors.Is(err, store.ErrConflict):
		return problem{Status: http.StatusConflict, Code: "already_exists"}
	}
	return err
}

func removed(err error) error {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return notFound
	case errors.Is(err, store.ErrConflict):
		return problem{Status: http.StatusConflict, Code: "still_used"}
	}
	return err
}

func (s *Server) putNetwork(w http.ResponseWriter, r *http.Request, q *request) error {
	var in struct {
		HostID string `json:"host_id"`
		Name   string `json:"name"`
		Range  string `json:"range"`
	}
	if err := read(r, &in); err != nil {
		return err
	}
	if err := checkName("name", in.Name); err != nil {
		return err
	}
	rng, ok := profile.ValidNetwork(in.Range)
	if !ok {
		return invalid("range", "range_invalid")
	}
	n := store.Network{ID: r.PathValue("network_id"), Name: strings.TrimSpace(in.Name), Range: rng}
	status, action := http.StatusOK, "network.changed"
	if n.ID == "" {
		n.ID, status, action = ids.New(), http.StatusCreated, "network.added"
	}
	c := by(q.user, q, action, n.ID)
	c.Detail = map[string]any{"name": n.Name, "range": n.Range}
	unlock := s.oneAtATime()
	defer unlock()
	before := ""
	if status == http.StatusOK {
		ns, err := s.Store.Networks(r.Context(), s.Tenant.ID)
		x := slices.IndexFunc(ns, func(o store.Network) bool { return o.ID == n.ID })
		if err != nil || x < 0 {
			return errors.Join(err, notFound)
		}
		before = ns[x].HostID
	}
	var err error
	if n.HostID, err = s.behindHost(r.Context(), in.HostID, before); err != nil {
		return err
	}
	if err := s.Store.PutNetwork(r.Context(), s.Tenant.ID, n, status == http.StatusCreated, c); err != nil {
		return changed(err)
	}
	s.soon()
	return reply(w, r, status, networkIO(n))
}

// behindHost says which server leads to a network or service. That can't change
// later: devices of the old one may already have it in their profiles.
func (s *Server) behindHost(ctx context.Context, want, before string) (string, error) {
	if before != "" {
		if want != "" && want != before {
			return "", invalid("host_id", "host_fixed")
		}
		return before, nil
	}
	h, err := s.pickHost(ctx, want)
	return h.ID, err
}

func (s *Server) deleteNetwork(w http.ResponseWriter, r *http.Request, q *request) error {
	id := r.PathValue("network_id")
	if err := s.Store.DeleteNetwork(r.Context(), s.Tenant.ID, id, by(q.user, q, "network.removed", id)); err != nil {
		return removed(err)
	}
	s.soon()
	w.WriteHeader(http.StatusNoContent)
	return nil
}

type serviceOut struct {
	ID       string `json:"id"`
	HostID   string `json:"host_id"`
	Name     string `json:"name"`
	Address  string `json:"address"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Source   string `json:"source"`
}

func (s *Server) listServices(w http.ResponseWriter, r *http.Request, _ *request) error {
	vs, err := s.Store.Services(r.Context(), s.Tenant.ID)
	if err != nil {
		return err
	}
	out := []serviceOut{}
	for _, v := range vs {
		out = append(out, serviceOut(v))
	}
	return reply(w, r, http.StatusOK, out)
}

func (s *Server) putService(w http.ResponseWriter, r *http.Request, q *request) error {
	var in struct {
		HostID   string `json:"host_id"`
		Name     string `json:"name"`
		Address  string `json:"address"`
		Protocol string `json:"protocol"`
		Port     int    `json:"port"`
	}
	if err := read(r, &in); err != nil {
		return err
	}
	if err := checkName("name", in.Name); err != nil {
		return err
	}
	a, err := netip.ParseAddr(strings.TrimSpace(in.Address))
	switch {
	case err != nil || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast():
		return invalid("address", "address_invalid")
	case a.IsLoopback():
		return invalid("address", "only_local")
	case in.Protocol != "tcp" && in.Protocol != "udp":
		return invalid("protocol", "not_one_of")
	case in.Port < 1 || in.Port > 65535:
		return invalid("port", "not_one_of")
	}
	v := store.Service{ID: r.PathValue("service_id"), Name: strings.TrimSpace(in.Name), Address: a.Unmap().String(), Protocol: in.Protocol, Port: in.Port, Source: "manual"}
	status, action := http.StatusOK, "service.changed"
	if v.ID == "" {
		v.ID, status, action = ids.New(), http.StatusCreated, "service.added"
	}
	c := by(q.user, q, action, v.ID)
	c.Detail = map[string]any{"name": v.Name, "address": v.Address, "protocol": v.Protocol, "port": v.Port}
	unlock := s.oneAtATime()
	defer unlock()
	// Otherwise a wrong digit would send the traffic for a stranger's address into the tunnel.
	before := ""
	if status == http.StatusOK {
		vs, err := s.Store.Services(r.Context(), s.Tenant.ID)
		x := slices.IndexFunc(vs, func(o store.Service) bool { return o.ID == v.ID })
		if err != nil || x < 0 {
			return errors.Join(err, notFound)
		}
		before = vs[x].HostID
	}
	if v.HostID, err = s.behindHost(r.Context(), in.HostID, before); err != nil {
		return err
	}
	networks, err := s.networks(r.Context(), v.HostID)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(networks, func(n store.Network) bool {
		p, err := netip.ParsePrefix(n.Range)
		return err == nil && p.Contains(a.Unmap())
	}) {
		return invalid("address", "outside_networks")
	}
	if err := s.Store.PutService(r.Context(), s.Tenant.ID, v, status == http.StatusCreated, c); err != nil {
		return changed(err)
	}
	s.soon()
	return reply(w, r, status, serviceOut(v))
}

func (s *Server) deleteService(w http.ResponseWriter, r *http.Request, q *request) error {
	id := r.PathValue("service_id")
	if err := s.Store.DeleteService(r.Context(), s.Tenant.ID, id, by(q.user, q, "service.removed", id)); err != nil {
		return removed(err)
	}
	s.soon()
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) listChanges(w http.ResponseWriter, r *http.Request, q *request) error {
	v, n := r.URL.Query(), pageSize(r)
	record := v.Get("record_id")
	if q.user.Role != "admin" {
		// People can see what happened with their own devices, also if an admin
		// opened a profile.
		p, err := s.Store.Peer(r.Context(), s.Tenant.ID, record)
		if err != nil {
			return orNotFound(err)
		}
		if yes, err := s.maySee(r.Context(), q.user, p); err != nil || !yes {
			return errors.Join(notFound, err)
		}
	}
	es, err := s.Store.Changes(r.Context(), s.Tenant.ID, record, v.Get("cursor"), n+1)
	if err != nil {
		return err
	}
	var next *string
	if len(es) > n {
		es = es[:n]
		next = &es[n-1].ID
	}
	out := []any{}
	for _, e := range es {
		actor := map[string]any{"type": e.ActorType, "name": e.ActorName}
		if q.user.Role == "admin" {
			actor["address"] = e.Address
		}
		out = append(out, map[string]any{"id": e.ID, "at": e.At, "actor": actor, "action": e.Action, "record_id": e.RecordID, "after": e.Detail})
	}
	return reply(w, r, http.StatusOK, map[string]any{"items": out, "next_cursor": next})
}

type part struct {
	Name    string       `json:"name"`
	Server  string       `json:"server,omitempty"` // for the agent, if there are several
	State   string       `json:"state"`
	Notice  *noticeOut   `json:"notice,omitempty"`
	Details []store.Fact `json:"details,omitempty"` // only for people, not for programs
}

// certificateFacts says who does the encryption of this page. The name of a
// proxy isn't known here: it only tells the browser.
func (s *Server) certificateFacts(r *http.Request) (out []store.Fact) {
	add := func(name, value string) { out = append(out, store.Fact{Name: name, Value: value}) }
	switch {
	case s.PlainHTTP && s.secure():
		add("encrypted_by", "proxy")
		add("address", s.PublicURL)
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		if from := visitor.Addr(&http.Request{RemoteAddr: r.RemoteAddr}, nil); host != "" && from != visitor.Addr(r, s.TrustedProxies) {
			add("proxy_address", from)
		}
	case !s.PlainHTTP && s.Cert != nil:
		c := s.Cert()
		if s.CertFile == "" {
			add("encrypted_by", "generated")
		} else {
			add("encrypted_by", "files")
			add("file", s.CertFile)
		}
		names := slices.Clone(c.DNSNames)
		for _, ip := range c.IPAddresses {
			names = append(names, ip.String())
		}
		add("names", strings.Join(names, ", "))
		add("valid_until", c.NotAfter.UTC().Format(time.RFC3339))
		add("fingerprint", tlscert.Fingerprint(c))
	}
	return out
}

func (s *Server) getStatus(w http.ResponseWriter, r *http.Request, q *request) error {
	parts := []part{{Name: "database", State: "ok"}}
	add := func(name, state, code string) {
		p := part{Name: name, State: state}
		if code != "" {
			n := note(code, nil)
			p.Notice = &n
		}
		parts = append(parts, p)
	}
	switch n := s.secrets.Load(); {
	case n.Mode == modeNone:
		add("secret_store", "off", "")
	case !n.chosen:
		add("secret_store", "warning", "store_not_chosen")
	case n.Mode == modeManager:
		if n.vault == nil {
			add("secret_store", "error", "secret_store_unavailable")
		} else if err := n.vault.Ping(r.Context()); err != nil {
			add("secret_store", "error", "secret_store_unavailable")
		} else {
			add("secret_store", "ok", "")
		}
	default:
		add("secret_store", "ok", "")
	}
	hs, err := s.hosts(r.Context())
	if err != nil {
		return err
	}
	for _, h := range hs {
		switch st, err := s.live(r.Context(), h.ID, false); {
		case h.Remote && h.AgentKey == "":
			add("agent", "off", "agent_not_joined")
		case err != nil:
			add("agent", "error", "agent_offline")
		case !st.Permissions["change"]:
			add("agent", "warning", "change_not_permitted")
		case s.guestsOpen(r.Context(), h.ID):
			add("agent", "warning", "guests_open")
		default:
			add("agent", "ok", "")
		}
		if len(hs) > 1 {
			parts[len(parts)-1].Server = h.Name
		}
	}
	switch {
	case s.PlainHTTP && s.secure():
		add("certificate", "ok", "https_by_proxy")
	case s.PlainHTTP:
		add("certificate", "warning", "plain_http")
	case s.Cert != nil && s.Cert().NotAfter.Before(s.now().Add(21*24*time.Hour)):
		add("certificate", "warning", "certificate_ends_soon")
	default:
		add("certificate", "ok", "")
	}
	if !q.program {
		parts[0].Details, parts[len(parts)-1].Details = s.Store.Where(), s.certificateFacts(r)
	}
	if l := s.service.Load(); l == nil {
		add("login_service", "off", "")
	} else if _, err := l.get(r.Context()); err != nil {
		add("login_service", "error", "login_service_unavailable")
	} else {
		add("login_service", "ok", "")
	}
	return reply(w, r, http.StatusOK, map[string]any{"version": Version, "parts": parts})
}
