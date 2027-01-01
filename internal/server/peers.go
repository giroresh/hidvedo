// SPDX-License-Identifier: MPL-2.0

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"hidvedo/internal/agent"
	"hidvedo/internal/agentapi"
	"hidvedo/internal/ids"
	"hidvedo/internal/profile"
	"hidvedo/internal/store"
	"hidvedo/internal/wgconf"
	"hidvedo/internal/wgstate"
)

const (
	connectedFor = 3 * time.Minute     // WireGuard makes a new handshake at least this often
	blockedFor   = 30 * 24 * time.Hour // addresses of removed devices
)

var notFound = problem{Status: http.StatusNotFound, Code: "not_found"}

func orNotFound(err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return notFound
	}
	return err
}

// oneAtATime makes changes wait for each other, so that two people never get
// the same address and the agent always sees the newest file.
func (s *Server) oneAtATime() (unlock func()) {
	s.changeLock <- struct{}{}
	return func() { <-s.changeLock }
}

func report(st *agent.State, name string) *agent.Report {
	if st != nil {
		for _, r := range st.Interfaces {
			if r.Name == name {
				return r
			}
		}
	}
	return nil
}

func running(r *agent.Report, key string) *wgstate.Peer {
	if r != nil && r.Running != nil {
		for i := range r.Running.Peers {
			if r.Running.Peers[i].PublicKey == key {
				return &r.Running.Peers[i]
			}
		}
	}
	return nil
}

// apply lets the agent do something. byHand is what an admin can run instead.
func (s *Server) apply(ctx context.Context, i store.Interface, byHand string, x ...agent.Action) error {
	st, err := s.live(ctx, i.HostID, true)
	if err != nil {
		return agentProblem(err)
	}
	r := report(st, i.Name)
	if r == nil {
		return problem{Status: http.StatusConflict, Code: "interface_not_managed"}
	}
	if !st.Permissions["change"] {
		return problem{Status: http.StatusConflict, Code: "change_not_permitted", Params: map[string]any{"command": byHand}}
	}
	if r.File == nil {
		return problem{Status: http.StatusConflict, Code: "file_unreadable"}
	}
	err = s.agent(ctx, i.HostID).Change(ctx, i.Name, agent.Change{FileHash: r.File.Hash, Actions: x})
	s.stale(i.HostID)
	return agentProblem(err)
}

func agentProblem(err error) error {
	var no agentapi.Refused
	switch {
	case errors.As(err, &no):
		p := problem{Status: http.StatusConflict, Code: no.Code, Params: map[string]any{}}
		for k, v := range no.Params {
			p.Params[k] = v
		}
		return p
	case errors.Is(err, agentapi.ErrOffline):
		return errors.Join(problem{Status: http.StatusServiceUnavailable, Code: "agent_offline"}, err)
	}
	return err
}

type ownerOut struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

type accessIO struct {
	Mode       string   `json:"mode"`
	NetworkIDs []string `json:"network_ids,omitempty"`
	ServiceIDs []string `json:"service_ids,omitempty"`
}

type profileOut struct {
	Version     int        `json:"version"`
	Stored      bool       `json:"stored"`
	SecretPath  *string    `json:"secret_path"`
	NeedsImport bool       `json:"needs_import"`
	Reasons     []string   `json:"reasons"`
	DeliveredAt *time.Time `json:"delivered_at"`
	ConfirmedAt *time.Time `json:"confirmed_at"`
}

type peerOut struct {
	ID            string     `json:"id"`
	ExternalID    *string    `json:"external_id"`
	InterfaceID   string     `json:"interface_id"`
	Kind          string     `json:"kind"`
	Name          string     `json:"name"`
	Owner         *ownerOut  `json:"owner,omitempty"`
	Access        *accessIO  `json:"access,omitempty"`
	PublicKey     string     `json:"public_key"`
	KeyOrigin     string     `json:"key_origin"`
	Addresses     []string   `json:"addresses"`
	Behind        []string   `json:"routed_networks,omitempty"`
	OneWay        bool       `json:"one_way,omitempty"`
	Enforce       bool       `json:"enforce,omitempty"`
	Keepalive     int        `json:"persistent_keepalive"`
	State         string     `json:"state"`
	PausedBy      string     `json:"paused_by,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at"`
	LastHandshake *time.Time `json:"last_handshake"`
	CreatedAt     time.Time  `json:"created_at"`
	Profile       profileOut `json:"profile"`
	HeldBack      *bool      `json:"held_back,omitempty"` // only guests: the firewall enforces the list
}

func (s *Server) showPeer(p store.Peer) peerOut {
	o := peerOut{ID: p.ID, InterfaceID: p.InterfaceID, Kind: p.Kind, Name: p.Name, PublicKey: p.PublicKey, KeyOrigin: p.KeyOrigin, Addresses: own(p), Behind: behind(p), OneWay: p.OneWay, Enforce: p.Enforce, Keepalive: p.Keepalive,
		State: p.State, PausedBy: p.PausedBy, ExpiresAt: p.ExpiresAt, LastHandshake: p.LastHandshake, CreatedAt: p.CreatedAt,
		Profile: profileOut{Version: p.ProfileVersion, Stored: p.SecretPlace != "", Reasons: []string{}, DeliveredAt: p.DeliveredAt, ConfirmedAt: p.ConfirmedAt}}
	if isRestricted(p) {
		held := s.heldBack(p)
		o.HeldBack = &held
	}
	if p.ExternalID != "" {
		o.ExternalID = &p.ExternalID
	}
	if p.OwnerID != "" {
		o.Owner = &ownerOut{"user", p.OwnerID}
	} else if p.GroupID != "" {
		o.Owner = &ownerOut{"group", p.GroupID}
	}
	if p.AccessMode != "" {
		o.Access = &accessIO{p.AccessMode, p.NetworkIDs, p.ServiceIDs}
	}
	if p.State != "waiting" && (p.ProfileVersion > p.ConfirmedVersion || p.ProfileVersion == 0 && len(p.ProfileReasons) > 0) {
		o.Profile.NeedsImport, o.Profile.Reasons = true, p.ProfileReasons
	}
	if v := s.secrets.Load().vault; p.SecretPlace == "manager" && v != nil {
		path := v.Show(p.SecretPath)
		o.Profile.SecretPath = &path
	}
	return o
}

func etag(p store.Peer) string { return `"` + strconv.Itoa(p.Version) + `"` }

func (s *Server) replyPeer(w http.ResponseWriter, r *http.Request, id string) error {
	p, err := s.Store.Peer(r.Context(), s.Tenant.ID, id)
	if err != nil {
		return orNotFound(err)
	}
	w.Header().Set("ETag", etag(p))
	return reply(w, r, http.StatusOK, s.showPeer(p))
}

// peer finds the device of a request. For others, somebody's device doesn't exist.
func (s *Server) peer(r *http.Request, q *request) (p store.Peer, i store.Interface, err error) {
	if p, err = s.Store.Peer(r.Context(), s.Tenant.ID, r.PathValue("peer_id")); err != nil {
		return p, i, orNotFound(err)
	}
	if yes, err := s.maySee(r.Context(), q.user, p); err != nil || !yes {
		return p, i, errors.Join(notFound, err)
	}
	i, err = s.Store.Interface(r.Context(), s.Tenant.ID, p.InterfaceID)
	return p, i, err
}

func (s *Server) maySee(ctx context.Context, u store.User, p store.Peer) (bool, error) {
	if u.Role == "admin" || p.OwnerID == u.ID {
		return true, nil
	}
	if p.GroupID == "" {
		return false, nil
	}
	return s.Store.InGroup(ctx, s.Tenant.ID, p.GroupID, u.ID)
}

func pageSize(r *http.Request) int {
	if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && n >= 1 && n <= 200 {
		return n
	}
	return 50
}

func (s *Server) listPeers(w http.ResponseWriter, r *http.Request, q *request) error {
	v, n := r.URL.Query(), pageSize(r)
	f := store.PeerFilter{InterfaceID: v.Get("interface_id"), Kind: v.Get("kind"), State: v.Get("state"), OwnerID: v.Get("owner_id"), GroupID: v.Get("group_id"), Search: v.Get("q"), After: v.Get("cursor"), NeedsImport: v.Get("needs_import") == "true", Limit: n + 1}
	if q.user.Role != "admin" {
		f.VisibleTo = q.user.ID
	}
	ps, err := s.Store.Peers(r.Context(), s.Tenant.ID, f)
	if err != nil {
		return err
	}
	var next *string
	if len(ps) > n {
		ps = ps[:n]
		next = &ps[n-1].ID
	}
	// The list also works without the agent, only without the newest times.
	if _, err := s.heardAll(r.Context(), ps); err != nil {
		return err
	}
	out := []peerOut{}
	for _, p := range ps {
		out = append(out, s.showPeer(p))
	}
	return reply(w, r, http.StatusOK, map[string]any{"items": out, "next_cursor": next})
}

// heardAll does that for all servers that answer, and tells which ones don't.
func (s *Server) heardAll(ctx context.Context, ps []store.Peer) (offline, err error) {
	hs, err := s.Store.Hosts(ctx, s.Tenant.ID)
	if err != nil {
		return nil, err
	}
	is, err := s.Store.Interfaces(ctx, s.Tenant.ID)
	if err != nil {
		return nil, err
	}
	for _, h := range hs {
		if !slices.ContainsFunc(is, func(i store.Interface) bool { return i.HostID == h.ID }) {
			continue
		}
		st, err := s.live(ctx, h.ID, false)
		if err != nil {
			offline = errors.Join(offline, fmt.Errorf("%s: %w", h.Name, err))
		} else if err := s.heard(ctx, h.ID, st, ps); err != nil {
			return nil, err
		}
	}
	return offline, nil
}

// heard takes over the last handshakes. The first one of a new key proves that
// the device has its profile.
func (s *Server) heard(ctx context.Context, host string, st *agent.State, ps []store.Peer) error {
	is, err := s.Store.Interfaces(ctx, s.Tenant.ID)
	if err != nil {
		return err
	}
	names := map[string]string{}
	for _, i := range is {
		if i.HostID == host { // another server may have the same key on an interface with the same name
			names[i.ID] = i.Name
		}
	}
	for n := range ps {
		p := &ps[n]
		live := running(report(st, names[p.InterfaceID]), p.PublicKey)
		if live == nil || live.LastHandshake == nil {
			continue
		}
		at := *live.LastHandshake
		if p.State == "waiting" {
			now := s.now()
			p.State, p.LastHandshake, p.ConfirmedVersion, p.ConfirmedAt, p.ProfileReasons = "active", &at, p.ProfileVersion, &now, nil
			c := store.Change{ActorType: "system", ActorName: "agent", Action: "peer.connected", RecordID: p.ID, Detail: map[string]any{"name": p.Name}}
			if err := s.Store.Connected(ctx, s.Tenant.ID, *p, at, now, c); err != nil {
				return err
			}
			continue
		}
		// An imported device that connects again has the new key or port.
		if p.ProfileVersion == 0 && len(p.ProfileReasons) > 0 && (p.LastHandshake == nil || at.After(*p.LastHandshake)) {
			p.LastHandshake, p.ProfileReasons = &at, nil
			if err := s.Store.Connected(ctx, s.Tenant.ID, *p, at, s.now(), store.Change{}); err != nil {
				return err
			}
			continue
		}
		if p.LastHandshake == nil || at.Sub(*p.LastHandshake) > time.Minute {
			if err := s.Store.Heard(ctx, s.Tenant.ID, *p, at); err != nil {
				return err
			}
		}
		p.LastHandshake = &at
	}
	return nil
}

func (s *Server) getPeer(w http.ResponseWriter, r *http.Request, q *request) error {
	p, _, err := s.peer(r, q)
	if err != nil {
		return err
	}
	return s.replyPeer(w, r, p.ID)
}

type keyInput struct {
	Origin     string `json:"origin"`
	PublicKey  string `json:"public_key"`
	PrivateKey string `json:"private_key"`
}

// takeKeys makes or checks the keys of a device.
func (s *Server) takeKeys(in keyInput, preshared bool) (public string, k keys, err error) {
	if preshared {
		k.Preshared = profile.NewPresharedKey()
	}
	switch in.Origin {
	case "server":
		if s.secrets.Load().Mode == modeNone {
			return "", k, invalid("key.origin", "key_storage_disabled")
		}
		if in.PublicKey != "" || in.PrivateKey != "" {
			return "", k, invalid("key.origin", "not_one_of")
		}
		k.Private, public, err = profile.NewKeys()
		return public, k, err
	case "browser", "device":
		if !wgconf.ValidKey(in.PublicKey) {
			return "", k, invalid("key.public_key", "not_a_key")
		}
		if in.PrivateKey != "" {
			if in.Origin == "browser" || s.secrets.Load().Mode == modeNone {
				return "", k, invalid("key.private_key", "key_storage_disabled")
			}
			if pub, ok := profile.PublicKey(in.PrivateKey); !ok || pub != in.PublicKey {
				return "", k, invalid("key.private_key", "keys_do_not_match")
			}
			k.Private = in.PrivateKey
		}
		return in.PublicKey, k, nil
	}
	return "", k, invalid("key.origin", "not_one_of")
}

// setAccess checks what a device may reach.
func (s *Server) setAccess(ctx context.Context, p *store.Peer, a accessIO) error {
	switch a.Mode {
	case "everything":
		p.AccessMode, p.NetworkIDs, p.ServiceIDs = a.Mode, nil, nil
		return nil
	case "selected":
	default:
		return invalid("access.mode", "not_one_of")
	}
	if len(a.NetworkIDs)+len(a.ServiceIDs) == 0 {
		return invalid("access", "nothing_chosen")
	}
	i, err := s.Store.Interface(ctx, s.Tenant.ID, p.InterfaceID)
	if err != nil {
		return err
	}
	ns, vs, err := s.reachable(ctx, i.HostID)
	if err != nil {
		return err
	}
	for _, id := range a.NetworkIDs {
		if !slices.ContainsFunc(ns, func(n store.Network) bool { return n.ID == id }) {
			return invalid("access.network_ids", "not_one_of")
		}
	}
	for _, id := range a.ServiceIDs {
		if !slices.ContainsFunc(vs, func(v store.Service) bool { return v.ID == id }) {
			return invalid("access.service_ids", "not_one_of")
		}
	}
	slices.Sort(a.NetworkIDs)
	slices.Sort(a.ServiceIDs)
	p.AccessMode, p.NetworkIDs, p.ServiceIDs = a.Mode, slices.Compact(a.NetworkIDs), slices.Compact(a.ServiceIDs)
	return nil
}

// reachable lists what is behind a server.
func (s *Server) reachable(ctx context.Context, host string) ([]store.Network, []store.Service, error) {
	ns, err := s.networks(ctx, host)
	if err != nil {
		return nil, nil, err
	}
	vs, err := s.Store.Services(ctx, s.Tenant.ID)
	return ns, slices.DeleteFunc(vs, func(v store.Service) bool { return v.HostID != host }), err
}

func (s *Server) networks(ctx context.Context, host string) ([]store.Network, error) {
	ns, err := s.Store.Networks(ctx, s.Tenant.ID)
	return slices.DeleteFunc(ns, func(n store.Network) bool { return n.HostID != host }), err
}

// profileOf works out the profile without keys.
func (s *Server) profileOf(ctx context.Context, p store.Peer, i store.Interface) (profile.Profile, error) {
	ns, vs, err := s.reachable(ctx, i.HostID)
	if err != nil {
		return profile.Profile{}, err
	}
	tunnels := ranges(i.Addresses)
	var ranges []string
	for _, n := range ns {
		if mayReach(p, n.Range, slices.Contains(p.NetworkIDs, n.ID)) {
			ranges = append(ranges, n.Range)
		}
	}
	for _, v := range vs {
		if mayReach(p, v.Address, slices.Contains(p.ServiceIDs, v.ID)) {
			if r, ok := profile.ValidNetwork(v.Address); ok {
				ranges = append(ranges, r)
			}
		}
	}
	if p.Kind == "network" {
		// Our devices ask from there, so the answers must find the way back.
		ranges = append(ranges, tunnels...)
	}
	var dns []string
	if usesDNS(p) {
		dns = i.DNS
		ranges = append(ranges, tunnelDNS(i, ns)...)
	}
	return profile.Profile{Addresses: slices.Sorted(slices.Values(own(p))), DNS: dns, ServerPublicKey: i.PublicKey, Endpoint: i.Endpoint, AllowedIPs: profile.Merge(ranges), Keepalive: p.Keepalive}, nil
}

// usesDNS says whether the DNS servers of the interface belong into the profile.
// Apps then ask them for all names. That is not what a server should do.
func usesDNS(p store.Peer) bool { return p.Kind != "server" && p.Kind != "network" }

// tunnelDNS returns the DNS servers that are behind the tunnel. Without a way to
// them, a device would find no name at all. Public ones are reached as before.
func tunnelDNS(i store.Interface, ns []store.Network) (out []string) {
	inside := ranges(i.Addresses)
	for _, n := range ns {
		inside = append(inside, n.Range)
	}
	for _, d := range i.DNS {
		a, err := netip.ParseAddr(d)
		if err != nil {
			continue
		}
		if a.IsPrivate() || slices.ContainsFunc(inside, func(r string) bool { p, err := netip.ParsePrefix(r); return err == nil && p.Contains(a) }) {
			out = append(out, netip.PrefixFrom(a, a.BitLen()).String())
		}
	}
	return out
}

// setOwner gives a device to a person or a group.
func (s *Server) setOwner(ctx context.Context, p *store.Peer, o *ownerOut) error {
	if o == nil {
		return invalid("owner", "required")
	}
	switch o.Type {
	case "user":
		u, err := s.Store.User(ctx, s.Tenant.ID, o.ID)
		if errors.Is(err, store.ErrNotFound) || err == nil && u.State != "active" {
			return invalid("owner.id", "not_one_of")
		}
		p.OwnerID, p.GroupID = o.ID, ""
		return err
	case "group":
		_, err := s.Store.Group(ctx, s.Tenant.ID, o.ID)
		if errors.Is(err, store.ErrNotFound) {
			return invalid("owner.id", "not_one_of")
		}
		p.OwnerID, p.GroupID = "", o.ID
		return err
	}
	return invalid("owner.type", "not_one_of")
}

// keepalive in seconds: a device reports at once, not only when an app uses the tunnel.
const keepalive = 25

type byHand struct {
	File    string `json:"file"`
	Section string `json:"section"`
	Command string `json:"command"`
}

func (s *Server) createPeer(w http.ResponseWriter, r *http.Request, q *request) error {
	var in struct {
		ExternalID  string     `json:"external_id"`
		InterfaceID string     `json:"interface_id"`
		Kind        string     `json:"kind"`
		Name        string     `json:"name"`
		Owner       *ownerOut  `json:"owner"`
		Access      accessIO   `json:"access"`
		Key         keyInput   `json:"key"`
		Addresses   []string   `json:"addresses"`
		Behind      []string   `json:"routed_networks"`
		OneWay      bool       `json:"one_way"`
		Enforce     bool       `json:"enforce"`
		Preshared   *bool      `json:"use_preshared_key"`
		Keepalive   *int       `json:"persistent_keepalive"`
		ExpiresAt   *time.Time `json:"expires_at"`
	}
	if err := read(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	unlock := s.oneAtATime()
	defer unlock()
	i, err := s.Store.Interface(ctx, s.Tenant.ID, in.InterfaceID)
	if errors.Is(err, store.ErrNotFound) {
		return invalid("interface_id", "not_one_of")
	}
	if err != nil {
		return err
	}
	if err := checkName("name", in.Name); err != nil {
		return err
	}
	if !slices.Contains([]string{"phone", "computer", "server", "guest", "network"}, in.Kind) {
		return invalid("kind", "not_one_of")
	}
	p := store.Peer{ID: ids.New(), InterfaceID: i.ID, Kind: in.Kind, Name: wgconf.CleanName(in.Name), ExternalID: in.ExternalID, State: "waiting", KeyOrigin: in.Key.Origin, Keepalive: keepalive, ExpiresAt: in.ExpiresAt, OneWay: in.OneWay, Enforce: in.Enforce && !always(in.Kind), ProfileVersion: 1, Version: 1, CreatedAt: s.now().UTC()}
	if !validExternalID(in.ExternalID) {
		return invalid("external_id", "invalid_characters")
	}
	if in.Keepalive != nil {
		p.Keepalive = *in.Keepalive
	}
	if p.Keepalive < 0 || p.Keepalive > 65535 {
		return invalid("persistent_keepalive", "not_one_of")
	}
	if p.ExpiresAt != nil && !p.ExpiresAt.After(s.now()) {
		return invalid("expires_at", "in_the_past")
	}
	if err := s.setOwner(ctx, &p, in.Owner); err != nil {
		return err
	}
	if err := s.setAccess(ctx, &p, in.Access); err != nil {
		return err
	}
	var k keys
	if p.PublicKey, k, err = s.takeKeys(in.Key, in.Preshared == nil || *in.Preshared); err != nil {
		return err
	}
	st, err := s.live(ctx, i.HostID, true)
	if err != nil {
		return agentProblem(err)
	}
	rep := report(st, i.Name)
	if rep == nil {
		return problem{Status: http.StatusConflict, Code: "interface_not_managed"}
	}
	if err := s.keyIsFree(ctx, i, rep, p.PublicKey); err != nil {
		return err
	}
	if p.Addresses, err = s.pickAddresses(ctx, i, st, in.Addresses); err != nil {
		return err
	}
	nets, err := s.pickNetworks(ctx, i, st, p, in.Behind)
	if err != nil {
		return err
	}
	p.Addresses = append(p.Addresses, nets...)
	if err := s.checkEnforce(ctx, q, p); err != nil {
		return err
	}
	pr, err := s.profileOf(ctx, p, i)
	if err != nil {
		return err
	}
	if err := pr.Check(); err != nil {
		return problem{Status: http.StatusConflict, Code: err.Error()}
	}
	p.ProfileHash = pr.Hash()
	if r.URL.Query().Get("dry_run") == "true" {
		return reply(w, r, http.StatusOK, map[string]any{"changed": true, "peer": s.showPeer(p)})
	}

	sealed, err := s.keep(ctx, &p, k, pr)
	if err != nil {
		return err
	}
	c := by(q.user, q, "peer.created", p.ID)
	c.Detail = map[string]any{"name": p.Name, "addresses": p.Addresses, "public_key": p.PublicKey}
	if err := s.Store.CreatePeer(ctx, s.Tenant.ID, p, sealed, c); err != nil {
		s.forgetSecret(p)
		if errors.Is(err, store.ErrConflict) {
			return problem{Status: http.StatusConflict, Code: "already_exists"}
		}
		return err
	}
	out := map[string]any{"changed": true}
	if isRestricted(p) {
		// First the rules, then the access.
		if err := s.syncGuests(ctx, i); err != nil {
			c := store.Change{ActorType: "system", ActorName: "server", Action: "peer.not_created", RecordID: p.ID, Detail: map[string]any{"name": p.Name}}
			return errors.Join(err, s.Store.DeletePeer(context.WithoutCancel(ctx), s.Tenant.ID, p.ID, time.Unix(0, 0), c))
		}
	}
	if st.Permissions["change"] {
		if err := s.apply(ctx, i, "", agent.Action{Do: "add", PublicKey: p.PublicKey, PresharedKey: k.Preshared, AllowedIPs: own(p), Networks: behind(p), Name: p.Name}); err != nil {
			c := store.Change{ActorType: "system", ActorName: "server", Action: "peer.not_created", RecordID: p.ID, Detail: map[string]any{"name": p.Name}}
			// Nothing was given to anyone yet, so the address is free at once.
			return errors.Join(err, s.Store.DeletePeer(context.WithoutCancel(ctx), s.Tenant.ID, p.ID, time.Unix(0, 0), c))
		}
	} else {
		o := wgconf.Settings{PublicKey: p.PublicKey, PresharedKey: k.Preshared, AllowedIPs: p.Addresses}
		cmd := "wg set " + i.Name + " peer " + p.PublicKey + " allowed-ips " + strings.Join(p.Addresses, ",")
		if k.Preshared != "" {
			cmd += " preshared-key /dev/stdin"
		}
		for _, r := range nets {
			cmd += "\nip route add " + r + " dev " + i.Name
		}
		out["by_hand"] = byHand{"/etc/wireguard/" + i.Name + ".conf", wgconf.Section(p.Name, o), cmd}
	}
	s.addNetworks(ctx, q, p)
	if p.SecretPlace == "" {
		// The only time that this can be shown. The private key is still missing in
		// it: only the browser or the device knows it.
		pr.PresharedKey = k.Preshared
		out["profile_once"] = pr.Text()
	}
	p, err = s.Store.Peer(ctx, s.Tenant.ID, p.ID)
	if err != nil {
		return err
	}
	out["peer"] = s.showPeer(p)
	w.Header().Set("Location", "/api/v1/peers/"+p.ID)
	w.Header().Set("ETag", etag(p))
	return reply(w, r, http.StatusCreated, out)
}

func validExternalID(s string) bool {
	return len(s) <= 200 && !strings.ContainsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._:@-", r))
	})
}

// forgetSecret removes an entry of the secret management tool that isn't needed after all.
func (s *Server) forgetSecret(p store.Peer) {
	if v := s.secrets.Load().vault; p.SecretPlace == "manager" && v != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := v.Delete(ctx, p.SecretPath); err != nil {
			slog.Error("an entry in the secret management tool is left over, please delete it", "path", v.Show(p.SecretPath), "error", err)
		}
	}
}

func (s *Server) keyIsFree(ctx context.Context, i store.Interface, rep *agent.Report, key string) error {
	used := problem{Status: http.StatusConflict, Code: "public_key_in_use"}
	ps, err := s.Store.Peers(ctx, s.Tenant.ID, store.PeerFilter{InterfaceID: i.ID})
	if err != nil {
		return err
	}
	for _, p := range ps {
		if p.PublicKey == key {
			used.Params = map[string]any{"peer_name": p.Name}
			return used
		}
	}
	if key == i.PublicKey || running(rep, key) != nil {
		return used
	}
	return nil
}

func (s *Server) pickAddresses(ctx context.Context, i store.Interface, st *agent.State, want []string) ([]string, error) {
	rep := report(st, i.Name)
	used, err := s.Store.UsedAddresses(ctx, s.Tenant.ID, i.ID)
	if err != nil {
		return nil, err
	}
	// Also what someone added by hand.
	if rep.Running != nil {
		for _, p := range rep.Running.Peers {
			used = append(used, p.AllowedIPs...)
		}
	}
	if rep.File != nil {
		for _, p := range rep.File.Peers {
			used = append(used, p.AllowedIPs...)
		}
	}
	if len(want) == 0 {
		a, err := profile.NextFree(i.Addresses, used, st.Limits.Ranges)
		if err != nil {
			return nil, problem{Status: http.StatusConflict, Code: err.Error()}
		}
		return a, nil
	}
	var out []string
	for _, a := range want {
		n, ok := wgconf.NormalizeRange(a)
		if !ok {
			return nil, invalid("addresses", "address_invalid")
		}
		pre := netip.MustParsePrefix(n)
		inside := slices.ContainsFunc(i.Addresses, func(o string) bool {
			own, err := netip.ParsePrefix(o)
			return err == nil && own.Contains(pre.Addr()) && own.Addr() != pre.Addr()
		})
		if !pre.IsSingleIP() || !inside {
			return nil, invalid("addresses", "address_not_in_range")
		}
		if slices.Contains(out, n) || slices.ContainsFunc(used, func(u string) bool { o, err := netip.ParsePrefix(u); return err == nil && o.Contains(pre.Addr()) }) {
			return nil, invalid("addresses", "address_in_use")
		}
		out = append(out, n)
	}
	return out, nil
}

type peerPatch struct {
	ExternalID *string         `json:"external_id"`
	Name       *string         `json:"name"`
	Owner      *ownerOut       `json:"owner"`
	Access     *accessIO       `json:"access"`
	Keepalive  *int            `json:"persistent_keepalive"`
	OneWay     *bool           `json:"one_way"`
	Enforce    *bool           `json:"enforce"`
	ExpiresAt  json.RawMessage `json:"expires_at"`
}

func (s *Server) updatePeer(w http.ResponseWriter, r *http.Request, q *request) error {
	var in peerPatch
	if err := read(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	unlock := s.oneAtATime()
	defer unlock()
	p, i, err := s.peer(r, q)
	if err != nil {
		return err
	}
	if m := r.Header.Get("If-Match"); m != "" && m != etag(p) {
		return outdated
	}
	if err := s.changePeer(ctx, q, p, i, in); err != nil {
		return err
	}
	return s.replyPeer(w, r, p.ID)
}

var outdated = problem{Status: http.StatusPreconditionFailed, Code: "changed_meanwhile"}

// changePeer needs the lock.
func (s *Server) changePeer(ctx context.Context, q *request, p store.Peer, i store.Interface, in peerPatch) error {
	d := map[string]any{"name": p.Name}
	if in.Name != nil {
		if err := checkName("name", *in.Name); err != nil {
			return err
		}
		p.Name = wgconf.CleanName(*in.Name)
		d["new_name"] = p.Name
	}
	if in.ExternalID != nil {
		if !validExternalID(*in.ExternalID) {
			return invalid("external_id", "invalid_characters")
		}
		p.ExternalID = *in.ExternalID
	}
	moved := false
	if in.Owner != nil {
		before := p.OwnerID + "/" + p.GroupID
		if err := s.setOwner(ctx, &p, in.Owner); err != nil {
			return err
		}
		if moved = before != p.OwnerID+"/"+p.GroupID; moved {
			if err := alsoNeeds(q, "profiles:read"); err != nil { // the new owner can open it
				return err
			}
		}
		d["owner"] = in.Owner.ID
	}
	if in.Access != nil {
		if p.ProfileVersion == 0 {
			// We don't know what this device has. It gets a profile with a new key.
			return problem{Status: http.StatusConflict, Code: "profile_unknown"}
		}
		if err := s.setAccess(ctx, &p, *in.Access); err != nil {
			return err
		}
		d["access"] = p.AccessMode
	}
	if in.OneWay != nil && *in.OneWay != p.OneWay {
		p.OneWay, d["one_way"] = *in.OneWay, *in.OneWay
		if err := s.checkOneWay(ctx, p); err != nil {
			return err
		}
	}
	was := isRestricted(p)
	if in.Enforce != nil {
		if on := *in.Enforce && !always(p.Kind); on != p.Enforce {
			p.Enforce, d["enforce"] = on, on
		}
	}
	if d["enforce"] != nil || d["access"] != nil {
		if err := s.checkEnforce(ctx, q, p); err != nil {
			return err
		}
	}
	if in.Keepalive != nil {
		if p.Keepalive = *in.Keepalive; p.Keepalive < 0 || p.Keepalive > 65535 {
			return invalid("persistent_keepalive", "not_one_of")
		}
	}
	if len(in.ExpiresAt) > 0 {
		var t *time.Time
		if json.Unmarshal(in.ExpiresAt, &t) != nil {
			return invalid("expires_at", "not_one_of")
		}
		if t != nil && !t.After(s.now()) {
			return invalid("expires_at", "in_the_past")
		}
		if t != nil {
			// We must not promise an end that the agent would refuse.
			if st, err := s.live(ctx, i.HostID, false); err == nil && !st.Limits.Allow(p.PublicKey, p.Addresses) {
				return invalid("expires_at", "limited_on_host")
			}
		}
		p.ExpiresAt, d["expires_at"] = t, t
	}
	c := by(q.user, q, "peer.changed", p.ID)
	c.Detail = d
	err := s.saveWithProfile(ctx, p, i, moved, "networks", &c)
	if errors.Is(err, store.ErrNotFound) {
		return outdated
	}
	if errors.Is(err, store.ErrConflict) {
		return problem{Status: http.StatusConflict, Code: "already_exists"}
	}
	if err != nil {
		return err
	}
	if was || isRestricted(p) {
		if err := s.syncGuests(ctx, i); err != nil {
			slog.Error("the firewall rules of a device couldn't be changed, trying again soon", "error", err)
		}
	}
	return nil
}

// saveWithProfile stores a device. If its profile is now another one, it gets a
// new version, also in the secret store.
func (s *Server) saveWithProfile(ctx context.Context, p store.Peer, i store.Interface, moved bool, reason string, c *store.Change) error {
	if p.ProfileVersion == 0 {
		return s.Store.UpdatePeer(ctx, s.Tenant.ID, p, c)
	}
	pr, err := s.profileOf(ctx, p, i)
	if err != nil {
		return err
	}
	if err := pr.Check(); err != nil {
		return problem{Status: http.StatusConflict, Code: err.Error()}
	}
	h := pr.Hash()
	if h == p.ProfileHash && !moved {
		return s.Store.UpdatePeer(ctx, s.Tenant.ID, p, c)
	}
	oldPath := p.SecretPath
	if p.SecretPlace == "manager" {
		k, err := s.stored(ctx, p)
		if err != nil {
			return err
		}
		// Stays in the manager, whatever is chosen for new devices now.
		if err := s.keepInManager(ctx, &p, k, pr); err != nil {
			return err
		}
	}
	if h != p.ProfileHash {
		p.ProfileHash = h
		p.ProfileVersion++
		addReason(&p, reason)
	}
	if err := s.Store.UpdatePeer(ctx, s.Tenant.ID, p, c); err != nil {
		return err
	}
	if oldPath != "" && oldPath != p.SecretPath {
		old := p
		old.SecretPath = oldPath
		s.forgetSecret(old)
	}
	return nil
}

func addReason(p *store.Peer, reason string) {
	if !slices.Contains(p.ProfileReasons, reason) {
		p.ProfileReasons = append(p.ProfileReasons, reason)
		slices.Sort(p.ProfileReasons)
	}
}

func (s *Server) removePeer(ctx context.Context, p store.Peer, i store.Interface, c store.Change) error {
	err := s.apply(ctx, i, "wg set "+i.Name+" peer "+p.PublicKey+" remove", agent.Action{Do: "remove", PublicKey: p.PublicKey})
	var no problem
	if err != nil && !(errors.As(err, &no) && no.Code == "peer_unknown") { // already gone is fine
		return err
	}
	c.Detail = map[string]any{"name": p.Name, "addresses": p.Addresses, "public_key": p.PublicKey}
	// WireGuard doesn't know it any more. The rest has to follow, even if the visitor is gone.
	ctx = context.WithoutCancel(ctx)
	if err := s.Store.DeletePeer(ctx, s.Tenant.ID, p.ID, s.now().Add(blockedFor), c); err != nil {
		return orNotFound(err)
	}
	s.dropNetworks(ctx, p, c)
	s.cleanUp(ctx)
	return nil
}

// cleanUp deletes entries in the secret management tool. What fails is tried again later.
func (s *Server) cleanUp(ctx context.Context) {
	v := s.secrets.Load().vault
	list, err := s.Store.Cleanup(ctx, s.Tenant.ID)
	if err != nil || len(list) == 0 || v == nil {
		return
	}
	for _, path := range list {
		err := v.Delete(ctx, path)
		if err == nil {
			err = s.Store.CleanedUp(ctx, s.Tenant.ID, path)
		}
		if err != nil {
			slog.Warn("deleting in the secret management tool failed, trying again later", "error", err)
			return
		}
	}
}

func (s *Server) deletePeer(w http.ResponseWriter, r *http.Request, q *request) error {
	unlock := s.oneAtATime()
	defer unlock()
	p, i, err := s.peer(r, q)
	if err != nil {
		return err
	}
	if err := s.removePeer(r.Context(), p, i, by(q.user, q, "peer.removed", p.ID)); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// stop takes a device out of WireGuard but keeps everything about it.
func (s *Server) stop(ctx context.Context, p store.Peer, i store.Interface, state, role string, c store.Change) error {
	if err := s.apply(ctx, i, "wg set "+i.Name+" peer "+p.PublicKey+" remove", agent.Action{Do: "pause", PublicKey: p.PublicKey}); err != nil {
		var no problem
		if !errors.As(err, &no) || no.Code != "peer_unknown" {
			return err
		}
	}
	p.State, p.PausedBy = state, role
	c.Detail = map[string]any{"name": p.Name}
	return s.Store.UpdatePeer(context.WithoutCancel(ctx), s.Tenant.ID, p, &c)
}

func (s *Server) pausePeer(w http.ResponseWriter, r *http.Request, q *request) error {
	unlock := s.oneAtATime()
	defer unlock()
	p, i, err := s.peer(r, q)
	if err != nil {
		return err
	}
	if p.State == "paused" || p.State == "expired" {
		if q.user.Role == "admin" && p.PausedBy != "admin" {
			p.PausedBy = "admin" // from now on only an admin can resume it
			c := by(q.user, q, "peer.paused", p.ID)
			if err := s.Store.UpdatePeer(r.Context(), s.Tenant.ID, p, &c); err != nil {
				return err
			}
		}
		return s.replyPeer(w, r, p.ID)
	}
	if err := s.stop(r.Context(), p, i, "paused", q.user.Role, by(q.user, q, "peer.paused", p.ID)); err != nil {
		return err
	}
	return s.replyPeer(w, r, p.ID)
}

func (s *Server) resumePeer(w http.ResponseWriter, r *http.Request, q *request) error {
	unlock := s.oneAtATime()
	defer unlock()
	p, i, err := s.peer(r, q)
	if err != nil {
		return err
	}
	if p.State != "paused" && p.State != "expired" {
		return s.replyPeer(w, r, p.ID)
	}
	if q.user.Role != "admin" && (p.PausedBy != q.user.Role || p.State == "expired") {
		return problem{Status: http.StatusForbidden, Code: "paused_by_admin"}
	}
	if p.ExpiresAt != nil && !p.ExpiresAt.After(s.now()) {
		return problem{Status: http.StatusConflict, Code: "expired"}
	}
	if p.OwnerID != "" {
		if o, err := s.Store.User(r.Context(), s.Tenant.ID, p.OwnerID); err != nil {
			return err
		} else if o.State != "active" {
			return problem{Status: http.StatusConflict, Code: "owner_locked"}
		}
	}
	if err := s.apply(r.Context(), i, "", agent.Action{Do: "resume", PublicKey: p.PublicKey}); err != nil {
		return err
	}
	p.State, p.PausedBy = "active", ""
	if p.LastHandshake == nil {
		p.State = "waiting"
	}
	c := by(q.user, q, "peer.resumed", p.ID)
	c.Detail = map[string]any{"name": p.Name}
	if err := s.Store.UpdatePeer(context.WithoutCancel(r.Context()), s.Tenant.ID, p, &c); err != nil {
		return err
	}
	return s.replyPeer(w, r, p.ID)
}

func (s *Server) replaceKey(w http.ResponseWriter, r *http.Request, q *request) error {
	var in newKey
	if err := read(r, &in); err != nil {
		return err
	}
	unlock := s.oneAtATime()
	defer unlock()
	old, i, err := s.peer(r, q)
	if err != nil {
		return err
	}
	p, once, err := s.renewKey(r.Context(), q, old, i, in)
	if err != nil {
		return err
	}
	w.Header().Set("ETag", etag(p))
	return reply(w, r, http.StatusOK, struct {
		peerOut
		ProfileOnce string `json:"profile_once,omitempty"`
	}{s.showPeer(p), once})
}

type newKey struct {
	keyInput
	Access *accessIO `json:"access"`
}

// renewKey gives a device a new key. once is its profile if nothing keeps it. It
// needs the lock.
func (s *Server) renewKey(ctx context.Context, q *request, old store.Peer, i store.Interface, in newKey) (_ store.Peer, once string, err error) {
	if old.State == "paused" || old.State == "expired" {
		return store.Peer{}, "", problem{Status: http.StatusConflict, Code: "resume_first"}
	}
	p := old
	if old.ProfileVersion == 0 {
		p.Keepalive = keepalive // taken over: the file of the server doesn't say what the device has
	}
	if in.Access != nil {
		if err := s.setAccess(ctx, &p, *in.Access); err != nil {
			return store.Peer{}, "", err
		}
	} else if p.AccessMode == "" {
		return store.Peer{}, "", invalid("access", "required")
	}
	var k keys
	if p.PublicKey, k, err = s.takeKeys(in.keyInput, true); err != nil {
		return store.Peer{}, "", err
	}
	st, err := s.live(ctx, i.HostID, true)
	if err != nil {
		return store.Peer{}, "", agentProblem(err)
	}
	if err := s.keyIsFree(ctx, i, report(st, i.Name), p.PublicKey); err != nil {
		return store.Peer{}, "", err
	}
	pr, err := s.profileOf(ctx, p, i)
	if err != nil {
		return store.Peer{}, "", err
	}
	if err := pr.Check(); err != nil {
		return store.Peer{}, "", problem{Status: http.StatusConflict, Code: err.Error()}
	}
	now := s.now()
	p.KeyOrigin, p.State, p.ProfileHash, p.ProfileReasons, p.LastHandshake, p.DeliveredAt, p.ConfirmedAt = in.Origin, "waiting", pr.Hash(), []string{"device_key"}, nil, nil, nil
	p.ProfileVersion++
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	// First WireGuard: the old key may be in wrong hands.
	if err := s.apply(ctx, i, "wg set "+i.Name+" peer "+old.PublicKey+" remove", agent.Action{Do: "remove", PublicKey: old.PublicKey},
		agent.Action{Do: "add", PublicKey: p.PublicKey, PresharedKey: k.Preshared, AllowedIPs: own(p), Networks: behind(p), Name: p.Name}); err != nil {
		return store.Peer{}, "", err
	}
	ctx = context.WithoutCancel(ctx)
	c := by(q.user, q, "peer.key_replaced", p.ID)
	c.Detail = map[string]any{"name": p.Name, "old_public_key": old.PublicKey, "public_key": p.PublicKey}
	sealed, err := s.keep(ctx, &p, k, pr)
	lost := err != nil
	if lost {
		// The new key works but couldn't be stored, so nobody can have it. Better
		// a device that needs one more try than one with a stolen key.
		slog.Error("the new key couldn't be stored", "error", err)
		p.SecretPlace, p.SecretPath, sealed = "", "", ""
	}
	if err := s.Store.ReplaceKey(ctx, s.Tenant.ID, p, sealed, c); err != nil {
		return store.Peer{}, "", err
	}
	if old.SecretPlace == "manager" && old.SecretPath != p.SecretPath {
		s.forgetSecret(old)
	}
	if lost {
		return store.Peer{}, "", err
	}
	fresh, err := s.Store.Peer(ctx, s.Tenant.ID, p.ID)
	if err != nil {
		return store.Peer{}, "", err
	}
	if p.SecretPlace == "" {
		pr.PresharedKey = k.Preshared
		once = pr.Text()
	}
	return fresh, once, nil
}

func (s *Server) getProfile(w http.ResponseWriter, r *http.Request, q *request) error {
	p, i, err := s.peer(r, q)
	if err != nil {
		return err
	}
	if p.ProfileVersion == 0 {
		return problem{Status: http.StatusConflict, Code: "profile_unknown"}
	}
	pr, err := s.profileOf(r.Context(), p, i)
	if err != nil {
		return err
	}
	accept := r.Header.Get("Accept")
	format := "text"
	switch {
	case strings.Contains(accept, "image/svg+xml"):
		format = "qr"
	case strings.Contains(accept, "application/json"):
		format = "json"
	}
	hidden := r.URL.Query().Get("hide_keys") == "true"
	if hidden {
		pr.PresharedKey = profile.Hidden
		if p.KeyOrigin == "server" {
			pr.PrivateKey = profile.Hidden
		}
		if format == "qr" {
			return invalid("hide_keys", "not_one_of")
		}
	} else {
		// Someone at an open browser must not be able to copy all keys: nobody would
		// notice a copy. Only what was handed out just now can be shown again.
		if p.DeliveredAt != nil && s.now().Sub(*p.DeliveredAt) > freshFor {
			if err := s.confirmed(q); err != nil {
				return err
			}
		}
		k, err := s.stored(r.Context(), p)
		if err != nil {
			return err
		}
		pr.PrivateKey, pr.PresharedKey = k.Private, k.Preshared
		if format == "qr" && k.Private == "" {
			return problem{Status: http.StatusConflict, Code: "private_key_unknown"}
		}
		// First the log, then the secret.
		c := by(q.user, q, "profile.opened", p.ID)
		c.Detail = map[string]any{"name": p.Name, "format": format}
		if err := s.Store.Log(r.Context(), s.Tenant.ID, c); err != nil {
			return err
		}
		if p.DeliveredAt == nil {
			if err := s.Store.Delivered(r.Context(), s.Tenant.ID, p, s.now()); err != nil {
				return err
			}
		}
	}
	switch format {
	case "qr":
		b, err := pr.QR()
		if err != nil {
			return err
		}
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Write(b)
	case "json":
		or := func(v string) *string {
			if v == "" {
				return nil
			}
			return &v
		}
		return reply(w, r, http.StatusOK, map[string]any{"version": p.ProfileVersion, "private_key": or(pr.PrivateKey), "preshared_key": or(pr.PresharedKey), "address": pr.Addresses, "dns": append([]string{}, pr.DNS...),
			"endpoint": pr.Endpoint, "server_public_key": pr.ServerPublicKey, "allowed_ips": pr.AllowedIPs, "profile": pr.Text()})
	default:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte(pr.Text()))
	}
	return nil
}

func (s *Server) confirmProfile(w http.ResponseWriter, r *http.Request, q *request) error {
	var in struct {
		Version int `json:"version"`
	}
	if err := read(r, &in); err != nil {
		return err
	}
	unlock := s.oneAtATime()
	defer unlock()
	p, _, err := s.peer(r, q)
	if err != nil {
		return err
	}
	if in.Version != p.ProfileVersion || in.Version == 0 {
		return problem{Status: http.StatusConflict, Code: "changed_meanwhile"}
	}
	now := s.now()
	p.ConfirmedVersion, p.ConfirmedAt, p.ProfileReasons = p.ProfileVersion, &now, nil
	c := by(q.user, q, "profile.confirmed", p.ID)
	c.Detail = map[string]any{"name": p.Name}
	if err := s.Store.UpdatePeer(r.Context(), s.Tenant.ID, p, &c); err != nil {
		return err
	}
	return s.replyPeer(w, r, p.ID)
}

func (s *Server) getConnection(w http.ResponseWriter, r *http.Request, q *request) error {
	p, i, err := s.peer(r, q)
	if err != nil {
		return err
	}
	st, err := s.live(r.Context(), i.HostID, false)
	if err != nil {
		return agentProblem(err)
	}
	ps := []store.Peer{p}
	if err := s.heard(r.Context(), i.HostID, st, ps); err != nil {
		return err
	}
	out := map[string]any{"connected": false, "last_handshake": ps[0].LastHandshake, "remote_address": nil, "received_bytes": 0, "sent_bytes": 0, "checked_at": s.now().UTC()}
	if l := running(report(st, i.Name), p.PublicKey); l != nil {
		out["received_bytes"], out["sent_bytes"] = l.ReceivedBytes, l.SentBytes
		if l.Endpoint != "" {
			out["remote_address"] = l.Endpoint
		}
		if l.LastHandshake != nil {
			out["last_handshake"], out["connected"] = l.LastHandshake, s.now().Sub(*l.LastHandshake) < connectedFor
		}
	}
	return reply(w, r, http.StatusOK, out)
}

// Tick does everything that isn't started by a visitor. It is called regularly.
func (s *Server) Tick(ctx context.Context) error {
	if v := s.secrets.Load().vault; v != nil {
		// Before the lock: if it hangs, nobody has to wait. The client then refuses
		// everything for a while.
		v.Ping(ctx)
	}
	unlock := s.oneAtATime()
	defer unlock()
	s.cleanUp(ctx)
	s.endForgotten(ctx)
	s.seen(ctx)
	if err := s.Store.ForgetLinks(ctx, s.Tenant.ID, s.now().Add(-keepLinksFor)); err != nil {
		return err
	}
	guests := s.syncAllGuests(ctx)
	ps, err := s.Store.Peers(ctx, s.Tenant.ID, store.PeerFilter{})
	if err != nil || len(ps) == 0 {
		return err
	}
	offline, err := s.heardAll(ctx, ps)
	if err != nil {
		return err
	}
	errs := []error{offline}
	if offline == nil {
		errs = append(errs, guests)
	}
	for _, p := range ps {
		i, err := s.Store.Interface(ctx, s.Tenant.ID, p.InterfaceID)
		if err != nil {
			return err
		}
		if (p.State == "active" || p.State == "waiting") && p.ExpiresAt != nil && !p.ExpiresAt.After(s.now()) {
			errs = append(errs, s.stop(ctx, p, i, "expired", "admin", store.Change{ActorType: "system", ActorName: "server", Action: "peer.expired", RecordID: p.ID}))
			continue
		}
		// The person was locked, but at that time WireGuard couldn't be changed.
		if p.OwnerID != "" && (p.State == "active" || p.State == "waiting") {
			o, err := s.Store.User(ctx, s.Tenant.ID, p.OwnerID)
			if err != nil {
				return err
			}
			if o.State == "locked" {
				errs = append(errs, s.stop(ctx, p, i, "paused", "admin", store.Change{ActorType: "system", ActorName: "server", Action: "peer.paused", RecordID: p.ID}))
				continue
			}
		}
		// An address or a service changed, but the secret management tool wasn't there.
		if err := s.saveIfChanged(ctx, p, i); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *Server) saveIfChanged(ctx context.Context, p store.Peer, i store.Interface) error {
	if p.ProfileVersion == 0 {
		return nil
	}
	pr, err := s.profileOf(ctx, p, i)
	if err != nil || pr.Hash() == p.ProfileHash {
		return err
	}
	// A change of the interface is already noted. Everything else is what it may reach.
	reason := "networks"
	for _, r := range []string{"dns", "server_key", "port", "endpoint"} {
		if slices.Contains(p.ProfileReasons, r) {
			reason = r
		}
	}
	return s.saveWithProfile(ctx, p, i, false, reason, nil)
}
