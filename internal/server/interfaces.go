// SPDX-License-Identifier: MPL-2.0

package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	"hidvedo/internal/ids"
	"hidvedo/internal/profile"
	"hidvedo/internal/store"
	"hidvedo/internal/wgconf"
)

type interfaceOut struct {
	ID         string   `json:"id"`
	HostID     string   `json:"host_id"`
	Name       string   `json:"name"`
	PublicKey  string   `json:"public_key"`
	ListenPort int      `json:"listen_port"`
	Endpoint   string   `json:"endpoint"`
	DNS        []string `json:"dns"`
	Ranges     []string `json:"ranges"`
	Commands   []string `json:"commands"`
	InSync     bool     `json:"in_sync"`

	KeyCopy *keyCopyOut `json:"key_copy"`
}

func ranges(addresses []string) []string {
	out := []string{}
	for _, a := range addresses {
		if p, err := netip.ParsePrefix(a); err == nil {
			out = append(out, p.Masked().String())
		}
	}
	return out
}

func (s *Server) showInterface(ctx context.Context, i store.Interface) (interfaceOut, error) {
	o := interfaceOut{i.ID, i.HostID, i.Name, i.PublicKey, i.ListenPort, i.Endpoint, append([]string{}, i.DNS...), ranges(i.Addresses), i.Commands, false, nil}
	if o.Commands == nil {
		o.Commands = []string{}
	}
	var err error
	if o.KeyCopy, err = s.showKeyCopy(ctx, i); err != nil {
		return o, err
	}
	d, err := s.drift(ctx, i)
	var p problem
	if err != nil && !errors.As(err, &p) {
		return o, err
	}
	o.InSync = err == nil && len(d) == 0
	return o, nil
}

func (s *Server) listInterfaces(w http.ResponseWriter, r *http.Request, _ *request) error {
	is, err := s.Store.Interfaces(r.Context(), s.Tenant.ID)
	if err != nil {
		return err
	}
	out := []interfaceOut{}
	for _, i := range is {
		o, err := s.showInterface(r.Context(), i)
		if err != nil {
			return err
		}
		out = append(out, o)
	}
	return reply(w, r, http.StatusOK, out)
}

func (s *Server) iface(r *http.Request) (store.Interface, error) {
	i, err := s.Store.Interface(r.Context(), s.Tenant.ID, r.PathValue("interface_id"))
	return i, orNotFound(err)
}

// interfaceTag changes with everything that is stored about an interface.
func interfaceTag(i store.Interface) string {
	b, _ := json.Marshal(i)
	h := sha256.Sum256(b)
	return `"` + hex.EncodeToString(h[:12]) + `"`
}

func (s *Server) getInterface(w http.ResponseWriter, r *http.Request, _ *request) error {
	i, err := s.iface(r)
	if err != nil {
		return err
	}
	o, err := s.showInterface(r.Context(), i)
	if err != nil {
		return err
	}
	w.Header().Set("ETag", interfaceTag(i))
	return reply(w, r, http.StatusOK, o)
}

type affected struct {
	PeerID string `json:"peer_id"`
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// newAddresses finds our own address in each range. An address that still fits
// stays, because services and profiles may name it.
func newAddresses(old, ranges []string) ([]string, error) {
	if len(ranges) == 0 {
		return nil, invalid("ranges", "required")
	}
	if len(ranges) > 8 {
		return nil, invalid("ranges", "too_many")
	}
	var out []string
	for _, r := range ranges {
		n, ok := profile.ValidNetwork(r)
		if !ok {
			return nil, invalid("ranges", "range_invalid")
		}
		p := netip.MustParsePrefix(n)
		if p.IsSingleIP() {
			return nil, invalid("ranges", "range_invalid")
		}
		own := p.Addr().Next()
		for _, o := range old {
			if x, err := netip.ParsePrefix(o); err == nil && p.Contains(x.Addr()) && x.Addr() != p.Addr() {
				own = x.Addr()
				break
			}
		}
		out = append(out, netip.PrefixFrom(own, p.Bits()).String())
	}
	return out, nil
}

// dnsServers checks the DNS servers for profiles.
func dnsServers(in []string) ([]string, error) {
	out := []string{}
	for _, d := range in {
		a, ok := profile.ValidDNS(d)
		if !ok {
			return nil, invalid("dns", "dns_invalid")
		}
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	if len(out) > 4 {
		return nil, invalid("dns", "too_many")
	}
	return out, nil
}

func (s *Server) updateInterface(w http.ResponseWriter, r *http.Request, q *request) error {
	var in struct {
		Endpoint   *string   `json:"endpoint"`
		ListenPort *int      `json:"listen_port"`
		Ranges     []string  `json:"ranges"`
		DNS        *[]string `json:"dns"`
		ReplaceKey bool      `json:"replace_key"`
	}
	if err := read(r, &in); err != nil {
		return err
	}
	ctx, dry := r.Context(), r.URL.Query().Get("dry_run") == "true"
	unlock := s.oneAtATime()
	defer unlock()
	i, err := s.iface(r)
	if err != nil {
		return err
	}
	if m := r.Header.Get("If-Match"); m != "" && m != interfaceTag(i) {
		return outdated
	}
	old := i
	x := agent.InterfaceChange{ReplaceKey: in.ReplaceKey}
	if in.ListenPort != nil && *in.ListenPort != i.ListenPort {
		if *in.ListenPort < 1 || *in.ListenPort > 65535 {
			return invalid("listen_port", "port_invalid")
		}
		x.ListenPort, i.ListenPort = *in.ListenPort, *in.ListenPort
		// The port outside is usually the same. With another one, a router translates.
		if at := strings.LastIndex(i.Endpoint, ":"); i.Endpoint[at+1:] == strconv.Itoa(old.ListenPort) {
			i.Endpoint = i.Endpoint[:at+1] + strconv.Itoa(i.ListenPort)
		}
	}
	if in.Endpoint != nil {
		if !profile.ValidEndpoint(*in.Endpoint) {
			return invalid("endpoint", "endpoint_invalid")
		}
		i.Endpoint = *in.Endpoint
	}
	if in.DNS != nil {
		if i.DNS, err = dnsServers(*in.DNS); err != nil {
			return err
		}
	}
	if in.Ranges != nil {
		if i.Addresses, err = newAddresses(old.Addresses, in.Ranges); err != nil {
			return err
		}
		if !sameList(i.Addresses, old.Addresses) {
			x.Addresses = i.Addresses
		}
	}
	host := x.ListenPort != 0 || x.Addresses != nil || x.ReplaceKey
	if host {
		if err := s.fresh(q); err != nil {
			return err
		}
	}
	warnings, err := s.interfaceWarnings(ctx, old, x)
	if err != nil {
		return err
	}
	if dry {
		if i.PublicKey != "" && x.ReplaceKey {
			i.PublicKey = "" // nobody knows it yet; only for the comparison
		}
		list, err := s.affectedBy(ctx, old, i)
		if err != nil {
			return err
		}
		i.PublicKey = old.PublicKey
		w.Header().Set("ETag", interfaceTag(old))
		return s.replyInterface(ctx, w, r, i, list, warnings)
	}
	if host {
		if i.PublicKey, err = s.changeHost(ctx, i, x); err != nil {
			return err
		}
		// The host has it now. The rest has to follow, even if the visitor is gone.
		ctx = context.WithoutCancel(ctx)
	}
	c := by(q.user, q, "interface.changed", i.ID)
	c.Detail = map[string]any{"name": i.Name, "endpoint": i.Endpoint, "listen_port": i.ListenPort, "ranges": ranges(i.Addresses), "dns": i.DNS, "new_key": in.ReplaceKey}
	if err := s.Store.UpdateInterface(ctx, s.Tenant.ID, i, c); err != nil {
		return err
	}
	list, err := s.newProfiles(ctx, old, i)
	if err != nil {
		return err
	}
	if in.ReplaceKey && !s.renewKeyCopy(ctx, i, by(q.user, q, "", i.ID)) {
		warnings = append(warnings, note("key_copy_outdated", nil))
	}
	s.soon()
	if i, err = s.Store.Interface(ctx, s.Tenant.ID, i.ID); err != nil {
		return err
	}
	w.Header().Set("ETag", interfaceTag(i))
	return s.replyInterface(ctx, w, r, i, list, warnings)
}

func (s *Server) replyInterface(ctx context.Context, w http.ResponseWriter, r *http.Request, i store.Interface, list []affected, warnings []noticeOut) error {
	o, err := s.showInterface(ctx, i)
	if err != nil {
		return err
	}
	return reply(w, r, http.StatusOK, map[string]any{"interface": o, "affected_peers": list, "warnings": warnings})
}

// changeHost lets the agent do it and returns the public key.
func (s *Server) changeHost(ctx context.Context, i store.Interface, x agent.InterfaceChange) (string, error) {
	st, err := s.live(ctx, i.HostID, true)
	if err != nil {
		return "", agentProblem(err)
	}
	rep := report(st, i.Name)
	if rep == nil {
		return "", problem{Status: http.StatusConflict, Code: "interface_not_managed"}
	}
	if rep.File == nil {
		return "", problem{Status: http.StatusConflict, Code: "file_unreadable"}
	}
	// Up to here, all contacts were made with the old key.
	if ps, err := s.Store.Peers(ctx, s.Tenant.ID, store.PeerFilter{}); err != nil {
		return "", err
	} else if err := s.heard(ctx, i.HostID, st, ps); err != nil {
		return "", err
	}
	x.FileHash = rep.File.Hash
	key, err := s.agent(ctx, i.HostID).ChangeInterface(ctx, i.Name, x)
	s.stale(i.HostID)
	return key, agentProblem(err)
}

// interfaceWarnings says what we can't do ourselves.
func (s *Server) interfaceWarnings(ctx context.Context, old store.Interface, x agent.InterfaceChange) ([]noticeOut, error) {
	out := []noticeOut{}
	commands := strings.Join(old.Commands, "\n")
	if x.ListenPort != 0 {
		out = append(out, note("firewall_port", map[string]any{"port": x.ListenPort, "old_port": old.ListenPort}))
		if strings.Contains(commands, strconv.Itoa(old.ListenPort)) {
			out = append(out, note("commands_name_port", nil))
		}
	}
	if x.Addresses == nil {
		return out, nil
	}
	ns, err := s.networks(ctx, old.HostID)
	if err != nil {
		return nil, err
	}
	for _, r := range ranges(x.Addresses) {
		if !slices.ContainsFunc(ns, func(n store.Network) bool { return n.Range == r }) {
			out = append(out, note("range_not_in_networks", map[string]any{"range": r}))
		}
	}
	for _, r := range ranges(old.Addresses) {
		if ip, _, _ := strings.Cut(r, "/"); strings.Contains(commands, ip) {
			out = append(out, note("commands_name_range", nil))
			break
		}
	}
	return out, nil
}

// affectedBy lists the devices that need a new profile, with the main reason.
func (s *Server) affectedBy(ctx context.Context, old, i store.Interface) ([]affected, error) {
	ps, err := s.Store.Peers(ctx, s.Tenant.ID, store.PeerFilter{InterfaceID: i.ID})
	if err != nil {
		return nil, err
	}
	out := []affected{}
	reason := interfaceReason(old, i)
	for _, p := range ps {
		// We never saw the profile of an imported device, but it has the old key.
		if reason == "dns" && !usesDNS(p) {
			continue
		}
		if reason != "" && (p.ProfileVersion > 0 || reason != "endpoint" && reason != "dns") {
			out = append(out, affected{p.ID, p.Name, reason})
		}
	}
	return out, nil
}

func interfaceReason(old, i store.Interface) string {
	at, was := strings.LastIndex(i.Endpoint, ":"), strings.LastIndex(old.Endpoint, ":")
	switch {
	case i.PublicKey != old.PublicKey:
		return "server_key"
	case i.Endpoint == old.Endpoint && sameList(i.DNS, old.DNS):
		return ""
	case i.Endpoint == old.Endpoint:
		return "dns"
	case i.Endpoint[:at] == old.Endpoint[:was]:
		return "port"
	}
	return "endpoint"
}

// newProfiles gives all devices of a changed interface their new profile.
func (s *Server) newProfiles(ctx context.Context, old, i store.Interface) ([]affected, error) {
	list, err := s.affectedBy(ctx, old, i)
	if err != nil {
		return nil, err
	}
	for _, a := range list {
		p, err := s.Store.Peer(ctx, s.Tenant.ID, a.PeerID)
		if err != nil {
			return nil, err
		}
		if p.ProfileVersion == 0 {
			addReason(&p, a.Reason)
			err = s.Store.UpdatePeer(ctx, s.Tenant.ID, p, nil)
		} else if err = s.saveWithProfile(ctx, p, i, false, a.Reason, nil); err != nil {
			slog.Warn("a profile couldn't be renewed, trying again later", "device", p.ID, "error", err)
			addReason(&p, a.Reason)
			err = s.Store.UpdatePeer(ctx, s.Tenant.ID, p, nil)
		}
		if err != nil {
			return nil, err
		}
	}
	return list, nil
}

// soon starts Tick now instead of at its usual time.
func (s *Server) soon() {
	select {
	case s.TickNow <- struct{}{}:
	default:
	}
}

func (s *Server) releaseInterface(w http.ResponseWriter, r *http.Request, q *request) error {
	if err := s.fresh(q); err != nil {
		return err
	}
	unlock := s.oneAtATime()
	defer unlock()
	i, err := s.iface(r)
	if err != nil {
		return err
	}
	c := by(q.user, q, "interface.released", i.ID)
	c.Detail = map[string]any{"name": i.Name}
	if err := s.Store.ReleaseInterface(r.Context(), s.Tenant.ID, i.ID, c); err != nil {
		return orNotFound(err)
	}
	s.soon()
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// guessKind makes a suggestion that a person can change.
func guessKind(name string, ips []string) string {
	for _, a := range ips {
		if p, err := netip.ParsePrefix(a); err == nil && !p.IsSingleIP() {
			return "network"
		}
	}
	name = strings.ToLower(name)
	for _, w := range []string{"phone", "handy", "telefon", "mobil", "pixel", "android"} {
		if strings.Contains(name, w) {
			return "phone"
		}
	}
	return "computer"
}

func imported(i store.Interface, key, name string, ips []string) store.Peer {
	if name = wgconf.CleanName(name); name == "" {
		name = key[:8]
	}
	return store.Peer{ID: ids.New(), InterfaceID: i.ID, Kind: guessKind(name, ips), Name: name, PublicKey: key, KeyOrigin: "imported", State: "active", Keepalive: 0, Addresses: ips, Version: 1, CreatedAt: time.Now().UTC()}
}

// createInterface makes a new interface on the host and looks after it from then on.
func (s *Server) createInterface(w http.ResponseWriter, r *http.Request, q *request) error {
	var in struct {
		HostID     string   `json:"host_id"`
		Name       string   `json:"name"`
		ListenPort int      `json:"listen_port"`
		Endpoint   string   `json:"endpoint"`
		Ranges     []string `json:"ranges"`
		DNS        []string `json:"dns"`
	}
	if err := read(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	h, err := s.pickHost(ctx, in.HostID)
	if err != nil {
		return err
	}
	if in.ListenPort < 1 || in.ListenPort > 65535 {
		return invalid("listen_port", "port_invalid")
	}
	if !profile.ValidEndpoint(in.Endpoint) {
		return invalid("endpoint", "endpoint_invalid")
	}
	dns, err := dnsServers(in.DNS)
	if err != nil {
		return err
	}
	addresses, err := newAddresses(nil, in.Ranges)
	if err != nil {
		return err
	}
	if err := s.fresh(q); err != nil {
		return err
	}
	unlock := s.oneAtATime()
	defer unlock()
	st, err := s.live(ctx, h.ID, true)
	if err != nil {
		return agentProblem(err)
	}
	if report(st, in.Name) != nil {
		return invalid("name", "interface_exists")
	}
	if !slices.Contains(st.Creatable, in.Name) {
		return invalid("name", "create_not_permitted")
	}
	key, err := s.agent(ctx, h.ID).CreateInterface(ctx, in.Name, agent.NewInterface{ListenPort: in.ListenPort, Addresses: addresses})
	s.stale(h.ID)
	if err != nil {
		return agentProblem(err)
	}
	// It exists now. If saving fails, it can still be taken over like any other.
	ctx = context.WithoutCancel(ctx)
	i := store.Interface{ID: ids.New(), HostID: h.ID, Name: in.Name, PublicKey: key, ListenPort: in.ListenPort, Endpoint: in.Endpoint, Addresses: addresses, Commands: []string{}, DNS: dns}
	c := by(q.user, q, "interface.created", i.ID)
	c.Detail = map[string]any{"name": i.Name, "endpoint": i.Endpoint, "listen_port": i.ListenPort, "ranges": ranges(addresses), "dns": dns}
	if err := s.Store.CreateInterface(ctx, s.Tenant.ID, i, nil, ownNetworks(i), c); err != nil {
		return err
	}
	o, err := s.showInterface(ctx, i)
	if err != nil {
		return err
	}
	return reply(w, r, http.StatusCreated, o)
}

// ownNetworks are the ranges of an interface, as networks to choose from.
func ownNetworks(i store.Interface) (out []store.Network) {
	for _, a := range ranges(i.Addresses) {
		if n, ok := profile.ValidNetwork(a); ok {
			out = append(out, store.Network{ID: ids.New(), Name: i.Name, Range: n})
		}
	}
	return out
}

func (s *Server) importInterface(w http.ResponseWriter, r *http.Request, q *request) error {
	var in struct {
		HostID    string            `json:"host_id"`
		Name      string            `json:"name"`
		Endpoint  string            `json:"endpoint"`
		DNS       []string          `json:"dns"`
		PeerNames map[string]string `json:"peer_names"`
	}
	if err := read(r, &in); err != nil {
		return err
	}
	ctx, dry := r.Context(), r.URL.Query().Get("dry_run") == "true"
	h, err := s.pickHost(ctx, in.HostID)
	if err != nil {
		return err
	}
	// Looking at it must also work before the address is known.
	if !profile.ValidEndpoint(in.Endpoint) && !(dry && in.Endpoint == "") {
		return invalid("endpoint", "endpoint_invalid")
	}
	dns, err := dnsServers(in.DNS)
	if err != nil {
		return err
	}
	unlock := s.oneAtATime()
	defer unlock()
	st, err := s.live(ctx, h.ID, true)
	if err != nil {
		return agentProblem(err)
	}
	rep := report(st, in.Name)
	if rep == nil {
		return invalid("name", "interface_not_managed")
	}
	if rep.File == nil {
		return problem{Status: http.StatusConflict, Code: "file_unreadable"}
	}
	if rep.Running == nil {
		return problem{Status: http.StatusConflict, Code: "interface_down"}
	}
	i := store.Interface{ID: ids.New(), HostID: h.ID, Name: in.Name, PublicKey: rep.Running.PublicKey, ListenPort: rep.Running.ListenPort, Endpoint: in.Endpoint, Addresses: rep.File.Addresses, Commands: rep.File.Commands, DNS: dns}
	warnings := []noticeOut{}
	for _, l := range [][]wgconf.Notice{rep.Notices, rep.File.Notices, rep.Differences} {
		for _, n := range l {
			warnings = append(warnings, noticeOut{n.Code, agent.Text(n), n.Params})
		}
	}
	if len(rep.File.Paused) > 0 {
		warnings = append(warnings, note("paused_left_out", map[string]any{"count": len(rep.File.Paused)}))
	}
	var ps []store.Peer
	have, taken := map[string]bool{}, map[string]bool{}
	add := func(key, name string, ips []string) {
		if key == "" || have[key] {
			return
		}
		have[key] = true
		if n := in.PeerNames[key]; n != "" {
			name = n
		}
		ips = slices.DeleteFunc(slices.Clone(ips), func(a string) bool { return taken[a] })
		slices.Sort(ips)
		ips = slices.Compact(ips)
		for _, a := range ips {
			taken[a] = true
		}
		ps = append(ps, imported(i, key, name, ips))
	}
	names := map[string]string{}
	for _, p := range rep.File.Peers {
		names[p.PublicKey] = p.Name
	}
	// What runs comes first: it says who really has an address.
	for _, p := range rep.Running.Peers {
		add(p.PublicKey, names[p.PublicKey], p.AllowedIPs)
	}
	for _, p := range rep.File.Peers {
		add(p.PublicKey, p.Name, p.AllowedIPs)
	}
	slices.SortFunc(ps, func(a, b store.Peer) int { return strings.Compare(a.Name, b.Name) })
	if !dry {
		c := by(q.user, q, "interface.imported", i.ID)
		c.Detail = map[string]any{"name": i.Name, "devices": len(ps)}
		err := s.Store.CreateInterface(ctx, s.Tenant.ID, i, ps, ownNetworks(i), c)
		if errors.Is(err, store.ErrConflict) {
			return problem{Status: http.StatusConflict, Code: "already_exists"}
		}
		if err != nil {
			return err
		}
	}
	o, err := s.showInterface(ctx, i)
	if err != nil {
		return err
	}
	list := []peerOut{}
	for _, p := range ps {
		list = append(list, s.showPeer(p))
	}
	return reply(w, r, http.StatusOK, map[string]any{"interface": o, "peers": list, "warnings": warnings})
}

type driftOut struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"`
	FoundAt   time.Time `json:"found_at"`
	PublicKey string    `json:"public_key,omitempty"`
	Name      string    `json:"name,omitempty"`
	Detail    string    `json:"detail"`
	Actions   []string  `json:"actions"`

	peer *store.Peer
	ips  []string
}

// drift compares what we know with what the agent sees now.
func (s *Server) drift(ctx context.Context, i store.Interface) ([]driftOut, error) {
	st, err := s.live(ctx, i.HostID, false)
	if err != nil {
		return nil, agentProblem(err)
	}
	rep := report(st, i.Name)
	if rep == nil || rep.File == nil {
		return nil, problem{Status: http.StatusConflict, Code: "file_unreadable"}
	}
	ps, err := s.Store.Peers(ctx, s.Tenant.ID, store.PeerFilter{InterfaceID: i.ID})
	if err != nil {
		return nil, err
	}
	out := []driftOut{}
	add := func(kind, key, name, detail string, p *store.Peer, ips []string, actions ...string) {
		// The same difference keeps its ID, another one gets another.
		h := sha256.Sum256([]byte(i.ID + kind + key + strings.Join(ips, ",") + detail))
		h[6], h[8] = h[6]&15|0x80, h[8]&63|0x80
		id := fmt.Sprintf("%x-%x-%x-%x-%x", h[:4], h[4:6], h[6:8], h[8:10], h[10:16])
		out = append(out, driftOut{ID: id, Type: kind, FoundAt: s.now().UTC(), PublicKey: key, Name: name, Detail: detail, Actions: append([]string{}, actions...), peer: p, ips: ips})
	}
	onHost := map[string][]string{}
	names := map[string]string{}
	for _, p := range rep.File.Peers {
		if p.PublicKey != "" {
			onHost[p.PublicKey], names[p.PublicKey] = p.AllowedIPs, p.Name
		}
	}
	if rep.Running != nil {
		for _, p := range rep.Running.Peers {
			onHost[p.PublicKey] = p.AllowedIPs
		}
		if rep.Running.ListenPort != i.ListenPort || rep.Running.PublicKey != i.PublicKey {
			add("interface_changed", "", i.Name, "Port or key of the interface changed.", nil, []string{rep.Running.PublicKey, fmt.Sprint(rep.Running.ListenPort)}, "take_over")
		}
	}
	if !sameList(rep.File.Addresses, i.Addresses) {
		add("interface_changed", "", i.Name, "The addresses of the interface changed.", nil, rep.File.Addresses, "take_over")
	}
	if !slices.Equal(rep.File.Commands, i.Commands) {
		add("interface_changed", "", i.Name, "The commands in the file changed. They run as root.", nil, rep.File.Commands, "take_over")
	}
	known := map[string]bool{}
	for n := range ps {
		p := &ps[n]
		known[p.PublicKey] = true
		ips, there := onHost[p.PublicKey]
		off := p.State == "paused" || p.State == "expired"
		switch {
		case off && there:
			add("peer_changed", p.PublicKey, p.Name, "This device is paused here but active on the server.", p, nil, "restore", "take_over")
		case !off && !there && p.State == "waiting" && !st.Permissions["change"]:
			// An admin still has to add it by hand.
		case !off && !there:
			add("peer_removed", p.PublicKey, p.Name, "This device was removed on the server.", p, nil, "take_over")
		case !off && !sameList(ips, p.Addresses):
			add("peer_changed", p.PublicKey, p.Name, "The addresses of this device changed on the server.", p, ips, "take_over")
		}
	}
	for key, ips := range onHost {
		if !known[key] {
			add("peer_added", key, names[key], "This device was added on the server, not here.", nil, ips, "take_over", "restore")
		}
	}
	for _, d := range rep.Differences {
		switch d.Code {
		case "private_key_only_running", "preshared_key_only_running": // normal if a command loads the keys
		default:
			add("file_and_running_state_differ", d.Params["public_key"], d.Params["name"], agent.Text(d), nil, []string{d.Code})
		}
	}
	slices.SortFunc(out, func(a, b driftOut) int { return strings.Compare(a.Type+a.Name+a.ID, b.Type+b.Name+b.ID) })
	return out, nil
}

func sameList(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

func (s *Server) getDrift(w http.ResponseWriter, r *http.Request, _ *request) error {
	i, err := s.iface(r)
	if err != nil {
		return err
	}
	d, err := s.drift(r.Context(), i)
	if err != nil {
		return err
	}
	return reply(w, r, http.StatusOK, d)
}

func (s *Server) resolveDrift(w http.ResponseWriter, r *http.Request, q *request) error {
	var in struct {
		Decisions []struct {
			DriftID string `json:"drift_id"`
			Action  string `json:"action"`
		} `json:"decisions"`
	}
	if err := read(r, &in); err != nil {
		return err
	}
	unlock := s.oneAtATime()
	defer unlock()
	i, err := s.iface(r)
	if err != nil {
		return err
	}
	ds, err := s.drift(r.Context(), i)
	if err != nil {
		return err
	}
	for _, x := range in.Decisions {
		n := slices.IndexFunc(ds, func(d driftOut) bool { return d.ID == x.DriftID })
		if n < 0 {
			return problem{Status: http.StatusConflict, Code: "changed_meanwhile"}
		}
		if !slices.Contains(ds[n].Actions, x.Action) {
			return invalid("decisions.action", "not_available")
		}
		if err := s.resolve(r.Context(), i, ds[n], x.Action, q); err != nil {
			return err
		}
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) resolve(ctx context.Context, i store.Interface, d driftOut, action string, q *request) error {
	c := by(q.user, q, "drift."+action, i.ID)
	c.Detail = map[string]any{"type": d.Type, "name": d.Name, "public_key": d.PublicKey}
	if d.peer != nil {
		c.RecordID = d.peer.ID
	}
	switch d.Type {
	case "peer_added":
		if action == "restore" {
			if err := s.apply(ctx, i, "wg set "+i.Name+" peer "+d.PublicKey+" remove", agent.Action{Do: "remove", PublicKey: d.PublicKey}); err != nil {
				return err
			}
			return s.Store.Log(context.WithoutCancel(ctx), s.Tenant.ID, c)
		}
		err := s.Store.CreatePeer(ctx, s.Tenant.ID, imported(i, d.PublicKey, d.Name, d.ips), "", c)
		if errors.Is(err, store.ErrConflict) {
			return problem{Status: http.StatusConflict, Code: "address_in_use"}
		}
		return err
	case "peer_removed":
		return s.Store.DeletePeer(ctx, s.Tenant.ID, d.peer.ID, s.now().Add(blockedFor), c)
	case "peer_changed":
		p := *d.peer
		if d.ips != nil {
			err := s.Store.SetAddresses(ctx, s.Tenant.ID, p, d.ips, c)
			if errors.Is(err, store.ErrConflict) {
				return problem{Status: http.StatusConflict, Code: "address_in_use"}
			}
			return err
		}
		if action == "restore" {
			return s.stop(ctx, p, i, p.State, p.PausedBy, c)
		}
		p.State, p.PausedBy = "active", ""
		if p.ExpiresAt != nil && !p.ExpiresAt.After(s.now()) {
			p.ExpiresAt = nil
		}
		return s.Store.UpdatePeer(ctx, s.Tenant.ID, p, &c)
	}
	st, err := s.live(ctx, i.HostID, false)
	if err != nil {
		return agentProblem(err)
	}
	rep := report(st, i.Name)
	if rep == nil || rep.File == nil || rep.Running == nil {
		return problem{Status: http.StatusConflict, Code: "interface_down"}
	}
	old := i
	i.PublicKey, i.ListenPort, i.Addresses, i.Commands = rep.Running.PublicKey, rep.Running.ListenPort, rep.File.Addresses, rep.File.Commands
	if err := s.Store.UpdateInterface(ctx, s.Tenant.ID, i, c); err != nil {
		return err
	}
	_, err = s.newProfiles(ctx, old, i)
	s.soon()
	return err
}
