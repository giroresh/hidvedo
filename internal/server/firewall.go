// SPDX-License-Identifier: MPL-2.0

package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"hidvedo/internal/profile"
	"hidvedo/internal/store"
)

// checkEnforce doesn't promise what the firewall can't keep, and stops people who
// would lock themselves out.
func (s *Server) checkEnforce(ctx context.Context, q *request, p store.Peer) error {
	if !p.Enforce {
		return nil
	}
	if p.AccessMode == "" {
		return problem{Status: http.StatusConflict, Code: "profile_unknown"}
	}
	st, err := s.liveOf(ctx, p)
	if err != nil {
		return agentProblem(err)
	}
	if !st.Permissions["guests"] {
		return invalid("enforce", "guests_not_permitted")
	}
	if !st.Limits.Allow(p.PublicKey, p.Addresses) {
		return invalid("enforce", "limited_on_host")
	}
	// We don't know by which way this page is reached, so only "everything" is safe.
	if a, err := netip.ParseAddr(q.addr); err == nil && p.AccessMode != "everything" && overlaps(netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), own(p)) {
		return invalid("enforce", "own_device")
	}
	return nil
}

// firewall writes down what the firewall of the host needs so that the tunnel works.
// It is only text: opening something is up to the owner of the host.
func (s *Server) firewall(w http.ResponseWriter, r *http.Request, _ *request) error {
	ctx := r.Context()
	i, err := s.iface(r)
	if err != nil {
		return err
	}
	ns, vs, err := s.reachable(ctx, i.HostID)
	if err != nil {
		return err
	}
	ps, err := s.Store.Peers(ctx, s.Tenant.ID, store.PeerFilter{InterfaceID: i.ID})
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, err = io.WriteString(w, firewallText(i, ns, vs, ps))
	return err
}

func firewallText(i store.Interface, ns []store.Network, vs []store.Service, ps []store.Peer) string {
	var input, forward []string
	add := func(list *[]string, line string, x ...any) {
		if l := fmt.Sprintf(line, x...); !slices.Contains(*list, l) {
			*list = append(*list, l)
		}
	}
	family := func(p netip.Prefix) string {
		if p.Addr().Is4() {
			return "ip"
		}
		return "ip6"
	}
	host := []netip.Addr{}
	for _, a := range i.Addresses {
		if p, err := netip.ParsePrefix(a); err == nil {
			host = append(host, p.Addr())
		}
	}
	add(&input, "udp dport %d accept", i.ListenPort)
	add(&forward, "ct state established,related accept")
	var ranges []string
	for _, n := range ns {
		ranges = append(ranges, n.Range)
	}
	// one is a single address with a port: on this host, or behind it.
	one := func(to, protocol string, port int) {
		p, err := netip.ParsePrefix(to)
		if err != nil {
			return
		}
		list := &forward
		if slices.Contains(host, p.Addr()) {
			list = &input
		} else if overlaps(p, ranges) {
			return // its whole network is there already
		}
		add(list, "iifname %q %s daddr %s %s dport %d accept", i.Name, family(p), p.Addr(), protocol, port)
	}
	for _, d := range tunnelDNS(i, ns) {
		one(d, "udp", 53)
		one(d, "tcp", 53)
	}
	for _, v := range vs {
		if to, ok := profile.ValidNetwork(v.Address); ok {
			one(to, v.Protocol, v.Port)
		}
	}
	for _, r := range profile.Merge(ranges) {
		if p, err := netip.ParsePrefix(r); err == nil {
			add(&forward, "iifname %q %s daddr %s accept", i.Name, family(p), p)
		}
	}
	for _, d := range ps {
		for _, r := range behind(d) {
			if p, err := netip.ParsePrefix(r); err == nil {
				add(&forward, "oifname %q %s daddr %s accept", i.Name, family(p), p)
			}
		}
	}
	var b strings.Builder
	for _, x := range []struct {
		name  string
		lines []string
	}{{"input", input}, {"forward", forward}} {
		fmt.Fprintf(&b, "# chain %s\n%s\n\n", x.name, strings.Join(x.lines, "\n"))
	}
	return strings.TrimSpace(b.String()) + "\n"
}
