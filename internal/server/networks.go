// SPDX-License-Identifier: MPL-2.0

package server

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"

	"hidvedo/internal/agent"
	"hidvedo/internal/ids"
	"hidvedo/internal/profile"
	"hidvedo/internal/store"
)

// A device can be the way to a whole network. The list of its addresses then also
// has the ranges behind it: WireGuard makes no difference.

func split(p store.Peer, single bool) []string {
	out := []string{}
	for _, a := range p.Addresses {
		if x, err := netip.ParsePrefix(a); err == nil && x.IsSingleIP() == single {
			out = append(out, a)
		}
	}
	return out
}

// own are the addresses of the device itself, behind the networks it leads to.
func own(p store.Peer) []string    { return split(p, true) }
func behind(p store.Peer) []string { return split(p, false) }

// mayReach says whether an address or range belongs to what a device may reach.
// What is on its own side doesn't: it would send that traffic to us.
func mayReach(p store.Peer, to string, chosen bool) bool {
	if p.AccessMode != "everything" && !chosen {
		return false
	}
	t, err := netip.ParsePrefix(to)
	if err != nil {
		a, err := netip.ParseAddr(to)
		if err != nil {
			return false
		}
		t = netip.PrefixFrom(a, a.BitLen())
	}
	return !overlaps(t, behind(p))
}

func overlaps(p netip.Prefix, list []string) bool {
	return slices.ContainsFunc(list, func(s string) bool { x, err := netip.ParsePrefix(s); return err == nil && x.Overlaps(p) })
}

// pickNetworks checks what shall be behind a new device. The agent checks it again.
func (s *Server) pickNetworks(ctx context.Context, i store.Interface, st *agent.State, p store.Peer, want []string) ([]string, error) {
	if p.Kind != "network" {
		if len(want) > 0 {
			return nil, invalid("routed_networks", "only_for_network")
		}
		if p.OneWay {
			return nil, invalid("one_way", "only_for_network")
		}
		return nil, nil
	}
	switch {
	case len(want) == 0:
		return nil, invalid("routed_networks", "required")
	case len(want) > 16:
		return nil, invalid("routed_networks", "too_many")
	}
	if err := s.checkOneWay(ctx, p); err != nil {
		return nil, err
	}
	taken := ranges(i.Addresses)
	ns, err := s.networks(ctx, i.HostID)
	if err != nil {
		return nil, err
	}
	for _, n := range ns {
		taken = append(taken, n.Range)
	}
	var out []string
	for _, w := range want {
		r, ok := profile.ValidNetwork(w)
		if !ok || netip.MustParsePrefix(r).IsSingleIP() {
			return nil, invalid("routed_networks", "range_invalid")
		}
		if overlaps(netip.MustParsePrefix(r), taken) {
			return nil, invalid("routed_networks", "network_overlaps")
		}
		// The agent would say the same, but not at which field.
		allowed := slices.ContainsFunc(st.Limits.Networks, func(l string) bool {
			a, err := netip.ParsePrefix(l)
			x := netip.MustParsePrefix(r)
			return err == nil && a.Contains(x.Addr()) && a.Bits() <= x.Bits()
		})
		if st.Permissions["change"] && !allowed {
			return nil, invalid("routed_networks", "network_not_permitted")
		}
		taken, out = append(taken, r), append(out, r)
	}
	return out, nil
}

// checkOneWay doesn't promise what only the firewall can keep.
func (s *Server) checkOneWay(ctx context.Context, p store.Peer) error {
	if !p.OneWay {
		return nil
	}
	if p.Kind != "network" {
		return invalid("one_way", "only_for_network")
	}
	st, err := s.liveOf(ctx, p)
	if err != nil {
		return agentProblem(err)
	}
	if !st.Permissions["guests"] {
		return invalid("one_way", "guests_not_permitted")
	}
	return nil
}

// addNetworks puts the new networks into the list to choose from.
func (s *Server) addNetworks(ctx context.Context, q *request, p store.Peer) {
	list := behind(p)
	i, err := s.Store.Interface(ctx, s.Tenant.ID, p.InterfaceID)
	if err != nil && len(list) > 0 {
		slog.Error("the connected networks aren't in the list, please add them by hand", "device", p.ID, "error", err)
		return
	}
	for _, r := range list {
		n := store.Network{ID: ids.New(), HostID: i.HostID, Name: p.Name, Range: r}
		if len(list) > 1 {
			n.Name += " (" + r + ")"
		}
		c := by(q.user, q, "network.added", n.ID)
		c.Detail = map[string]any{"name": n.Name, "range": n.Range}
		if err := s.Store.PutNetwork(context.WithoutCancel(ctx), s.Tenant.ID, n, true, c); err != nil {
			slog.Error("a connected network isn't in the list, please add it by hand", "range", r, "error", err)
		}
	}
	if len(list) > 0 {
		s.soon() // who may reach everything needs a new profile
	}
}

// dropNetworks takes them out again, unless somebody was given access to one.
func (s *Server) dropNetworks(ctx context.Context, p store.Peer, c store.Change) {
	list := behind(p)
	if len(list) == 0 {
		return
	}
	i, err := s.Store.Interface(ctx, s.Tenant.ID, p.InterfaceID)
	var ns []store.Network
	if err == nil {
		ns, err = s.networks(ctx, i.HostID)
	}
	for _, n := range ns {
		if !slices.Contains(list, n.Range) {
			continue
		}
		c.Action, c.RecordID, c.Detail = "network.removed", n.ID, map[string]any{"name": n.Name, "range": n.Range}
		if e := s.Store.DeleteNetwork(ctx, s.Tenant.ID, n.ID, c); e != nil && !errors.Is(e, store.ErrConflict) {
			err = errors.Join(err, e)
		}
	}
	if err != nil {
		slog.Error("the networks of a removed device are still in the list", "device", p.ID, "error", err)
	}
	s.soon()
}
