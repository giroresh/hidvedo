// SPDX-License-Identifier: MPL-2.0

package server

import (
	"context"
	"errors"
	"slices"

	"hidvedo/internal/agent"
	"hidvedo/internal/profile"
	"hidvedo/internal/store"
)

// targets lists what a device may reach, for the firewall.
func targets(p store.Peer, ns []store.Network, vs []store.Service) []agent.Target {
	out := []agent.Target{}
	if p.OneWay {
		return out // answers always get through
	}
	for _, n := range ns {
		if mayReach(p, n.Range, slices.Contains(p.NetworkIDs, n.ID)) {
			out = append(out, agent.Target{To: n.Range})
		}
	}
	for _, v := range vs {
		if mayReach(p, v.Address, slices.Contains(p.ServiceIDs, v.ID)) {
			if r, ok := profile.ValidNetwork(v.Address); ok {
				out = append(out, agent.Target{To: r, Protocol: v.Protocol, Port: v.Port})
			}
		}
	}
	return out
}

// names lets guests ask the DNS servers in their profile, and nothing else there.
func names(i store.Interface, ns []store.Network) (out []agent.Target) {
	for _, d := range tunnelDNS(i, ns) {
		out = append(out, agent.Target{To: d, Protocol: "udp", Port: 53}, agent.Target{To: d, Protocol: "tcp", Port: 53})
	}
	return out
}

// always says that the firewall holds this kind of device back without being asked.
func always(kind string) bool { return kind == "guest" || kind == "network" }

// isRestricted says whether the firewall holds this device back. Of a device that was
// taken over, we don't know yet what it may reach.
func isRestricted(p store.Peer) bool {
	return (always(p.Kind) || p.Enforce) && p.AccessMode != ""
}

// syncGuests tells the agent what all guests of an interface may reach. The agent
// only does something if that changed or if the rules are gone.
func (s *Server) syncGuests(ctx context.Context, i store.Interface) error {
	st, err := s.live(ctx, i.HostID, false)
	if err != nil {
		return err
	}
	if !st.Permissions["guests"] || report(st, i.Name) == nil {
		return nil
	}
	ps, err := s.Store.Peers(ctx, s.Tenant.ID, store.PeerFilter{InterfaceID: i.ID})
	if err != nil {
		return err
	}
	ns, vs, err := s.reachable(ctx, i.HostID)
	if err != nil {
		return err
	}
	list := []agent.Guest{}
	for _, p := range ps {
		// The agent would refuse the whole list because of one device it may not touch.
		if isRestricted(p) && len(p.Addresses) > 0 && st.Limits.Allow(p.PublicKey, p.Addresses) {
			allow := targets(p, ns, vs)
			if usesDNS(p) {
				allow = append(allow, names(i, ns)...)
			}
			list = append(list, agent.Guest{Addresses: p.Addresses, Allow: allow})
		}
	}
	list = append(list, strangers(ps, report(st, i.Name))...)
	err = s.agent(ctx, i.HostID).Guests(ctx, i.Name, list)
	s.stale(i.HostID)
	return agentProblem(err)
}

// strangers are devices that the firewall holds back but that we don't know, for
// example after restoring an old backup. They may reach nothing until somebody
// decides about them; forgetting them would open everything.
func strangers(ps []store.Peer, r *agent.Report) (out []agent.Guest) {
	known := map[string]bool{}
	for _, p := range ps {
		known[p.PublicKey] = true
	}
	if r.Running == nil {
		return nil
	}
	for _, p := range r.Running.Peers {
		if !known[p.PublicKey] && slices.ContainsFunc(p.AllowedIPs, func(a string) bool { return slices.Contains(r.Restricted, a) }) {
			out = append(out, agent.Guest{Addresses: p.AllowedIPs, Allow: []agent.Target{}})
		}
	}
	return out
}

func (s *Server) syncAllGuests(ctx context.Context) error {
	is, err := s.Store.Interfaces(ctx, s.Tenant.ID)
	if err != nil {
		return err
	}
	var errs []error
	for _, i := range is {
		errs = append(errs, s.syncGuests(ctx, i))
	}
	return errors.Join(errs...)
}

// heldBack says whether the rules for a guest are really in force: the agent looks.
func (s *Server) heldBack(p store.Peer) bool {
	ctx := context.Background()
	i, err := s.Store.Interface(ctx, s.Tenant.ID, p.InterfaceID)
	if err != nil {
		return false
	}
	st, err := s.live(ctx, i.HostID, false)
	if err != nil {
		return false
	}
	r := report(st, i.Name)
	return r != nil && len(p.Addresses) > 0 && !slices.ContainsFunc(p.Addresses, func(a string) bool { return !slices.Contains(r.Restricted, a) })
}

// guestsOpen says whether somebody was promised a limit that the firewall doesn't keep at the moment.
func (s *Server) guestsOpen(ctx context.Context, host string) bool {
	is, err := s.Store.Interfaces(ctx, s.Tenant.ID)
	if err != nil {
		return false
	}
	ps, err := s.Store.Peers(ctx, s.Tenant.ID, store.PeerFilter{})
	return err == nil && slices.ContainsFunc(ps, func(p store.Peer) bool {
		here := slices.ContainsFunc(is, func(i store.Interface) bool { return i.ID == p.InterfaceID && i.HostID == host })
		return here && isRestricted(p) && (p.Kind == "guest" || p.OneWay || p.Enforce) && (p.State == "active" || p.State == "waiting") && !s.heldBack(p)
	})
}
