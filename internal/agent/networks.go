// SPDX-License-Identifier: MPL-2.0

package agent

import (
	"context"
	"log/slog"
	"net/http"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"hidvedo/internal/wgconf"
)

// A device can be the way to a whole network. Then the computer also needs a route
// to it. wg-quick sets the routes of the file at every start; what is added while it
// runs is set here.

// Only these can be behind a device. A wrong or stolen server program must never
// pull the traffic for addresses on the internet into the tunnel.
var private = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fc00::/7")}

// With "Table = off", somebody looks after the routes in another way.
var ownTable = regexp.MustCompile(`(?mi)^[ \t]*Table[ \t]*=[ \t]*([^ \t\r\n#]+)`)

func routesElsewhere(file []byte) bool {
	m := ownTable.FindSubmatch(file)
	return m != nil && !strings.EqualFold(string(m[1]), "auto")
}

func within(p netip.Prefix, list []netip.Prefix) bool {
	return slices.ContainsFunc(list, func(o netip.Prefix) bool { return o.Contains(p.Addr()) && o.Bits() <= p.Bits() })
}

func prefixes(list []string) (out []netip.Prefix) {
	for _, s := range list {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// networksOnly returns the ranges that need a route.
func networksOnly(ips []string) []string {
	return slices.DeleteFunc(slices.Clone(ips), func(s string) bool { p, err := netip.ParsePrefix(s); return err != nil || p.IsSingleIP() })
}

// networks checks what shall be behind a device.
func (a *Agent) networks(name string, list []string, own []string) ([]string, error) {
	if len(list) == 0 {
		return nil, nil
	}
	taken, err := a.otherAddresses(name)
	if err != nil {
		return nil, err
	}
	taken = slices.Concat(taken, prefixes(own), a.behind(name))
	allowed := prefixes(a.limits.Networks)
	var out []string
	for _, s := range list {
		r, ok := wgconf.NormalizeRange(s)
		if !ok {
			return nil, refuse(http.StatusUnprocessableEntity, "range_invalid", "range", s)
		}
		p := netip.MustParsePrefix(r)
		switch {
		case p.IsSingleIP() || !within(p, private):
			return nil, refuse(http.StatusUnprocessableEntity, "network_not_private", "range", r)
		case !within(p, allowed):
			return nil, refuse(http.StatusForbidden, "network_not_permitted", "range", r)
		case slices.ContainsFunc(taken, p.Overlaps):
			return nil, refuse(http.StatusConflict, "range_overlaps", "address", r)
		}
		taken, out = append(taken, p), append(out, r)
	}
	return out, nil
}

// behind lists the networks behind devices of all interfaces except one.
func (a *Agent) behind(except string) (out []netip.Prefix) {
	for _, n := range a.Names() {
		if n == except {
			continue
		}
		b, err := readFile(filepath.Join(a.dir, n+".conf"))
		if err != nil {
			continue // not there, or reported elsewhere
		}
		f := wgconf.Parse(b)
		clear(b)
		for _, p := range f.Peers {
			out = append(out, prefixes(networksOnly(p.AllowedIPs))...)
		}
	}
	return out
}

// addRoutes needs an empty place: an existing route belongs to somebody else. Only
// after a pause may it be there already.
func (a *Agent) addRoutes(ctx context.Context, name string, list []string, again bool) error {
	for i, r := range list {
		err := a.runIP(ctx, "route", "add", r, "dev", name)
		if err != nil && strings.Contains(err.Error(), "File exists") {
			if again {
				continue
			}
			err = refuse(http.StatusConflict, "route_exists", "range", r)
		}
		if err != nil {
			a.deleteRoutes(ctx, name, list[:i])
			return err
		}
	}
	return nil
}

func (a *Agent) deleteRoutes(ctx context.Context, name string, list []string) {
	for _, r := range list {
		// Without the device, such a route leads nowhere. So this isn't a reason to stop.
		if err := a.runIP(ctx, "route", "del", r, "dev", name); err != nil {
			slog.Warn("a route couldn't be removed", "interface", name, "range", r, "error", err)
		}
	}
}
