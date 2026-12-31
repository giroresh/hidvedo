// SPDX-License-Identifier: MPL-2.0

// Package visitor finds the address of a visitor, also behind a proxy.
package visitor

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// Addr finds the address of the visitor. A proxy is only believed if it is one
// of the trusted ones, otherwise anyone could invent an address.
func Addr(r *http.Request, trusted []netip.Prefix) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr // local socket
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	addr = addr.Unmap()
	known := func(a netip.Addr) bool {
		return slices.ContainsFunc(trusted, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0 && known(addr); i-- {
		next, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		addr = next.Unmap()
	}
	return addr.String()
}

// Proxies reads a list of addresses and ranges, separated by spaces.
func Proxies(list string) (out []netip.Prefix, err error) {
	for _, p := range strings.Fields(list) {
		if a, err := netip.ParseAddr(p); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		} else if r, err := netip.ParsePrefix(p); err == nil {
			out = append(out, r)
		} else {
			return nil, fmt.Errorf("%q is neither an address nor a range", p)
		}
	}
	return out, nil
}
