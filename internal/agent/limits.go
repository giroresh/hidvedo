// SPDX-License-Identifier: MPL-2.0

package agent

import (
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"hidvedo/internal/wgconf"
)

// Limits come from the settings on the host. The server is told about them but
// can't change them, so they also hold if the server was broken into.
type Limits struct {
	Ranges    []string `json:"ranges"`    // only devices completely inside may be touched; empty: all
	Protected []string `json:"protected"` // public keys that are never touched
	Networks  []string `json:"networks"`  // what may be behind a device; empty: no networks
}

// Limit reads the limits. A mistake must stop the agent: without the limit, it
// would be allowed more than its owner thinks.
func (a *Agent) Limit(ranges, protected, networks string) error {
	l := Limits{[]string{}, []string{}, []string{}}
	split := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
	}
	for _, s := range split(ranges) {
		p, err := netip.ParsePrefix(s)
		if err != nil || p != p.Masked() {
			return fmt.Errorf("HIDVEDO_AGENT_RANGE: %q is not a range such as 10.0.0.128/25", s)
		}
		l.Ranges = append(l.Ranges, p.String())
	}
	for _, s := range split(networks) {
		p, err := netip.ParsePrefix(s)
		if err != nil || p != p.Masked() || !within(p, private) {
			return fmt.Errorf("HIDVEDO_AGENT_NETWORKS: %q is not a private network such as 192.168.50.0/24", s)
		}
		l.Networks = append(l.Networks, p.String())
	}
	for _, k := range split(protected) {
		if !wgconf.ValidKey(k) {
			return fmt.Errorf("HIDVEDO_AGENT_PROTECTED: %q is not a public key", k)
		}
		l.Protected = append(l.Protected, k)
	}
	if strings.TrimSpace(ranges) != "" && len(l.Ranges) == 0 || strings.TrimSpace(protected) != "" && len(l.Protected) == 0 {
		return fmt.Errorf("HIDVEDO_AGENT_RANGE or HIDVEDO_AGENT_PROTECTED has no usable value")
	}
	a.limits = l
	return nil
}

// Allow says whether a device with this key and these addresses may be touched.
func (l Limits) Allow(key string, ips []string) bool {
	if slices.Contains(l.Protected, key) {
		return false
	}
	if len(l.Ranges) == 0 {
		return true
	}
	return !slices.ContainsFunc(ips, func(ip string) bool {
		p, err := netip.ParsePrefix(ip)
		return err != nil || !within(p, prefixes(l.Ranges)) && (p.IsSingleIP() || !within(p, prefixes(l.Networks)))
	})
}

func (a *Agent) allowed(key string, ips ...[]string) error {
	if !a.limits.Allow(key, slices.Concat(ips...)) {
		return refuse(http.StatusForbidden, "limited_on_host")
	}
	return nil
}
