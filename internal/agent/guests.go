// SPDX-License-Identifier: MPL-2.0

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"hidvedo/internal/wgconf"
)

// Guest is a device that may only reach what is listed. The firewall of the host
// makes sure of it, whatever its owner writes into the profile.
type Guest struct {
	Addresses []string `json:"addresses"`
	Allow     []Target `json:"allow"`
}

// Target is an address or a network, with one port or all of them.
type Target struct {
	To       string `json:"to"`
	Protocol string `json:"protocol,omitempty"` // tcp or udp, only with a port
	Port     int    `json:"port,omitempty"`
}

const (
	guestTable = "hidvedo"
	guestFile  = "guests.json"
	maxGuests  = 1000
	maxTargets = 1000
)

// AllowGuests gives the permission to restrict guests. dir keeps the rules, so that
// they are there again after a restart of the computer, also without the server.
func (a *Agent) AllowGuests(dir string) { a.guestDir = dir }

func (a *Agent) loadGuests() (map[string][]Guest, error) {
	all := map[string][]Guest{}
	b, err := os.ReadFile(filepath.Join(a.guestDir, guestFile))
	if errors.Is(err, os.ErrNotExist) {
		return all, nil
	}
	if err != nil {
		return nil, err
	}
	if len(b) == 0 { // just made
		return all, nil
	}
	if err := json.Unmarshal(b, &all); err != nil {
		return nil, fmt.Errorf("%s is damaged: %w", guestFile, err)
	}
	return all, nil
}

// SetGuests replaces all guests of an interface. If everything is as before, it only
// looks whether the rules are still there: other programs may empty the firewall.
func (a *Agent) SetGuests(ctx context.Context, name string, list []Guest) error {
	if !slices.Contains(a.Names(), name) {
		return refuse(http.StatusNotFound, "interface_not_managed")
	}
	if a.guestDir == "" {
		return refuse(http.StatusForbidden, "guests_not_permitted")
	}
	list, err := a.checkGuests(name, list)
	if err != nil {
		return err
	}
	a.lock.Lock()
	defer a.lock.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	all, err := a.loadGuests()
	if err != nil {
		return err
	}
	if reflect.DeepEqual(append([]Guest{}, all[name]...), list) && (len(list) == 0 || a.guestRulesThere(ctx)) {
		return nil
	}
	before := all[name]
	all[name] = list
	if err := a.runNFT(ctx, guestRules(all, a.Names())); err != nil {
		all[name] = before
		return err
	}
	b, err := json.Marshal(all)
	if err != nil {
		return err
	}
	slog.Info("guests", "interface", name, "restricted", len(list))
	path := filepath.Join(a.guestDir, guestFile)
	if f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600); err != nil {
		return err
	} else if err := f.Close(); err != nil {
		return err
	}
	return replaceFile(path, b)
}

// ApplyGuests sets the saved rules, for the start of the computer.
func (a *Agent) ApplyGuests(ctx context.Context) error {
	a.lock.Lock()
	defer a.lock.Unlock()
	all, err := a.loadGuests()
	if err != nil {
		return err
	}
	return a.runNFT(ctx, guestRules(all, a.Names()))
}

func (a *Agent) guestRulesThere(ctx context.Context) bool {
	return a.runNFT(ctx, "list chain inet "+guestTable+" from_guests\n") == nil
}

// restricted returns the addresses of all guests whose rules are in force.
func (a *Agent) restricted(ctx context.Context, name string) []string {
	out := []string{}
	if a.guestDir == "" {
		return out
	}
	a.lock.Lock()
	defer a.lock.Unlock()
	all, err := a.loadGuests()
	if err != nil || len(all[name]) == 0 || !a.guestRulesThere(ctx) {
		return out
	}
	for _, g := range all[name] {
		out = append(out, g.Addresses...)
	}
	return out
}

// checkGuests also makes sure that nobody can lock out a protected device with this.
func (a *Agent) checkGuests(name string, list []Guest) ([]Guest, error) {
	if len(list) > maxGuests {
		return nil, refuse(http.StatusUnprocessableEntity, "too_many")
	}
	var never []netip.Prefix
	if len(a.limits.Protected) > 0 {
		b, err := readFile(filepath.Join(a.dir, name+".conf"))
		if err != nil {
			return nil, err
		}
		f := wgconf.Parse(b)
		clear(b)
		for _, p := range f.Peers {
			if slices.Contains(a.limits.Protected, p.PublicKey) {
				for _, r := range p.AllowedIPs {
					if x, err := netip.ParsePrefix(r); err == nil {
						never = append(never, x)
					}
				}
			}
		}
	}
	out := []Guest{}
	for _, g := range list {
		if len(g.Addresses) == 0 || len(g.Allow) > maxTargets {
			return nil, refuse(http.StatusUnprocessableEntity, "address_missing")
		}
		n := Guest{Addresses: []string{}, Allow: []Target{}}
		for _, r := range g.Addresses {
			s, ok := wgconf.NormalizeRange(r)
			if !ok {
				return nil, refuse(http.StatusUnprocessableEntity, "address_invalid", "address", r)
			}
			p := netip.MustParsePrefix(s)
			if slices.ContainsFunc(never, p.Overlaps) {
				return nil, refuse(http.StatusForbidden, "limited_on_host")
			}
			n.Addresses = append(n.Addresses, s)
		}
		if err := a.allowed("", n.Addresses); err != nil {
			return nil, err
		}
		for _, t := range g.Allow {
			s, ok := wgconf.NormalizeRange(t.To)
			if !ok {
				return nil, refuse(http.StatusUnprocessableEntity, "address_invalid", "address", t.To)
			}
			if t.Port < 0 || t.Port > 65535 || t.Port > 0 && t.Protocol != "tcp" && t.Protocol != "udp" || t.Port == 0 && t.Protocol != "" {
				return nil, refuse(http.StatusUnprocessableEntity, "port_invalid")
			}
			n.Allow = append(n.Allow, Target{s, t.Protocol, t.Port})
		}
		out = append(out, n)
	}
	return out, nil
}

// guestRules writes our own table. It can only block: what passes here still goes
// through the firewall of the host. The place is before addresses are translated, so
// that a service in a container is known by the address that people use.
func guestRules(all map[string][]Guest, names []string) string {
	var b, jumps strings.Builder
	// Everything in one step, there is never a moment without rules.
	fmt.Fprintf(&b, "add table inet %s\ndelete table inet %s\n", guestTable, guestTable)
	fam := func(p string) string {
		if netip.MustParsePrefix(p).Addr().Is4() {
			return "ip"
		}
		return "ip6"
	}
	n := 0
	var chains strings.Builder
	for _, name := range names {
		for _, g := range all[name] {
			n++
			fmt.Fprintf(&chains, "\tchain guest_%d {\n\t\tct state established,related accept\n", n)
			for _, t := range g.Allow {
				to := fam(t.To) + " daddr " + t.To
				if t.Port > 0 {
					fmt.Fprintf(&chains, "\t\t%s %s dport %d accept\n", to, t.Protocol, t.Port)
					// ping helps to find errors
					fmt.Fprintf(&chains, "\t\t%s icmp%s type echo-request accept\n", to, map[string]string{"ip": "", "ip6": "v6"}[fam(t.To)])
				} else {
					fmt.Fprintf(&chains, "\t\t%s accept\n", to)
				}
			}
			chains.WriteString("\t\tcounter drop\n\t}\n")
			for _, from := range g.Addresses {
				fmt.Fprintf(&jumps, "\t\tiifname %q %s saddr %s jump guest_%d\n", name, fam(from), from, n)
			}
		}
	}
	if n == 0 {
		return b.String()
	}
	fmt.Fprintf(&b, "table inet %s {\n%s\tchain from_guests {\n\t\ttype filter hook prerouting priority mangle; policy accept;\n%s\t}\n}\n", guestTable, chains.String(), jumps.String())
	return b.String()
}

// runNFT gives the rules to the program nft.
func runNFT(ctx context.Context, rules string) error {
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.Stdin = strings.NewReader(rules)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft: %w: %.300s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func (a *Agent) guests(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Guests []Guest `json:"guests"`
	}
	d := json.NewDecoder(io.LimitReader(r.Body, 8<<20))
	d.DisallowUnknownFields()
	if err := d.Decode(&in); err != nil {
		reply(w, http.StatusBadRequest, wgconf.Notice{Code: "invalid_json"})
		return
	}
	err := a.SetGuests(r.Context(), r.PathValue("name"), in.Guests)
	if err == nil {
		reply(w, http.StatusOK, map[string]string{})
		return
	}
	var no refusal
	if !errors.As(err, &no) {
		slog.Error("restricting guests failed", "interface", r.PathValue("name"), "error", err)
		no = refusal{http.StatusInternalServerError, wgconf.Notice{Code: "change_failed"}}
	} else {
		slog.Warn("restricting guests was refused", "interface", r.PathValue("name"), "reason", no.Code)
	}
	reply(w, no.status, no.Notice)
}
