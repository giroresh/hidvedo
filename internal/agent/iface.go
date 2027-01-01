// SPDX-License-Identifier: MPL-2.0

package agent

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"hidvedo/internal/wgconf"
	"hidvedo/internal/wgstate"
)

// InterfaceChange changes the interface itself. It concerns all devices at once,
// so it has its own permission.
type InterfaceChange struct {
	FileHash   string   `json:"file_hash"`
	ListenPort int      `json:"listen_port,omitempty"` // 0: stays
	Addresses  []string `json:"addresses,omitempty"`   // own addresses with the size of the range; none: they stay
	ReplaceKey bool     `json:"replace_key,omitempty"` // the agent makes the key; it isn't in the answer
}

// AllowInterface gives the permission to change interfaces.
func (a *Agent) AllowInterface(dir string) { a.ifaceDir = dir }

// AllowKeyCopy gives the permission to hand over the private key of an interface,
// so that a copy can be stored.
func (a *Agent) AllowKeyCopy() { a.keyCopy = true }

// ChangeInterface does all of a change or nothing.
func (a *Agent) ChangeInterface(ctx context.Context, name string, c InterfaceChange) (publicKey string, err error) {
	if !slices.Contains(a.Names(), name) {
		return "", refuse(http.StatusNotFound, "interface_not_managed")
	}
	if a.ifaceDir == "" {
		return "", refuse(http.StatusForbidden, "interface_change_not_permitted")
	}
	a.lock.Lock()
	defer a.lock.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()

	path := filepath.Join(a.dir, name+".conf")
	if st, err := os.Lstat(path); err != nil {
		return "", err
	} else if !st.Mode().IsRegular() {
		return "", refuse(http.StatusConflict, "file_is_link")
	}
	old, err := readFile(path)
	if err != nil {
		return "", err
	}
	defer clear(old)
	file := wgconf.Parse(old)
	if file.Hash != c.FileHash {
		return "", refuse(http.StatusConflict, "file_changed")
	}
	if slices.ContainsFunc(file.Notices, func(n wgconf.Notice) bool { return n.Code == "save_config_on" }) {
		return "", refuse(http.StatusConflict, "save_config_on")
	}
	now, err := a.state(ctx, name)
	if errors.Is(err, wgstate.ErrDown) {
		return "", refuse(http.StatusConflict, "interface_down")
	}
	if err != nil {
		return "", err
	}
	// A protected device would lose its connection too.
	if len(a.limits.Protected)+len(a.limits.Ranges) > 0 {
		return "", refuse(http.StatusForbidden, "limited_on_host")
	}

	text := slices.Clone(old)
	defer func() { clear(text) }()
	type step struct{ do, undo func(context.Context) error }
	nothing := func(context.Context) error { return nil }
	var steps []step
	wantKey, wantPort := now.PublicKey, now.ListenPort
	if c.ListenPort != 0 && c.ListenPort != now.ListenPort {
		if c.ListenPort < 1 || c.ListenPort > 65535 {
			return "", refuse(http.StatusUnprocessableEntity, "port_invalid")
		}
		wantPort = c.ListenPort
		set := func(p int) func(context.Context) error {
			return func(ctx context.Context) error { return a.wg(ctx, "", "set", name, "listen-port", strconv.Itoa(p)) }
		}
		steps = append(steps, step{set(c.ListenPort), set(now.ListenPort)})
		text = wgconf.SetInterface(text, "ListenPort", strconv.Itoa(c.ListenPort))
	}
	want, have := canonical(c.Addresses), canonical(file.Addresses)
	var gone []string
	var addrs []string // of the running interface, before
	moved := false
	var routesBack error // set when going back
	if len(c.Addresses) > 0 && !sameSet(want, have) {
		if err := a.checkAddresses(name, c.Addresses, file, now); err != nil {
			return "", err
		}
		if addrs, err = a.ownAddresses(name); err != nil {
			return "", err
		}
		moved = true
		ip := func(do string, addrs ...string) func(context.Context) error {
			return func(ctx context.Context) error {
				for _, x := range addrs {
					if err := a.runIP(ctx, "address", do, x, "dev", name); err != nil {
						return err
					}
				}
				return nil
			}
		}
		added := slices.DeleteFunc(slices.Clone(want), func(x string) bool { return slices.Contains(have, x) })
		gone = slices.DeleteFunc(slices.Clone(have), func(x string) bool { return slices.Contains(want, x) })
		// Linux takes away all other addresses of a range together with the first one.
		// So they are set once more at the end, and also when going back.
		again := slices.ContainsFunc(added, func(x string) bool {
			return slices.ContainsFunc(gone, func(y string) bool { return sameRange(x, y) })
		})
		// With an address, the system also takes away routes to networks behind devices.
		routes := func(ctx context.Context) error {
			if routesElsewhere(old) {
				return nil
			}
			var nets []string
			for _, p := range now.Peers {
				nets = append(nets, networksOnly(p.AllowedIPs)...)
			}
			return a.addRoutes(ctx, name, nets, true)
		}
		steps = append(steps, step{nothing, func(ctx context.Context) error { routesBack = routes(ctx); return routesBack }}) // the last one when going back
		if again {
			steps = append(steps, step{nothing, ip("replace", gone...)})
		}
		for _, x := range added { // first the new ones, so that there is always one
			steps = append(steps, step{ip("replace", x), ip("del", x)})
		}
		for _, x := range gone {
			steps = append(steps, step{ip("del", x), ip("replace", x)})
		}
		if again {
			steps = append(steps, step{ip("replace", added...), nothing})
		}
		steps = append(steps, step{routes, nothing})
		text = wgconf.SetInterface(text, "Address", strings.Join(want, ", "))
	}
	if c.ReplaceKey {
		if !file.HasPrivateKey {
			// A command loads it at the next start; the new one would be lost.
			return "", refuse(http.StatusConflict, "private_key_elsewhere")
		}
		before, err := a.privateKey(ctx, name)
		if err != nil {
			return "", err
		}
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return "", err
		}
		private := base64.StdEncoding.EncodeToString(k.Bytes())
		wantKey = base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
		set := func(key string) func(context.Context) error {
			return func(ctx context.Context) error {
				return a.wg(ctx, key, "set", name, "private-key", "/dev/stdin")
			}
		}
		steps = append(steps, step{set(private), set(before)})
		text = wgconf.SetInterface(text, "PrivateKey", private)
	}
	if len(steps) == 0 {
		return now.PublicKey, nil
	}

	if err := keepVersion(a.ifaceDir, name, old); err != nil {
		return "", fmt.Errorf("keeping the old file: %w", err)
	}
	if err := replaceFile(path, text); err != nil {
		return "", fmt.Errorf("writing the file: %w", err)
	}
	for i, s := range steps {
		if err = s.do(ctx); err == nil && i == len(steps)-1 {
			var after *wgstate.Interface
			if after, err = a.state(ctx, name); err == nil && (after.PublicKey != wantKey || after.ListenPort != wantPort) {
				err = errors.New("WireGuard shows something else than expected after the change")
			}
			if err == nil && moved {
				err = a.checkSet(name, want, gone)
			}
		}
		if err != nil {
			ctx, cancel := undoTime(ctx)
			defer cancel()
			bad := replaceFile(path, old)
			var notes []error
			for _, u := range slices.Backward(steps[:i+1]) {
				notes = append(notes, u.undo(ctx))
			}
			// A step that never worked can't be taken back either. So the result counts.
			back, err2 := a.state(ctx, name)
			if err2 == nil && (back.PublicKey != now.PublicKey || back.ListenPort != now.ListenPort) {
				err2 = errors.New("WireGuard isn't as before")
			}
			if err2 == nil && moved {
				err2 = a.checkSet(name, addrs, nil)
			}
			if bad = errors.Join(bad, err2, routesBack); bad != nil {
				bad = errors.Join(append(notes, bad)...)
				slog.Error("taking a change back failed, please look at the interface", "interface", name, "error", bad)
			}
			return "", errors.Join(undone(bad), err, bad)
		}
	}
	slog.Info("interface changed", "interface", name, "port", wantPort, "addresses", c.Addresses, "new_key", c.ReplaceKey, "public_key", wantKey)
	return wantKey, nil
}

// undoTime gives a change that failed enough time to go back, also if it failed
// because its own time was over.
func undoTime(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
}

// undone is the answer after going back. It must not say that all is well if it isn't.
func undone(bad error) error {
	if bad != nil {
		return refuse(http.StatusInternalServerError, "undo_failed")
	}
	return refuse(http.StatusInternalServerError, "change_undone")
}

// canonical writes addresses the way the system shows them: FD00:0::1/64 and
// fd00::1/64 are the same.
func canonical(list []string) []string {
	out := []string{}
	for _, s := range list {
		if p, err := netip.ParsePrefix(s); err == nil {
			s = p.String()
		} else if x, err := netip.ParseAddr(s); err == nil {
			s = netip.PrefixFrom(x, x.BitLen()).String()
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func sameRange(a, b string) bool {
	x, err1 := netip.ParsePrefix(a)
	y, err2 := netip.ParsePrefix(b)
	return err1 == nil && err2 == nil && x.Masked() == y.Masked()
}

// checkSet compares the addresses of the interface with what they should be.
func (a *Agent) checkSet(name string, want, gone []string) error {
	now, err := a.ownAddresses(name)
	if err != nil {
		return err
	}
	for _, x := range want {
		if !slices.Contains(now, x) {
			return fmt.Errorf("the address %s is missing after the change", x)
		}
	}
	for _, x := range gone {
		if slices.Contains(now, x) {
			return fmt.Errorf("the address %s is still there after the change", x)
		}
	}
	return nil
}

func ownAddresses(name string) (out []string, err error) {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	as, err := i.Addrs()
	if err != nil {
		return nil, err
	}
	for _, a := range as {
		out = append(out, a.String())
	}
	return canonical(out), nil
}

// ownRange says whether an interface may have this range. Otherwise a wrong or stolen
// server program could pull the traffic for addresses on the internet into the tunnel.
// Who really has public addresses in the tunnel names them on the host.
func (a *Agent) ownRange(p netip.Prefix, before []netip.Prefix) bool {
	p = p.Masked()
	return within(p, private) || within(p, prefixes(a.limits.Ranges)) ||
		slices.ContainsFunc(before, func(o netip.Prefix) bool { return o.Masked() == p }) // it was there already
}

// checkAddresses makes sure that every device keeps its place and that the range
// doesn't cover another network of this computer.
func (a *Agent) checkAddresses(name string, list []string, file wgconf.File, now *wgstate.Interface) error {
	before := prefixes(file.Addresses)
	var own []netip.Prefix
	for _, s := range list {
		p, err := netip.ParsePrefix(s)
		x := p.Addr()
		if err != nil || p.IsSingleIP() || x.IsLoopback() || x.IsMulticast() || x.IsLinkLocalUnicast() || x.IsUnspecified() || x.Is4In6() ||
			x.Is4() && p.Bits() < 8 || x.Is6() && p.Bits() < 32 || x == p.Masked().Addr() {
			return refuse(http.StatusUnprocessableEntity, "address_invalid", "address", s)
		}
		if !a.ownRange(p, before) {
			return refuse(http.StatusForbidden, "range_not_private", "range", p.Masked().String())
		}
		if slices.ContainsFunc(own, p.Overlaps) {
			return refuse(http.StatusUnprocessableEntity, "range_overlaps", "address", s)
		}
		own = append(own, p)
	}
	others, err := a.otherAddresses(name)
	if err != nil {
		return err
	}
	others = append(others, a.behind(name)...)
	for _, p := range own {
		if slices.ContainsFunc(others, p.Overlaps) {
			return refuse(http.StatusConflict, "range_overlaps", "address", p.String())
		}
	}
	check := func(ips []string) error {
		for _, s := range ips {
			r := netip.MustParsePrefix(s)
			in := func(p netip.Prefix) bool { return p.Contains(r.Addr()) }
			if r.IsSingleIP() && slices.ContainsFunc(before, in) && !slices.ContainsFunc(own, in) {
				return refuse(http.StatusConflict, "range_in_use", "address", s)
			}
			if !r.IsSingleIP() && slices.ContainsFunc(own, r.Overlaps) && !slices.ContainsFunc(before, r.Overlaps) {
				return refuse(http.StatusConflict, "range_overlaps", "address", s) // a network behind a device
			}
			if slices.ContainsFunc(own, func(p netip.Prefix) bool { return r.IsSingleIP() && p.Addr() == r.Addr() }) {
				return refuse(http.StatusConflict, "address_in_use", "address", s)
			}
		}
		return nil
	}
	for _, p := range now.Peers {
		if err := check(p.AllowedIPs); err != nil {
			return err
		}
	}
	for _, p := range file.Peers {
		if err := check(p.AllowedIPs); err != nil {
			return err
		}
	}
	return nil
}

// otherAddresses are the networks of all other interfaces of this computer.
func otherAddresses(name string) (out []netip.Prefix, err error) {
	is, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, i := range is {
		if i.Name == name {
			continue
		}
		as, err := i.Addrs()
		if err != nil {
			return nil, err
		}
		for _, a := range as {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				out = append(out, p)
			}
		}
	}
	return out, nil
}

func (a *Agent) privateKey(ctx context.Context, name string) (string, error) {
	b, err := a.runWG(ctx, "", "show", name, "private-key")
	if err != nil {
		return "", err
	}
	defer clear(b)
	k := strings.TrimSpace(string(b))
	if !wgconf.ValidKey(k) {
		return "", refuse(http.StatusConflict, "private_key_missing")
	}
	return k, nil
}

// runIP calls the program "ip".
func runIP(ctx context.Context, args ...string) error {
	cmd := exec.CommandContext(ctx, "ip", args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("ip: %w: %.300s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func (a *Agent) settings(w http.ResponseWriter, r *http.Request) {
	var c InterfaceChange
	d := json.NewDecoder(io.LimitReader(r.Body, 1<<16))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		reply(w, http.StatusBadRequest, wgconf.Notice{Code: "invalid_json"})
		return
	}
	key, err := a.ChangeInterface(r.Context(), r.PathValue("name"), c)
	a.answer(w, r, "changing the interface", map[string]string{"public_key": key}, err)
}

func (a *Agent) handOverKey(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var key string
	err := error(nil)
	switch {
	case !slices.Contains(a.Names(), name):
		err = refuse(http.StatusNotFound, "interface_not_managed")
	case !a.keyCopy:
		err = refuse(http.StatusForbidden, "key_copy_not_permitted")
	default:
		if key, err = a.privateKey(r.Context(), name); err == nil {
			slog.Warn("the private key of an interface was handed over for a copy", "interface", name)
		}
	}
	a.answer(w, r, "handing over the key", map[string]string{"private_key": key}, err)
}

// answer sends a result, or a refusal that is also in the log.
func (a *Agent) answer(w http.ResponseWriter, r *http.Request, what string, v any, err error) {
	if err == nil {
		reply(w, http.StatusOK, v)
		return
	}
	var no refusal
	if !errors.As(err, &no) {
		no = refusal{http.StatusInternalServerError, wgconf.Notice{Code: "change_failed"}}
	}
	if no.status == http.StatusInternalServerError {
		slog.Error(what+" failed", "interface", r.PathValue("name"), "error", err)
	} else {
		slog.Warn(what+" was refused", "interface", r.PathValue("name"), "reason", no.Code)
	}
	reply(w, no.status, no.Notice)
}
