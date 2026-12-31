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
	type step struct{ do, undo func() error }
	var steps []step
	wantKey, wantPort := now.PublicKey, now.ListenPort
	if c.ListenPort != 0 && c.ListenPort != now.ListenPort {
		if c.ListenPort < 1 || c.ListenPort > 65535 {
			return "", refuse(http.StatusUnprocessableEntity, "port_invalid")
		}
		wantPort = c.ListenPort
		set := func(p int) func() error {
			return func() error { return a.wg(ctx, "", "set", name, "listen-port", strconv.Itoa(p)) }
		}
		steps = append(steps, step{set(c.ListenPort), set(now.ListenPort)})
		text = wgconf.SetInterface(text, "ListenPort", strconv.Itoa(c.ListenPort))
	}
	if len(c.Addresses) > 0 && !sameSet(c.Addresses, file.Addresses) {
		if err := a.checkAddresses(name, c.Addresses, file, now); err != nil {
			return "", err
		}
		ip := func(do, addr string) func() error {
			return func() error { return a.runIP(ctx, "address", do, addr, "dev", name) }
		}
		for _, x := range c.Addresses { // first the new ones, so that there is always one
			if !slices.Contains(file.Addresses, x) {
				steps = append(steps, step{ip("replace", x), ip("del", x)})
			}
		}
		for _, x := range file.Addresses {
			if !slices.Contains(c.Addresses, x) {
				steps = append(steps, step{ip("del", x), ip("replace", x)})
			}
		}
		text = wgconf.SetInterface(text, "Address", strings.Join(c.Addresses, ", "))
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
		set := func(key string) func() error {
			return func() error { return a.wg(ctx, key, "set", name, "private-key", "/dev/stdin") }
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
		if err = s.do(); err == nil && i == len(steps)-1 {
			var after *wgstate.Interface
			if after, err = a.state(ctx, name); err == nil && (after.PublicKey != wantKey || after.ListenPort != wantPort) {
				err = errors.New("WireGuard shows something else than expected after the change")
			}
		}
		if err != nil {
			errs := []error{refuse(http.StatusInternalServerError, "change_undone"), err, replaceFile(path, old)}
			for _, u := range slices.Backward(steps[:i+1]) {
				errs = append(errs, u.undo())
			}
			return "", errors.Join(errs...)
		}
	}
	slog.Info("interface changed", "interface", name, "port", wantPort, "addresses", c.Addresses, "new_key", c.ReplaceKey, "public_key", wantKey)
	return wantKey, nil
}

// checkAddresses makes sure that every device keeps its place and that the range
// doesn't cover another network of this computer.
func (a *Agent) checkAddresses(name string, list []string, file wgconf.File, now *wgstate.Interface) error {
	var own []netip.Prefix
	for _, s := range list {
		p, err := netip.ParsePrefix(s)
		x := p.Addr()
		if err != nil || p.IsSingleIP() || x.IsLoopback() || x.IsMulticast() || x.IsLinkLocalUnicast() || x.IsUnspecified() || x.Is4In6() ||
			x.Is4() && p.Bits() < 8 || x.Is6() && p.Bits() < 32 || x == p.Masked().Addr() {
			return refuse(http.StatusUnprocessableEntity, "address_invalid", "address", s)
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
	var before []netip.Prefix
	for _, s := range file.Addresses {
		if p, err := netip.ParsePrefix(s); err == nil {
			before = append(before, p)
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
