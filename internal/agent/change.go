// SPDX-License-Identifier: MPL-2.0

package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"hidvedo/internal/wgconf"
	"hidvedo/internal/wgstate"
)

// Action is one of the few things the agent can do. There is none for commands
// or for settings of the interface.
type Action struct {
	Do           string   `json:"do"` // add, remove, pause, resume
	PublicKey    string   `json:"public_key"`
	PresharedKey string   `json:"preshared_key,omitempty"` // only for add
	AllowedIPs   []string `json:"allowed_ips,omitempty"`   // only for add
	Networks     []string `json:"networks,omitempty"`      // only for add: whole networks behind the device
	Name         string   `json:"name,omitempty"`          // only for add
}

// Change is a list of actions that are done together or not at all.
type Change struct {
	FileHash string   `json:"file_hash"` // of the file the server knows
	Actions  []Action `json:"actions"`
}

// refusal is an answer to a change that can't be done.
type refusal struct {
	status int
	wgconf.Notice
}

func (r refusal) Error() string { return r.Code }

func refuse(status int, code string, kv ...string) error {
	n := wgconf.Notice{Code: code}
	if len(kv) == 2 {
		n.Params = map[string]string{kv[0]: kv[1]}
	}
	return refusal{status, n}
}

const keepOld = 10 // earlier versions of a file

var version = regexp.MustCompile(`^-\d{8}T\d{6}\.\d{6}\.conf$`)

// AllowChange gives the permission to change. dir is for earlier versions of
// the files and for keys that must be remembered while a peer is paused.
func (a *Agent) AllowChange(dir string) { a.stateDir = dir }

// MayChange says whether there is the permission to change.
func (a *Agent) MayChange() bool { return a.stateDir != "" }

// Apply does a change and returns the fingerprint of the new file.
func (a *Agent) Apply(ctx context.Context, name string, c Change) (string, error) {
	if !slices.Contains(a.Names(), name) {
		return "", refuse(http.StatusNotFound, "interface_not_managed")
	}
	if a.stateDir == "" {
		return "", refuse(http.StatusForbidden, "change_not_permitted")
	}
	a.lock.Lock()
	defer a.lock.Unlock()
	// From here on, a visitor who goes away doesn't stop us halfway.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()

	path := filepath.Join(a.dir, name+".conf")
	if st, err := os.Lstat(path); err != nil {
		return "", err
	} else if !st.Mode().IsRegular() {
		return "", refuse(http.StatusConflict, "file_is_link") // another tool looks after it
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
	before, err := a.state(ctx, name)
	if errors.Is(err, wgstate.ErrDown) {
		return "", refuse(http.StatusConflict, "interface_down")
	}
	if err != nil {
		return "", err
	}
	steps, text, err := a.plan(ctx, name, c.Actions, old, file, before)
	if err != nil {
		return "", err
	}
	defer clear(text)

	if err := keepVersion(a.stateDir, name, old); err != nil {
		return "", fmt.Errorf("keeping the old file: %w", err)
	}
	if err := replaceFile(path, text); err != nil {
		return "", fmt.Errorf("writing the file: %w", err)
	}
	for i, s := range steps {
		if err = a.wg(ctx, s.psk, s.args...); err != nil {
			err = fmt.Errorf("wg set: %w", err)
		} else if err = a.setRoutes(ctx, name, s); err != nil {
			// undone below
		} else if steps[i].routed = true; i == len(steps)-1 {
			err = a.verify(ctx, name, steps)
		}
		if err != nil {
			ctx, cancel := undoTime(ctx)
			defer cancel()
			bad := a.undo(ctx, name, path, old, steps[:i+1])
			why := undone(bad)
			if no := (refusal{}); bad == nil && errors.As(err, &no) {
				why = no
			}
			return "", errors.Join(why, err, bad)
		}
	}
	for _, s := range steps {
		slog.Info("change", "interface", name, "action", s.do, "public_key", s.key)
		if s.do == "resume" || s.do == "remove" {
			os.Remove(a.pskFile(name, s.key))
		}
	}
	return wgconf.Parse(text).Hash, nil
}

// step is an action as a call of "wg set", and how to take it back.
type step struct {
	do, key string
	args    []string
	psk     string
	want    []string // allowed addresses afterwards; nil: the peer is gone
	undo    []string
	undoPSK string
	routes  []string // to networks behind the device
	routed  bool     // they were set or taken away
}

func set(name string, s wgconf.Settings) []string {
	args := []string{"set", name, "peer", s.PublicKey, "allowed-ips", strings.Join(s.AllowedIPs, ",")}
	if s.Keepalive > 0 {
		args = append(args, "persistent-keepalive", strconv.Itoa(s.Keepalive))
	}
	if s.Endpoint != "" {
		args = append(args, "endpoint", s.Endpoint)
	}
	if s.PresharedKey != "" {
		args = append(args, "preshared-key", "/dev/stdin")
	}
	return args
}

// plan checks every action and works out the new file, without changing anything.
func (a *Agent) plan(ctx context.Context, name string, actions []Action, data []byte, file wgconf.File, now *wgstate.Interface) ([]step, []byte, error) {
	if len(actions) == 0 || len(actions) > 1000 {
		return nil, nil, refuse(http.StatusUnprocessableEntity, "actions_invalid")
	}
	psks, err := a.presharedKeys(ctx, name)
	if err != nil {
		return nil, nil, err
	}
	running := map[string]wgstate.Peer{}
	owner := map[netip.Prefix]string{} // who has an address now
	for _, p := range now.Peers {
		running[p.PublicKey] = p
		for _, r := range p.AllowedIPs {
			owner[netip.MustParsePrefix(r)] = p.PublicKey
		}
	}
	// Peers that are only in the file get their addresses back at the next start.
	for _, p := range file.Peers {
		for _, r := range p.AllowedIPs {
			if o := netip.MustParsePrefix(r); owner[o] == "" {
				owner[o] = p.PublicKey
			}
		}
	}
	guarded := a.guarded(data, file, now)
	known := func(k string) bool {
		_, up := running[k]
		return up || slices.ContainsFunc(file.Peers, func(p wgconf.Peer) bool { return p.PublicKey == k }) || slices.Contains(file.Paused, k)
	}
	touched := map[string]bool{}
	var steps []step
	for _, x := range actions {
		if !wgconf.ValidKey(x.PublicKey) || x.PublicKey == now.PublicKey || touched[x.PublicKey] {
			return nil, nil, refuse(http.StatusUnprocessableEntity, "public_key_invalid")
		}
		touched[x.PublicKey] = true
		s := step{do: x.Do, key: x.PublicKey, args: []string{"set", name, "peer", x.PublicKey, "remove"}}
		s.undo = s.args // for a new peer: take it out again
		if p, up := running[x.PublicKey]; up {
			o := wgconf.Settings{PublicKey: p.PublicKey, PresharedKey: psks[p.PublicKey], AllowedIPs: p.AllowedIPs, Keepalive: p.Keepalive, Endpoint: p.Endpoint}
			s.undo, s.undoPSK = set(name, o), o.PresharedKey
		}
		// What is there now decides, in WireGuard and in the file, also if it is paused.
		var has []string
		if p, up := running[x.PublicKey]; up {
			has = p.AllowedIPs
		}
		for _, p := range file.Peers {
			if p.PublicKey == x.PublicKey {
				has = append(slices.Clone(has), p.AllowedIPs...)
			}
		}
		if slices.Contains(file.Paused, x.PublicKey) {
			has = append(slices.Clone(has), wgconf.PausedIPs(data, x.PublicKey)...)
		}
		if err := a.allowed(x.PublicKey, has); err != nil {
			return nil, nil, err
		}
		switch x.Do {
		case "add":
			if known(x.PublicKey) {
				return nil, nil, refuse(http.StatusConflict, "public_key_in_use")
			}
			if x.PresharedKey != "" && !wgconf.ValidKey(x.PresharedKey) {
				return nil, nil, refuse(http.StatusUnprocessableEntity, "preshared_key_invalid")
			}
			ips, err := deviceAddresses(x.AllowedIPs, file.Addresses)
			if err != nil {
				return nil, nil, err
			}
			if err := a.allowed(x.PublicKey, ips); err != nil {
				return nil, nil, err
			}
			nets, err := a.networks(name, x.Networks, file.Addresses)
			if err != nil {
				return nil, nil, err
			}
			if len(nets) > 0 && routesElsewhere(data) {
				return nil, nil, refuse(http.StatusConflict, "routes_elsewhere")
			}
			for _, r := range nets {
				for o, k := range owner {
					if k != x.PublicKey && o.Overlaps(netip.MustParsePrefix(r)) {
						return nil, nil, refuse(http.StatusConflict, "address_in_use", "address", r)
					}
				}
			}
			ips = append(ips, nets...)
			s.routes = nets
			if err := free(owner, guarded, ips, x.PublicKey); err != nil {
				return nil, nil, err
			}
			n := wgconf.Settings{PublicKey: x.PublicKey, PresharedKey: x.PresharedKey, AllowedIPs: ips}
			data = wgconf.Add(data, x.Name, n)
			s.args, s.psk, s.want = set(name, n), x.PresharedKey, ips
		case "remove", "pause":
			if x.Do == "remove" {
				if !routesElsewhere(data) {
					s.routes = networksOnly(has)
					slices.Sort(s.routes)
					s.routes = slices.Compact(s.routes)
				}
				data2, err := wgconf.Remove(data, x.PublicKey) // everywhere, if it is there twice
				if err == nil {
					data = data2
				} else if _, up := running[x.PublicKey]; !up {
					return nil, nil, refuse(http.StatusNotFound, "peer_unknown")
				}
			} else {
				data2, inFile, err := wgconf.Pause(data, x.PublicKey)
				if errors.Is(err, wgconf.ErrTwice) {
					return nil, nil, refuse(http.StatusConflict, "peer_twice")
				}
				if err != nil {
					return nil, nil, refuse(http.StatusNotFound, "peer_unknown")
				}
				data = data2
				if k := psks[x.PublicKey]; k != "" && inFile.PresharedKey == "" {
					// A command had loaded this key. WireGuard forgets it with the peer.
					if err := os.WriteFile(a.pskFile(name, x.PublicKey), []byte(k), 0o600); err != nil {
						return nil, nil, err
					}
				}
			}
			for r, k := range owner {
				if k == x.PublicKey {
					delete(owner, r)
				}
			}
		case "resume":
			data2, o, err := wgconf.Resume(data, x.PublicKey)
			if errors.Is(err, wgconf.ErrTwice) {
				return nil, nil, refuse(http.StatusConflict, "peer_twice")
			}
			if err != nil {
				return nil, nil, refuse(http.StatusNotFound, "peer_unknown")
			}
			data = data2
			if o.PresharedKey == "" {
				b, err := os.ReadFile(a.pskFile(name, x.PublicKey))
				if err != nil && !errors.Is(err, os.ErrNotExist) {
					return nil, nil, err
				}
				o.PresharedKey = string(b)
			}
			if err := free(owner, guarded, o.AllowedIPs, x.PublicKey); err != nil {
				return nil, nil, err
			}
			if !routesElsewhere(data) {
				s.routes = networksOnly(o.AllowedIPs)
			}
			s.args, s.psk, s.want = set(name, o), o.PresharedKey, append([]string{}, o.AllowedIPs...)
		default:
			return nil, nil, refuse(http.StatusUnprocessableEntity, "action_unknown")
		}
		steps = append(steps, s)
	}
	return steps, data, nil
}

// guarded are the ranges of protected devices. WireGuard sends traffic to the smallest
// range that fits, so another device with a part of it would take it away. A range that
// covers a whole range of the interface doesn't count: nobody could get an address then.
func (a *Agent) guarded(data []byte, file wgconf.File, now *wgstate.Interface) (out []netip.Prefix) {
	var all []string
	for _, k := range a.limits.Protected {
		for _, p := range now.Peers {
			if p.PublicKey == k {
				all = append(all, p.AllowedIPs...)
			}
		}
		for _, p := range file.Peers {
			if p.PublicKey == k {
				all = append(all, p.AllowedIPs...)
			}
		}
		all = append(all, wgconf.PausedIPs(data, k)...)
	}
	own := prefixes(file.Addresses)
	return slices.DeleteFunc(prefixes(all), func(p netip.Prefix) bool {
		return slices.ContainsFunc(own, func(o netip.Prefix) bool { return within(o.Masked(), []netip.Prefix{p}) })
	})
}

func free(owner map[netip.Prefix]string, guarded []netip.Prefix, ips []string, key string) error {
	for _, r := range ips {
		p := netip.MustParsePrefix(r)
		if k := owner[p]; k != "" && k != key || slices.ContainsFunc(guarded, p.Overlaps) {
			return refuse(http.StatusConflict, "address_in_use", "address", r)
		}
		owner[p] = key
	}
	return nil
}

// deviceAddresses only allows single addresses inside the ranges of the
// interface. So the server can't direct other traffic into the tunnel.
func deviceAddresses(ips, ranges []string) (out []string, err error) {
	for _, s := range ips {
		r, ok := wgconf.NormalizeRange(s)
		if !ok {
			return nil, refuse(http.StatusUnprocessableEntity, "address_invalid", "address", s)
		}
		p := netip.MustParsePrefix(r)
		fits := slices.ContainsFunc(ranges, func(own string) bool {
			o, err := netip.ParsePrefix(own)
			return err == nil && o.Contains(p.Addr()) && o.Addr() != p.Addr()
		})
		if !p.IsSingleIP() || !fits {
			return nil, refuse(http.StatusUnprocessableEntity, "address_not_in_range", "address", r)
		}
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil, refuse(http.StatusUnprocessableEntity, "address_missing")
	}
	return out, nil
}

// setRoutes follows a step. While a device is paused, its routes stay: the traffic
// for its network then ends here and doesn't look for another way.
func (a *Agent) setRoutes(ctx context.Context, name string, s step) error {
	if s.do == "remove" {
		a.deleteRoutes(ctx, name, s.routes)
		return nil
	}
	return a.addRoutes(ctx, name, s.routes, s.do == "resume")
}

func (a *Agent) verify(ctx context.Context, name string, steps []step) error {
	now, err := a.state(ctx, name)
	if err != nil {
		return err
	}
	for _, s := range steps {
		i := slices.IndexFunc(now.Peers, func(p wgstate.Peer) bool { return p.PublicKey == s.key })
		if (i < 0) != (s.want == nil) || i >= 0 && !sameSet(now.Peers[i].AllowedIPs, s.want) {
			return errors.New("WireGuard shows something else than expected after the change")
		}
	}
	return nil
}

func (a *Agent) undo(ctx context.Context, name, path string, old []byte, steps []step) error {
	errs := []error{replaceFile(path, old)}
	for _, s := range slices.Backward(steps) {
		errs = append(errs, a.wg(ctx, s.undoPSK, s.undo...))
		switch {
		case !s.routed:
		case s.do == "add":
			a.deleteRoutes(ctx, name, s.routes)
		case s.do == "remove":
			errs = append(errs, a.addRoutes(ctx, name, s.routes, true))
		}
	}
	if err := errors.Join(errs...); err != nil {
		slog.Error("taking a change back failed, please look at the interface", "interface", name, "error", err)
		return err
	}
	slog.Warn("a change failed, the old state is back", "interface", name)
	return nil
}

func (a *Agent) presharedKeys(ctx context.Context, name string) (map[string]string, error) {
	out, err := a.runWG(ctx, "", "show", name, "preshared-keys")
	if err != nil {
		return nil, err
	}
	defer clear(out)
	m := map[string]string{}
	for l := range strings.Lines(string(out)) {
		if k, v, _ := strings.Cut(strings.TrimSpace(l), "\t"); wgconf.ValidKey(v) {
			m[k] = v
		}
	}
	return m, nil
}

func (a *Agent) wg(ctx context.Context, psk string, args ...string) error {
	_, err := a.runWG(ctx, psk, args...)
	return err
}

// runWG calls the program "wg". Keys only go through the pipe, never into the
// arguments, where every user of the computer could see them.
func runWG(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "wg", args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	// A real pipe: AppArmor often doesn't let wg read anything else.
	cmd.Stdin = strings.NewReader(stdin + "\n")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

func (a *Agent) pskFile(name, key string) string {
	h := sha256.Sum256([]byte(key))
	return filepath.Join(a.stateDir, name+"-"+hex.EncodeToString(h[:8])+".psk")
}

func keepVersion(dir, name string, data []byte) error {
	f := filepath.Join(dir, name+"-"+time.Now().UTC().Format("20060102T150405.000000")+".conf")
	if err := os.WriteFile(f, data, 0o600); err != nil {
		return err
	}
	all, err := filepath.Glob(filepath.Join(dir, name+"-*.conf"))
	if err != nil {
		return err
	}
	// Without those of an interface called, for example, wg0-guests.
	all = slices.DeleteFunc(all, func(f string) bool { return !version.MatchString(filepath.Base(f)[len(name):]) })
	slices.Sort(all)
	for len(all) > keepOld {
		if err := os.Remove(all[0]); err != nil {
			return err
		}
		all = all[1:]
	}
	return nil
}

// replaceFile writes a complete new file and then swaps it in, so that there is
// never half a file. Owner and rights stay the same.
func replaceFile(path string, data []byte) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	tmp := path + ".hidvedo-new"
	os.Remove(tmp) // left over from a crash
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	defer f.Close()
	if s, ok := st.Sys().(*syscall.Stat_t); ok && (int(s.Uid) != os.Getuid() || int(s.Gid) != os.Getgid()) {
		if err := f.Chown(int(s.Uid), int(s.Gid)); err != nil {
			return err
		}
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := errors.Join(f.Chmod(st.Mode().Perm()), f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (a *Agent) change(w http.ResponseWriter, r *http.Request) {
	var c Change
	d := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	d.DisallowUnknownFields() // also refuses commands such as PostUp
	if err := d.Decode(&c); err != nil {
		reply(w, http.StatusBadRequest, wgconf.Notice{Code: "invalid_json"})
		return
	}
	hash, err := a.Apply(r.Context(), r.PathValue("name"), c)
	if err == nil {
		reply(w, http.StatusOK, map[string]string{"file_hash": hash})
		return
	}
	var no refusal
	if !errors.As(err, &no) {
		no = refusal{http.StatusInternalServerError, wgconf.Notice{Code: "change_failed"}}
	}
	if no.status == http.StatusInternalServerError {
		slog.Error("a change failed", "interface", r.PathValue("name"), "error", err)
	} else {
		// Somebody may be trying out the limits. The server could hide it, we don't.
		keys := []string{}
		for _, x := range c.Actions {
			if wgconf.ValidKey(x.PublicKey) && len(keys) < 5 {
				keys = append(keys, x.PublicKey)
			}
		}
		slog.Warn("a change was refused", "interface", r.PathValue("name"), "reason", no.Code, "public_keys", keys)
	}
	reply(w, no.status, no.Notice)
}
