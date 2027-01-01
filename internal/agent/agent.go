// SPDX-License-Identifier: MPL-2.0

// Package agent is the part that runs with root rights. It reads WireGuard, and
// changes peers if the admin of the computer gave it this permission.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"hidvedo/internal/wgconf"
	"hidvedo/internal/wgstate"
)

// Version of the answers. It changes if a field gets another meaning.
const Version = "0.0.2"

var validName = regexp.MustCompile(`^[A-Za-z0-9_=+.-]{1,15}$`)

// Agent reads the interfaces that its settings name, and no others.
type Agent struct {
	names []string
	dir   string
	state func(context.Context, string) (*wgstate.Interface, error)
	runWG func(ctx context.Context, stdin string, args ...string) ([]byte, error)

	lock     sync.Mutex // one change at a time
	stateDir string     // empty: no permission to change
	guestDir string     // empty: no permission to restrict guests
	runNFT   func(ctx context.Context, rules string) error
	ifaceDir string // empty: no permission to change interfaces
	keyCopy  bool
	runIP    func(ctx context.Context, args ...string) error
	limits   Limits

	logs       bool   // may read messages of WireGuard
	debugDir   string // empty: no permission to switch on detailed ones
	control    string // switch of the kernel
	readLog    func(ctx context.Context, since time.Time) ([]string, error)
	debugLock  sync.Mutex
	debugEnd   *time.Timer // nil: not on, or not by us
	debugUntil time.Time

	otherAddresses func(name string) ([]netip.Prefix, error)
	ownAddresses   func(name string) ([]string, error)

	creatable []string // may be created; managed like the others once they exist
	startDir  string
	startWait time.Duration
	portFree  func(int) bool
}

func splitNames(list string) (out []string, err error) {
	for _, n := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' }) {
		if !validName.MatchString(n) || n == "." || n == ".." {
			return nil, fmt.Errorf("%q is not a valid interface name", n)
		}
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out, nil
}

// New checks the names, separated by commas or spaces.
func New(names, dir string) (*Agent, error) {
	a := &Agent{limits: Limits{[]string{}, []string{}, []string{}}, dir: dir, state: wgstate.Read, runWG: runWG, runNFT: runNFT, runIP: runIP, otherAddresses: otherAddresses, ownAddresses: ownAddresses, control: "/proc/dynamic_debug/control", readLog: readLog, startWait: 20 * time.Second, portFree: portFree}
	var err error
	a.names, err = splitNames(names)
	return a, err
}

// Report is everything known about one interface. It contains no secrets.
type Report struct {
	Name        string             `json:"name"`
	File        *wgconf.File       `json:"file"`    // null: can't be read, see notices
	Running     *wgstate.Interface `json:"running"` // null: down or can't be read
	Differences []wgconf.Notice    `json:"differences"`
	Notices     []wgconf.Notice    `json:"notices"`
	Restricted  []string           `json:"restricted"` // addresses of guests, held back by the firewall
}

// State is the answer about everything.
type State struct {
	Version     string          `json:"version"`
	Permissions map[string]bool `json:"permissions"`
	Limits      Limits          `json:"limits"`
	Creatable   []string        `json:"creatable"` // interfaces that may be created and don't exist yet
	Interfaces  []*Report       `json:"interfaces"`
}

// Names of all interfaces the agent may read.
func (a *Agent) Names() []string {
	return slices.Concat(a.names, slices.DeleteFunc(slices.Clone(a.creatable), func(n string) bool { return !a.fileThere(n) }))
}

// Check finds an agent that has nothing to do.
func (a *Agent) Check() error {
	if len(a.names)+len(a.creatable) == 0 {
		return errors.New("no interface named, for example HIDVEDO_AGENT_INTERFACES=wg0")
	}
	return nil
}

// Report reads file and running state of one interface.
func (a *Agent) Report(ctx context.Context, name string) (*Report, bool) {
	if !slices.Contains(a.Names(), name) {
		return nil, false
	}
	r := &Report{Name: name, Differences: []wgconf.Notice{}, Notices: []wgconf.Notice{}, Restricted: a.restricted(ctx, name)}

	data, err := readFile(filepath.Join(a.dir, name+".conf"))
	switch {
	case err == nil:
		f := wgconf.Parse(data)
		clear(data) // it may contain keys
		r.File = &f
	case errors.Is(err, os.ErrNotExist):
		r.Notices = append(r.Notices, wgconf.Notice{Code: "file_missing"})
	case errors.Is(err, os.ErrPermission):
		r.Notices = append(r.Notices, wgconf.Notice{Code: "file_not_permitted"})
	default:
		slog.Error("reading the file failed", "interface", name, "error", err)
		r.Notices = append(r.Notices, wgconf.Notice{Code: "file_unreadable"})
	}

	r.Running, err = a.state(ctx, name)
	switch {
	case err == nil:
	case errors.Is(err, wgstate.ErrDown):
		r.Notices = append(r.Notices, wgconf.Notice{Code: "interface_down"})
	case strings.Contains(err.Error(), "Operation not permitted"):
		r.Notices = append(r.Notices, wgconf.Notice{Code: "state_not_permitted"})
	default:
		slog.Error("reading the state failed", "interface", name, "error", err)
		r.Notices = append(r.Notices, wgconf.Notice{Code: "state_unreadable"})
	}

	if r.File != nil && r.Running != nil {
		r.Differences = compare(r.File, r.Running)
	}
	return r, true
}

const maxFile = 4 << 20

func readFile(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("not a normal file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err == nil && len(data) > maxFile {
		return nil, errors.New("file is too large")
	}
	return data, err
}

// compare lists what differs between the file and the running state.
func compare(f *wgconf.File, s *wgstate.Interface) []wgconf.Notice {
	out := []wgconf.Notice{}
	add := func(code string, params map[string]string) {
		out = append(out, wgconf.Notice{Code: code, Params: params})
	}

	if f.ListenPort != 0 && f.ListenPort != s.ListenPort {
		add("port_differs", map[string]string{"file": strconv.Itoa(f.ListenPort), "running": strconv.Itoa(s.ListenPort)})
	}
	// Keys can be loaded by a command (PostUp). Then the file must never be
	// applied as it is: WireGuard would forget these keys.
	if !f.HasPrivateKey && s.HasPrivateKey {
		add("private_key_only_running", nil)
	}

	running := map[string]wgstate.Peer{}
	for _, p := range s.Peers {
		running[p.PublicKey] = p
	}
	seen := map[string]bool{}
	for _, p := range f.Peers {
		if p.PublicKey == "" || seen[p.PublicKey] {
			continue
		}
		seen[p.PublicKey] = true
		params := func() map[string]string { return map[string]string{"public_key": p.PublicKey, "name": p.Name} }
		q, ok := running[p.PublicKey]
		if !ok {
			add("peer_not_running", params())
			continue
		}
		if !sameSet(p.AllowedIPs, q.AllowedIPs) {
			add("allowed_ips_differ", params())
		}
		if p.Keepalive != q.Keepalive {
			add("keepalive_differs", params())
		}
		switch {
		case p.HasPresharedKey && !q.HasPresharedKey:
			add("preshared_key_not_running", params())
		case !p.HasPresharedKey && q.HasPresharedKey:
			add("preshared_key_only_running", params())
		}
	}
	for _, q := range s.Peers {
		if !seen[q.PublicKey] {
			add("peer_not_in_file", map[string]string{"public_key": q.PublicKey})
		}
	}
	return out
}

func sameSet(a, b []string) bool {
	norm := func(l []string) []string {
		l = slices.Clone(l)
		slices.Sort(l)
		return slices.Compact(l)
	}
	return slices.Equal(norm(a), norm(b))
}

// Handler answers the server on the local socket. Without the
// permission to change, it only knows reading requests.
func (a *Agent) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/interfaces", func(w http.ResponseWriter, r *http.Request) {
		list := []*Report{}
		for _, n := range a.Names() {
			rep, _ := a.Report(r.Context(), n)
			list = append(list, rep)
		}
		reply(w, http.StatusOK, State{Version, map[string]bool{"change": a.stateDir != "", "logs": a.logs, "debug": a.debugDir != "", "ports": false, "guests": a.guestDir != "", "interface": a.ifaceDir != "", "key_copy": a.keyCopy, "create": len(a.creatable) > 0}, a.limits, append([]string{}, a.Creatable()...), list})
	})
	mux.HandleFunc("GET /v1/interfaces/{name}", func(w http.ResponseWriter, r *http.Request) {
		rep, ok := a.Report(r.Context(), r.PathValue("name"))
		if !ok {
			// The same answer for "doesn't exist" and "not named in the settings".
			reply(w, http.StatusNotFound, wgconf.Notice{Code: "interface_not_managed"})
			return
		}
		reply(w, http.StatusOK, rep)
	})
	mux.HandleFunc("POST /v1/interfaces/{name}", a.create)
	mux.HandleFunc("POST /v1/interfaces/{name}/changes", a.change)
	mux.HandleFunc("PUT /v1/interfaces/{name}/guests", a.guests)
	mux.HandleFunc("POST /v1/interfaces/{name}/settings", a.settings)
	mux.HandleFunc("POST /v1/interfaces/{name}/private-key", a.handOverKey)
	mux.HandleFunc("GET /v1/interfaces/{name}/search", a.search)
	mux.HandleFunc("POST /v1/interfaces/{name}/search", a.search)
	mux.HandleFunc("DELETE /v1/interfaces/{name}/search", a.search)
	return mux
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Warn("sending the answer failed", "error", err)
	}
}
