// SPDX-License-Identifier: MPL-2.0

package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"hidvedo/internal/profile"
	"hidvedo/internal/wgconf"
	"hidvedo/internal/wgstate"
)

type fakeIface struct {
	private string
	port    int
	calls   []string
	fail    string // a call with this text fails
	addrs   []string
}

func ifaceAgent(t *testing.T) (*Agent, *fakeIface, func() string) {
	t.Helper()
	private, _, err := profile.NewKeys()
	if err != nil {
		t.Fatal(err)
	}
	a := testAgent(t, "[Interface]\nPrivateKey = "+private+"\nAddress = 10.0.0.1/24, fd00::1/64\nListenPort = 51820\n\n[Peer]\nPublicKey = "+key('a')+"\nAllowedIPs = 10.0.0.2/32\n", nil, nil)
	f := &fakeIface{private: private, port: 51820, addrs: []string{"10.0.0.1/24", "fd00::1/64"}}
	do := func(args []string) error {
		c := strings.Join(args, " ")
		f.calls = append(f.calls, c)
		if f.fail != "" && strings.Contains(c, f.fail) {
			return errors.New("broken")
		}
		return nil
	}
	a.state = func(context.Context, string) (*wgstate.Interface, error) {
		pub, _ := profile.PublicKey(f.private)
		return &wgstate.Interface{PublicKey: pub, ListenPort: f.port, Peers: []wgstate.Peer{{PublicKey: key('a'), AllowedIPs: []string{"10.0.0.2/32"}}}}, nil
	}
	a.runWG = func(_ context.Context, stdin string, args ...string) ([]byte, error) {
		if err := do(args); err != nil {
			return nil, err
		}
		switch {
		case args[0] == "show":
			return []byte(f.private + "\n"), nil
		case args[2] == "listen-port":
			f.port, _ = strconv.Atoi(args[3])
		case args[2] == "private-key":
			f.private = stdin
		}
		return nil, nil
	}
	a.runIP = func(ctx context.Context, args ...string) error {
		if err := errors.Join(ctx.Err(), do(args)); err != nil {
			return err
		}
		switch x := args[2]; args[1] {
		case "replace":
			if !slices.Contains(f.addrs, x) {
				f.addrs = append(f.addrs, x)
			}
		case "del": // Linux also takes the others of the same range, if it was the first
			first := slices.IndexFunc(f.addrs, func(y string) bool { return sameRange(x, y) })
			if first >= 0 && f.addrs[first] == x {
				f.addrs = slices.DeleteFunc(f.addrs, func(y string) bool { return sameRange(x, y) })
			} else {
				f.addrs = slices.DeleteFunc(f.addrs, func(y string) bool { return x == y })
			}
		}
		return nil
	}
	a.ownAddresses = func(string) ([]string, error) { return f.addrs, nil }
	a.otherAddresses = func(string) ([]netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix("192.168.1.5/24")}, nil
	}
	a.AllowInterface(t.TempDir())
	return a, f, func() string { b, _ := os.ReadFile(filepath.Join(a.dir, "wg0.conf")); return string(b) }
}

func TestChangeInterface(t *testing.T) {
	a, f, file := ifaceAgent(t)
	var logged bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	hash := func() string { return wgconf.Parse([]byte(file())).Hash }
	oldKey, start := f.private, file()
	pub, err := a.ChangeInterface(t.Context(), "wg0", InterfaceChange{FileHash: hash(), ListenPort: 443, Addresses: []string{"10.0.0.1/23", "fd00::1/64"}, ReplaceKey: true})
	if err != nil {
		t.Fatal(err)
	}
	if want, _ := profile.PublicKey(f.private); pub != want || f.private == oldKey || f.port != 443 {
		t.Error(pub, f.port)
	}
	text := file()
	for _, want := range []string{"ListenPort = 443\n", "Address = 10.0.0.1/23, fd00::1/64\n", "PrivateKey = " + f.private + "\n", "AllowedIPs = 10.0.0.2/32"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing", want)
		}
	}
	all := strings.Join(f.calls, "\n")
	if !strings.Contains(all, "address replace 10.0.0.1/23 dev wg0\naddress del 10.0.0.1/24 dev wg0") || strings.Contains(all, "fd00") {
		t.Error(all)
	}
	if strings.Contains(all+logged.String(), f.private) || strings.Contains(all+logged.String(), oldKey) {
		t.Error("a private key is in the arguments or in the log")
	}
	if kept, _ := filepath.Glob(filepath.Join(a.ifaceDir, "wg0-*.conf")); len(kept) != 1 {
		t.Error("the old file isn't kept")
	}
	n := len(f.calls)
	if _, err := a.ChangeInterface(t.Context(), "wg0", InterfaceChange{FileHash: hash(), ListenPort: 443}); err != nil || len(f.calls) != n {
		t.Error("nothing to do, but something was done", err)
	}

	// Something breaks at the end: everything is as before.
	a, f, file = ifaceAgent(t)
	start, oldKey = file(), f.private
	f.fail = "private-key /dev/stdin"
	_, err = a.ChangeInterface(t.Context(), "wg0", InterfaceChange{FileHash: hash(), ListenPort: 443, Addresses: []string{"10.0.0.1/24"}, ReplaceKey: true})
	wantCode(t, err, "change_undone")
	if file() != start || f.port != 51820 || f.private != oldKey || !strings.Contains(strings.Join(f.calls, "\n"), "address replace fd00::1/64 dev wg0") {
		t.Error("not undone:", f.port, f.calls)
	}
}

// A network behind a device: with the address, the system also takes its route away.
func TestChangeInterfaceKeepsRoutes(t *testing.T) {
	for name, c := range map[string]struct {
		table, fail, code string
		route             bool // must be there at the end
	}{
		"change":                     {"", "", "", true},
		"routes of somebody else":    {"Table = off\n", "", "", false},
		"back again":                 {"", "private-key /dev/stdin", "change_undone", true},
		"back again without a route": {"", "route add", "undo_failed", false},
	} {
		a, f, file := ifaceAgent(t)
		if c.table != "" {
			if err := os.WriteFile(filepath.Join(a.dir, "wg0.conf"), []byte(strings.Replace(file(), "\n\n[Peer]", "\n"+c.table+"\n[Peer]", 1)), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		state, ip, route := a.state, a.runIP, true
		a.state = func(ctx context.Context, n string) (*wgstate.Interface, error) {
			i, err := state(ctx, n)
			i.Peers = append(i.Peers, wgstate.Peer{PublicKey: key('n'), AllowedIPs: []string{"10.0.0.9/32", "192.168.77.0/24"}})
			return i, err
		}
		a.runIP = func(ctx context.Context, args ...string) error {
			err := ip(ctx, args...)
			if args[0] == "address" && args[1] == "del" {
				route = false
			}
			if args[0] == "route" && err == nil {
				if route {
					return errors.New("RTNETLINK answers: File exists")
				}
				route = args[1] == "add" && args[2] == "192.168.77.0/24"
			}
			return err
		}
		f.fail = c.fail
		_, err := a.ChangeInterface(t.Context(), "wg0", InterfaceChange{FileHash: wgconf.Parse([]byte(file())).Hash, Addresses: []string{"10.0.0.7/24", "fd00::1/64"}, ReplaceKey: true})
		if c.code == "" && err != nil {
			t.Error(name, err)
		} else if c.code != "" {
			wantCode(t, err, c.code)
		}
		if route != c.route {
			t.Errorf("%s: route there: %v", name, route)
		}
	}
}

func TestChangeInterfaceRefuses(t *testing.T) {
	a, f, file := ifaceAgent(t)
	hash := wgconf.Parse([]byte(file())).Hash
	try := func(c InterfaceChange, code string) {
		t.Helper()
		if c.FileHash == "" {
			c.FileHash = hash
		}
		_, err := a.ChangeInterface(t.Context(), "wg0", c)
		wantCode(t, err, code)
	}
	for _, c := range []struct {
		addr []string
		code string
	}{
		{[]string{"10.0.0.1/32"}, "address_invalid"}, {[]string{"10.0.0.0/24"}, "address_invalid"}, {[]string{"x"}, "address_invalid"}, {[]string{"0.0.0.1/0"}, "address_invalid"}, {[]string{"127.0.0.1/8"}, "address_invalid"},
		{[]string{"10.0.0.1/24", "10.0.0.3/16"}, "range_overlaps"}, {[]string{"192.168.0.1/16", "10.0.0.1/24"}, "range_overlaps"},
		{[]string{"10.0.0.1/24", "8.0.0.1/8"}, "range_not_private"}, {[]string{"2001:db8::1/64"}, "range_not_private"}, {[]string{"172.0.0.1/8"}, "range_not_private"},
		{[]string{"10.9.0.1/24"}, "range_in_use"}, {[]string{"10.0.0.2/24"}, "address_in_use"},
	} {
		try(InterfaceChange{Addresses: c.addr}, c.code)
	}
	try(InterfaceChange{ListenPort: 70000}, "port_invalid")
	try(InterfaceChange{FileHash: "old", ListenPort: 1}, "file_changed")
	if _, err := a.ChangeInterface(t.Context(), "eth0", InterfaceChange{}); err == nil {
		t.Error("another interface")
	}
	// One protected device is enough: it would lose its connection too.
	if err := a.Limit("", key('a'), ""); err != nil {
		t.Fatal(err)
	}
	try(InterfaceChange{ListenPort: 1}, "limited_on_host")
	a.limits = Limits{}
	a.otherAddresses = func(string) ([]netip.Prefix, error) { return nil, errors.New("x") }
	if _, err := a.ChangeInterface(t.Context(), "wg0", InterfaceChange{FileHash: hash, Addresses: []string{"10.0.0.1/23"}}); err == nil {
		t.Error("went on without knowing the other networks")
	}
	if len(f.calls) != 0 {
		t.Error("something was done:", f.calls)
	}
	// Keys loaded by a command would come back at the next start.
	os.WriteFile(filepath.Join(a.dir, "wg0.conf"), []byte("[Interface]\nPostUp = load\n"), 0o600)
	hash = wgconf.Parse([]byte(file())).Hash
	try(InterfaceChange{ReplaceKey: true}, "private_key_elsewhere")
	os.WriteFile(filepath.Join(a.dir, "wg0.conf"), []byte("[Interface]\nSaveConfig = true\n"), 0o600)
	hash = wgconf.Parse([]byte(file())).Hash
	try(InterfaceChange{ListenPort: 1}, "save_config_on")
	a.ifaceDir = ""
	try(InterfaceChange{ListenPort: 1}, "interface_change_not_permitted")
	if p, err := otherAddresses("nothing"); err != nil || len(p) == 0 {
		t.Error("at least lo has an address", p, err)
	}
}

func TestMoveInsideTheRange(t *testing.T) {
	a, f, file := ifaceAgent(t)
	move := func(l ...string) error {
		_, err := a.ChangeInterface(t.Context(), "wg0", InterfaceChange{FileHash: wgconf.Parse([]byte(file())).Hash, Addresses: l})
		return err
	}
	// The same addresses in another way of writing: nothing may happen to them.
	if err := move("10.0.0.1/24", "FD00:0::1/64"); err != nil || len(f.calls) != 0 {
		t.Error(err, f.calls)
	}
	if err := move("10.0.0.9/24", "fd00::1/64"); err != nil || !sameSet(f.addrs, []string{"10.0.0.9/24", "fd00::1/64"}) {
		t.Error(err, f.addrs)
	}
	before := file()
	f.fail = "del 10.0.0.9/24"
	wantCode(t, move("10.0.0.7/24", "fd00::1/64"), "change_undone")
	f.fail = "replace 10.0.0.7/24" // it was never there, so taking it away fails too
	wantCode(t, move("10.0.0.7/24", "fd00::1/64"), "change_undone")
	if file() != before || !sameSet(f.addrs, []string{"10.0.0.9/24", "fd00::1/64"}) {
		t.Error("not as before", f.addrs)
	}
}

func TestUndoInsideTheRange(t *testing.T) {
	a, f, file := ifaceAgent(t)
	f.fail = "private-key /dev/stdin"
	_, err := a.ChangeInterface(t.Context(), "wg0", InterfaceChange{FileHash: wgconf.Parse([]byte(file())).Hash, Addresses: []string{"10.0.0.9/24"}, ReplaceKey: true})
	wantCode(t, err, "change_undone")
	if !sameSet(f.addrs, []string{"10.0.0.1/24", "fd00::1/64"}) {
		t.Error(f.addrs)
	}
	run := a.runIP
	a.runIP = func(ctx context.Context, args ...string) error {
		if strings.Contains(strings.Join(args, " "), "replace 10.0.0.1/24") {
			return errors.New("broken")
		}
		return run(ctx, args...)
	}
	_, err = a.ChangeInterface(t.Context(), "wg0", InterfaceChange{FileHash: wgconf.Parse([]byte(file())).Hash, Addresses: []string{"10.0.0.9/24"}, ReplaceKey: true})
	wantCode(t, err, "undo_failed")
}

// Public addresses only if the host says so, or if they were there before.
func TestPublicRanges(t *testing.T) {
	a, _, _ := ifaceAgent(t)
	p := netip.MustParsePrefix("2001:db8:1::1/64")
	if a.ownRange(p, nil) || !a.ownRange(p, []netip.Prefix{p}) {
		t.Error("public range")
	}
	if err := a.Limit("2001:db8:1::/48", "", ""); err != nil {
		t.Fatal(err)
	}
	if !a.ownRange(p, nil) || a.ownRange(netip.MustParsePrefix("2001:db8::1/32"), nil) {
		t.Error("the range of the host doesn't count")
	}
}

func TestInterfaceRequests(t *testing.T) {
	a, f, file := ifaceAgent(t)
	ask := func(path, body string) (int, string) {
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, httptest.NewRequest("POST", "/v1/interfaces/"+path, strings.NewReader(body)))
		return w.Code, w.Body.String()
	}
	if c, b := ask("wg0/private-key", ""); c != 403 || strings.Contains(b, f.private) || !strings.Contains(b, "key_copy_not_permitted") {
		t.Error(c, b)
	}
	a.AllowKeyCopy()
	if c, b := ask("wg0/private-key", ""); c != 200 || !strings.Contains(b, f.private) {
		t.Error(c, b)
	}
	if c, _ := ask("wg1/private-key", ""); c != 404 {
		t.Error(c)
	}
	if c, _ := ask("wg0/settings", `{"post_up":"x"}`); c != 400 {
		t.Error("an unknown field was accepted", c)
	}
	if c, b := ask("wg0/settings", `{"file_hash":"`+wgconf.Parse([]byte(file())).Hash+`","listen_port":7}`); c != 200 || !strings.Contains(b, "public_key") || strings.Contains(b, f.private) {
		t.Error(c, b)
	}
	if c, _ := ask("wg0/settings", `{"file_hash":"x","listen_port":7}`); c != 409 {
		t.Error(c)
	}
	f.private = base64.StdEncoding.EncodeToString([]byte("short"))
	if c, _ := ask("wg0/private-key", ""); c != 409 {
		t.Error(c)
	}
}
