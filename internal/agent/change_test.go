// SPDX-License-Identifier: MPL-2.0

package agent

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"hidvedo/internal/wgconf"
	"hidvedo/internal/wgstate"
)

const twoPeers = `[Interface]
Address = 10.0.0.1/24, fd00::1/64
PostUp = load-keys

[Peer]
# phone
PublicKey = KEYA
AllowedIPs = 10.0.0.2/32

[Peer]
# office
PublicKey = KEYB
PresharedKey = KEYP
AllowedIPs = 10.0.0.3/32, 192.168.7.0/24
`

// fakeWG behaves like the kernel. Peer a got its preshared key from a command.
type fakeWG struct {
	peers map[string]*wgconf.Settings
	calls []string
	fail  int  // this call to "wg set" fails, counted from 1
	deaf  bool // accepts everything and does nothing
	sets  int
}

func (f *fakeWG) state(context.Context, string) (*wgstate.Interface, error) {
	s := &wgstate.Interface{PublicKey: key('s'), Peers: []wgstate.Peer{}}
	for _, p := range f.peers {
		s.Peers = append(s.Peers, wgstate.Peer{PublicKey: p.PublicKey, HasPresharedKey: p.PresharedKey != "", AllowedIPs: slices.Clone(p.AllowedIPs), Endpoint: p.Endpoint, Keepalive: p.Keepalive})
	}
	return s, nil
}

func (f *fakeWG) run(_ context.Context, stdin string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, strings.Join(args, " "))
	if args[0] == "show" {
		out := ""
		for k, p := range f.peers {
			v := p.PresharedKey
			if v == "" {
				v = "(none)"
			}
			out += k + "\t" + v + "\n"
		}
		return []byte(out), nil
	}
	if f.sets++; f.sets == f.fail {
		return nil, errors.New("wg is broken")
	}
	k, rest := args[3], args[4:]
	if f.deaf {
		return nil, nil
	}
	if rest[0] == "remove" {
		delete(f.peers, k)
		return nil, nil
	}
	p := &wgconf.Settings{PublicKey: k}
	for i := 0; i < len(rest); i += 2 {
		switch rest[i] {
		case "allowed-ips":
			p.AllowedIPs = strings.Split(rest[i+1], ",")
		case "preshared-key":
			p.PresharedKey = stdin
		case "endpoint":
			p.Endpoint = rest[i+1]
		}
	}
	f.peers[k] = p
	return nil, nil
}

func changeAgent(t *testing.T) (*Agent, *fakeWG, func() string) {
	t.Helper()
	a := testAgent(t, strings.NewReplacer("KEYA", key('a'), "KEYB", key('b'), "KEYP", key('p')).Replace(twoPeers), nil, nil)
	f := &fakeWG{peers: map[string]*wgconf.Settings{
		key('a'): {PublicKey: key('a'), PresharedKey: key('q'), AllowedIPs: []string{"10.0.0.2/32"}, Endpoint: "192.0.2.9:7"},
		key('b'): {PublicKey: key('b'), PresharedKey: key('p'), AllowedIPs: []string{"10.0.0.3/32", "192.168.7.0/24"}},
	}}
	a.state, a.runWG = f.state, f.run
	a.AllowChange(t.TempDir())
	return a, f, func() string {
		b, err := os.ReadFile(filepath.Join(a.dir, "wg0.conf"))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
}

func apply(t *testing.T, a *Agent, file string, x ...Action) error {
	t.Helper()
	_, err := a.Apply(t.Context(), "wg0", Change{FileHash: wgconf.Parse([]byte(file)).Hash, Actions: x})
	return err
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	var r refusal
	if !errors.As(err, &r) || r.Code != code {
		t.Errorf("got %v, want %s", err, code)
	}
}

func TestAddPauseResumeRemove(t *testing.T) {
	a, f, file := changeAgent(t)
	start := file()
	add := Action{Do: "add", PublicKey: key('c'), PresharedKey: key('z'), AllowedIPs: []string{"10.0.0.4", "fd00::4/128"}, Name: "laptop"}
	if err := apply(t, a, start, add); err != nil {
		t.Fatal(err)
	}
	if p := f.peers[key('c')]; p == nil || p.PresharedKey != key('z') || len(p.AllowedIPs) != 2 || !strings.Contains(file(), "# laptop") {
		t.Fatalf("%+v %s", p, file())
	}
	if strings.Contains(strings.Join(f.calls, "\n"), key('z')) {
		t.Error("the preshared key is in the arguments, every user could see it")
	}
	if err := apply(t, a, file(), Action{Do: "pause", PublicKey: key('a')}); err != nil {
		t.Fatal(err)
	}
	if f.peers[key('a')] != nil || !slices.Equal(wgconf.Parse([]byte(file())).Paused, []string{key('a')}) {
		t.Error("not paused")
	}
	// The key that a command had loaded comes back.
	if err := apply(t, a, file(), Action{Do: "resume", PublicKey: key('a')}); err != nil {
		t.Fatal(err)
	}
	if p := f.peers[key('a')]; p == nil || p.PresharedKey != key('q') {
		t.Errorf("%+v", p)
	}
	if left, _ := filepath.Glob(filepath.Join(a.stateDir, "*.psk")); len(left) != 0 {
		t.Error("the remembered key is still there")
	}
	if err := apply(t, a, file(), Action{Do: "remove", PublicKey: key('c')}); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(file()) != strings.TrimSpace(start) || f.peers[key('c')] != nil {
		t.Errorf("something is left: %s", file())
	}
	// A new key for a device: old out, new in, same address, in one step.
	if err := apply(t, a, file(), Action{Do: "remove", PublicKey: key('a')}, Action{Do: "add", PublicKey: key('d'), AllowedIPs: []string{"10.0.0.2/32"}}); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(filepath.Join(a.dir, "wg0.conf")); st.Mode().Perm() != 0o600 {
		t.Error(st.Mode())
	}
}

func TestRefusedChanges(t *testing.T) {
	a, f, file := changeAgent(t)
	start := file()
	ok := []string{"10.0.0.9/32"}
	for name, c := range map[string]struct {
		code string
		do   []Action
	}{
		"nothing":               {"actions_invalid", nil},
		"own words":             {"action_unknown", []Action{{Do: "run", PublicKey: key('c')}}},
		"no key":                {"public_key_invalid", []Action{{Do: "add", PublicKey: "x\nPostUp = evil", AllowedIPs: ok}}},
		"key of the server":     {"public_key_invalid", []Action{{Do: "add", PublicKey: key('s'), AllowedIPs: ok}}},
		"twice":                 {"public_key_invalid", []Action{{Do: "pause", PublicKey: key('a')}, {Do: "remove", PublicKey: key('a')}}},
		"known key":             {"public_key_in_use", []Action{{Do: "add", PublicKey: key('a'), AllowedIPs: ok}}},
		"bad preshared key":     {"preshared_key_invalid", []Action{{Do: "add", PublicKey: key('c'), PresharedKey: "x", AllowedIPs: ok}}},
		"everything":            {"address_not_in_range", []Action{{Do: "add", PublicKey: key('c'), AllowedIPs: []string{"0.0.0.0/0"}}}},
		"a whole range":         {"address_not_in_range", []Action{{Do: "add", PublicKey: key('c'), AllowedIPs: []string{"10.0.0.0/25"}}}},
		"outside":               {"address_not_in_range", []Action{{Do: "add", PublicKey: key('c'), AllowedIPs: []string{"10.0.1.2/32"}}}},
		"address of the server": {"address_not_in_range", []Action{{Do: "add", PublicKey: key('c'), AllowedIPs: []string{"10.0.0.1/32"}}}},
		"no address":            {"address_missing", []Action{{Do: "add", PublicKey: key('c')}}},
		"not an address":        {"address_invalid", []Action{{Do: "add", PublicKey: key('c'), AllowedIPs: []string{"10.0.0.9/32\nPostUp=x"}}}},
		"address of another":    {"address_in_use", []Action{{Do: "add", PublicKey: key('c'), AllowedIPs: []string{"10.0.0.2/32"}}}},
		"same address twice":    {"address_in_use", []Action{{Do: "add", PublicKey: key('c'), AllowedIPs: ok}, {Do: "add", PublicKey: key('d'), AllowedIPs: ok}}},
		"unknown peer":          {"peer_unknown", []Action{{Do: "remove", PublicKey: key('c')}}},
		"pause unknown":         {"peer_unknown", []Action{{Do: "pause", PublicKey: key('c')}}},
		"resume running":        {"peer_unknown", []Action{{Do: "resume", PublicKey: key('a')}}},
	} {
		t.Run(name, func(t *testing.T) { wantCode(t, apply(t, a, start, c.do...), c.code) })
	}
	wantCode(t, apply(t, a, "another file", Action{Do: "pause", PublicKey: key('a')}), "file_changed")
	if file() != start || f.sets != 0 {
		t.Error("a refused change did something")
	}
	_, err := a.Apply(t.Context(), "wg1", Change{})
	wantCode(t, err, "interface_not_managed")

	// Somebody got the address while the peer was paused.
	if err := apply(t, a, start, Action{Do: "pause", PublicKey: key('b')}, Action{Do: "add", PublicKey: key('c'), AllowedIPs: []string{"10.0.0.3/32"}}); err != nil {
		t.Fatal(err)
	}
	wantCode(t, apply(t, a, file(), Action{Do: "resume", PublicKey: key('b')}), "address_in_use")
}

func TestStatesThatForbidChanges(t *testing.T) {
	a, _, file := changeAgent(t)
	path := filepath.Join(a.dir, "wg0.conf")
	do := Action{Do: "pause", PublicKey: key('a')}
	saving := strings.Replace(file(), "PostUp", "SaveConfig = true\nPostUp", 1)
	os.WriteFile(path, []byte(saving), 0o600)
	wantCode(t, apply(t, a, saving, do), "save_config_on")
	a.state = func(context.Context, string) (*wgstate.Interface, error) { return nil, wgstate.ErrDown }
	os.WriteFile(path, []byte(twoPeers), 0o600)
	wantCode(t, apply(t, a, twoPeers, do), "interface_down")
	a.state = func(context.Context, string) (*wgstate.Interface, error) { return nil, errors.New("x") }
	if apply(t, a, twoPeers, do) == nil {
		t.Error("changed without knowing the state")
	}
	os.Rename(path, path+".real")
	os.Symlink(path+".real", path)
	wantCode(t, apply(t, a, twoPeers, do), "file_is_link")
	os.Remove(path)
	if apply(t, a, twoPeers, do) == nil {
		t.Error("changed without a file")
	}
	a.stateDir = ""
	wantCode(t, apply(t, a, twoPeers, do), "change_not_permitted")
}

// If anything goes wrong in the middle, everything must be as before.
func TestUndo(t *testing.T) {
	for _, deaf := range []bool{false, true} {
		a, f, file := changeAgent(t)
		start := file()
		f.fail, f.deaf = 3, deaf
		err := apply(t, a, start, Action{Do: "remove", PublicKey: key('a')}, Action{Do: "add", PublicKey: key('c'), AllowedIPs: []string{"10.0.0.2/32"}}, Action{Do: "pause", PublicKey: key('b')})
		wantCode(t, err, "change_undone")
		p, q := f.peers[key('a')], f.peers[key('b')]
		if file() != start || f.peers[key('c')] != nil || p == nil || p.PresharedKey != key('q') || p.Endpoint != "192.0.2.9:7" || q == nil || q.PresharedKey != key('p') || len(q.AllowedIPs) != 2 {
			t.Errorf("not as before: %+v %+v", p, q)
		}
	}
	a, f, file := changeAgent(t)
	f.deaf = true
	wantCode(t, apply(t, a, file(), Action{Do: "pause", PublicKey: key('a')}), "change_undone")
}

func TestOldVersions(t *testing.T) {
	a, _, file := changeAgent(t)
	for range keepOld {
		for _, do := range []string{"pause", "resume"} {
			if err := apply(t, a, file(), Action{Do: do, PublicKey: key('a')}); err != nil {
				t.Fatal(err)
			}
		}
	}
	all, _ := filepath.Glob(filepath.Join(a.stateDir, "wg0-*.conf"))
	if len(all) != keepOld {
		t.Error(len(all))
	}
	if st, _ := os.Stat(all[0]); st.Mode().Perm() != 0o600 {
		t.Error("others may read an old version")
	}
}

func TestChangeOverHTTP(t *testing.T) {
	a, _, file := changeAgent(t)
	post := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, httptest.NewRequest("POST", "/v1/interfaces/wg0/changes", strings.NewReader(body)))
		return w
	}
	hash := wgconf.Parse([]byte(file())).Hash
	// Fields for commands don't even exist.
	if w := post(`{"file_hash":"` + hash + `","actions":[{"do":"add","post_up":"evil"}]}`); w.Code != http.StatusBadRequest {
		t.Error(w.Code, w.Body)
	}
	if w := post(`{"file_hash":"x","actions":[]}`); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "file_changed") {
		t.Error(w.Code, w.Body)
	}
	w := post(`{"file_hash":"` + hash + `","actions":[{"do":"pause","public_key":"` + key('a') + `"}]}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), wgconf.Parse([]byte(file())).Hash) {
		t.Error(w.Code, w.Body)
	}
	// A refused change is in the log of the host, where the server can't hide it.
	var log bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(old)
	if err := a.Limit("", key('b'), ""); err != nil {
		t.Fatal(err)
	}
	if w := post(`{"file_hash":"` + wgconf.Parse([]byte(file())).Hash + `","actions":[{"do":"remove","public_key":"` + key('b') + `"}]}`); w.Code != http.StatusForbidden || !strings.Contains(log.String(), "limited_on_host") || !strings.Contains(log.String(), key('b')) {
		t.Error(w.Code, w.Body, log.String())
	}
	os.Remove(filepath.Join(a.dir, "wg0.conf"))
	if w := post(`{"file_hash":"x","actions":[]}`); w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), a.dir) {
		t.Error(w.Code, w.Body)
	}
	if !a.MayChange() {
		t.Error("permission")
	}
}

func TestRealProgram(t *testing.T) {
	// "wg" is missing, or it refuses: both must be an error, never a silence.
	if _, err := runWG(t.Context(), "", "show", "no-such-interface", "preshared-keys"); err == nil {
		t.Error("no error")
	}
}
