// SPDX-License-Identifier: MPL-2.0

package agent

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"hidvedo/internal/wgstate"
)

func key(b byte) string {
	return base64.StdEncoding.EncodeToString([]byte(strings.Repeat(string(b), 32)))
}

func testAgent(t *testing.T, conf string, st *wgstate.Interface, err error) *Agent {
	t.Helper()
	dir := t.TempDir()
	if conf != "" {
		if err := os.WriteFile(filepath.Join(dir, "wg0.conf"), []byte(conf), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	a, e := New("wg0", dir)
	if e != nil {
		t.Fatal(e)
	}
	a.state = func(context.Context, string) (*wgstate.Interface, error) { return st, err }
	return a
}

func TestNames(t *testing.T) {
	for _, bad := range []string{"", " , ", "../x", "a/b", "..", "wg0;id", "much-too-long-name", "wg0\n"} {
		if a, err := New(bad, "/x"); err == nil && a.Check() == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	a, err := New("wg0, wg1,wg0", "/x")
	if err != nil || !slices.Equal(a.Names(), []string{"wg0", "wg1"}) {
		t.Errorf("%v %v", a, err)
	}
}

// Keys that a script loads must be recognised: applying such a file would
// remove them from the running tunnel.
func TestKeysLoadedByCommand(t *testing.T) {
	a := testAgent(t, "[Interface]\nListenPort = 1\nPostUp = load\n[Peer]\n# phone\nPublicKey = "+key('a')+"\nAllowedIPs = 10.0.0.2/32\n",
		&wgstate.Interface{ListenPort: 1, HasPrivateKey: true, Peers: []wgstate.Peer{{PublicKey: key('a'), HasPresharedKey: true, AllowedIPs: []string{"10.0.0.2/32"}}}}, nil)
	r, _ := a.Report(t.Context(), "wg0")
	var got []string
	for _, d := range r.Differences {
		got = append(got, d.Code)
	}
	if !slices.Equal(got, []string{"private_key_only_running", "preshared_key_only_running"}) {
		t.Error(got)
	}
}

func TestDifferences(t *testing.T) {
	a := testAgent(t, "[Interface]\nPrivateKey = "+key('s')+"\nListenPort = 1\n[Peer]\nPublicKey = "+key('a')+"\nAllowedIPs = 10.0.0.2/32\n[Peer]\nPublicKey = "+key('b')+"\n",
		&wgstate.Interface{ListenPort: 2, HasPrivateKey: true, Peers: []wgstate.Peer{{PublicKey: key('a'), Keepalive: 5}, {PublicKey: key('c')}}}, nil)
	r, _ := a.Report(t.Context(), "wg0")
	var got []string
	for _, d := range r.Differences {
		got = append(got, d.Code)
	}
	if !slices.Equal(got, []string{"port_differs", "allowed_ips_differ", "keepalive_differs", "peer_not_running", "peer_not_in_file"}) {
		t.Error(got)
	}
}

func TestMissingParts(t *testing.T) {
	r, _ := testAgent(t, "", nil, wgstate.ErrDown).Report(t.Context(), "wg0")
	if r.File != nil || r.Running != nil || len(r.Notices) != 2 {
		t.Errorf("%+v", r)
	}
}

func TestHandlerOnlyReads(t *testing.T) {
	h := testAgent(t, "[Interface]\nPrivateKey = "+key('s')+"\n", &wgstate.Interface{Peers: []wgstate.Peer{}}, nil).Handler()
	for _, c := range []struct {
		method, path string
		want         int
	}{
		{"GET", "/v1/interfaces", 200}, {"GET", "/v1/interfaces/wg0", 200},
		{"GET", "/v1/interfaces/wg1", 404}, {"GET", "/v1/interfaces/..%2Fshadow", 404}, {"GET", "/", 404},
		{"POST", "/v1/interfaces", 405}, {"PUT", "/v1/interfaces/wg0", 405}, {"DELETE", "/v1/interfaces/wg0", 405}, {"PATCH", "/v1/interfaces/wg0", 405},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(c.method, c.path, http.NoBody))
		if w.Code != c.want {
			t.Errorf("%s %s: %d", c.method, c.path, w.Code)
		}
		if strings.Contains(w.Body.String(), key('s')[:12]) {
			t.Errorf("%s: secret in the answer", c.path)
		}
	}
}

func TestUnreadable(t *testing.T) {
	for name, c := range map[string]struct {
		prepare func(path string) error
		state   error
		want    []string
	}{
		"folder instead of file": {func(p string) error { return os.Mkdir(p, 0o700) }, errors.New("broken"), []string{"file_unreadable", "state_unreadable"}},
		"too large":              {func(p string) error { return os.WriteFile(p, make([]byte, maxFile+1), 0o600) }, wgstate.ErrDown, []string{"file_unreadable", "interface_down"}},
		"not permitted":          {func(p string) error { return os.WriteFile(p, nil, 0) }, errors.New("Operation not permitted"), []string{"file_not_permitted", "state_not_permitted"}},
	} {
		if name == "not permitted" && os.Getuid() == 0 {
			continue // root may read everything
		}
		a := testAgent(t, "", nil, c.state)
		if err := c.prepare(filepath.Join(a.dir, "wg0.conf")); err != nil {
			t.Fatal(err)
		}
		r, _ := a.Report(t.Context(), "wg0")
		var got []string
		for _, n := range r.Notices {
			got = append(got, n.Code)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %v", name, got)
		}
	}
}
