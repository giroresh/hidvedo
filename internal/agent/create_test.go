// SPDX-License-Identifier: MPL-2.0

package agent

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hidvedo/internal/profile"
	"hidvedo/internal/wgconf"
	"hidvedo/internal/wgstate"
)

// createAgent has a systemd that starts what is asked for, unless broken.
func createAgent(t *testing.T) (a *Agent, broken *bool) {
	t.Helper()
	dir, state := t.TempDir(), t.TempDir()
	a, err := New("wg0", dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.AllowCreate("wg0 wg1,wg2", state); err != nil {
		t.Fatal(err)
	}
	broken = new(bool)
	a.startWait, a.portFree = 50*time.Millisecond, func(p int) bool { return p != 51820 }
	a.otherAddresses = func(string) ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, nil }
	a.state = func(_ context.Context, name string) (*wgstate.Interface, error) {
		b, err := os.ReadFile(filepath.Join(dir, name+".conf"))
		_, asked := os.Stat(filepath.Join(state, "start", name))
		if err != nil || asked != nil || *broken {
			return nil, wgstate.ErrDown
		}
		_, private, _ := strings.Cut(string(b), "PrivateKey = ")
		public, _ := profile.PublicKey(strings.TrimSpace(private))
		return &wgstate.Interface{PublicKey: public}, nil
	}
	return a, broken
}

func TestCreateInterface(t *testing.T) {
	a, broken := createAgent(t)
	if got := a.Creatable(); strings.Join(got, " ") != "wg1 wg2" {
		t.Error("an existing interface may be created", got)
	}
	good := NewInterface{51821, []string{"10.1.0.1/24"}}
	for _, x := range []struct {
		name, code string
		c          NewInterface
	}{
		{"wg0", "create_not_permitted", good},
		{"../x", "create_not_permitted", good},
		{"wg1", "port_invalid", NewInterface{0, good.Addresses}},
		{"wg1", "port_in_use", NewInterface{51820, good.Addresses}},
		{"wg1", "address_invalid", NewInterface{51821, nil}},
		{"wg1", "address_invalid", NewInterface{51821, []string{"10.1.0.1/24\nPostUp = reboot"}}},
		{"wg1", "range_overlaps", NewInterface{51821, []string{"10.0.0.9/16"}}},
	} {
		_, err := a.CreateInterface(t.Context(), x.name, x.c)
		var no refusal
		if !errors.As(err, &no) || no.Code != x.code {
			t.Errorf("%s: %v instead of %s", x.name, err, x.code)
		}
	}
	// A network that may be behind a device isn't a range for an interface.
	if err := a.Limit("10.1.0.0/16", "", "192.168.50.0/24"); err != nil {
		t.Fatal(err)
	}
	_, err := a.CreateInterface(t.Context(), "wg1", NewInterface{51821, []string{"192.168.50.1/24"}})
	wantCode(t, err, "range_outside_limits")
	a.limits = Limits{}
	_, err = a.CreateInterface(t.Context(), "wg1", NewInterface{51821, []string{"8.0.0.1/8"}})
	wantCode(t, err, "range_not_private")
	*broken = true
	_, err = a.CreateInterface(t.Context(), "wg1", good)
	var no refusal
	if !errors.As(err, &no) || no.Code != "start_failed" || len(a.Creatable()) != 2 {
		t.Error("something is left after a failed start", err, a.Creatable())
	}
	if left, _ := os.ReadDir(a.startDir); len(left) != 0 {
		t.Error("systemd would still start it")
	}
	*broken = false
	key, err := a.CreateInterface(t.Context(), "wg1", good)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(a.dir, "wg1.conf"))
	f := wgconf.Parse(b)
	if len(f.Notices)+len(f.Commands) > 0 || f.ListenPort != 51821 || !sameSet(f.Addresses, good.Addresses) || !wgconf.ValidKey(key) {
		t.Errorf("%+v", f)
	}
	if st, _ := os.Stat(filepath.Join(a.dir, "wg1.conf")); st.Mode().Perm() != 0o600 {
		t.Error("others may read the key", st.Mode())
	}
	if _, err := a.CreateInterface(t.Context(), "wg1", good); !errors.As(err, &no) || no.Code != "interface_exists" {
		t.Error(err)
	}
	if strings.Join(a.Names(), " ") != "wg0 wg1" || strings.Join(a.Creatable(), " ") != "wg2" {
		t.Error("the new interface isn't managed", a.Names(), a.Creatable())
	}
}

func TestCreateInsideLimits(t *testing.T) {
	a, _ := createAgent(t)
	if err := a.Limit("10.1.0.0/25", "", ""); err != nil {
		t.Fatal(err)
	}
	send := func(body string) string {
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/interfaces/wg2", strings.NewReader(body)))
		return w.Body.String()
	}
	for body, want := range map[string]string{
		`{"listen_port":51821,"addresses":["10.1.0.1/24"]}`: "range_outside_limits",
		`{"listen_port":51821,"commands":["reboot"]}`:       "invalid_json",
	} {
		if got := send(body); !strings.Contains(got, want) {
			t.Error(got)
		}
	}
	if got := send(`{"listen_port":51821,"addresses":["10.1.0.1/25"]}`); !strings.Contains(got, "public_key") {
		t.Error(got)
	}
}

func TestCreateSettings(t *testing.T) {
	a, err := New("", t.TempDir())
	if err != nil || a.Check() == nil {
		t.Error("an agent without work isn't noticed", err)
	}
	if a.AllowCreate("a/b", "") == nil {
		t.Error("a bad name is accepted")
	}
	if err := a.AllowCreate("wg1", ""); err != nil || a.Check() != nil {
		t.Error(err)
	}
	c, err := net.ListenPacket("udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if portFree(c.LocalAddr().(*net.UDPAddr).Port) {
		t.Error("a used port is called free")
	}
}
