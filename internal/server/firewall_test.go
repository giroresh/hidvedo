// SPDX-License-Identifier: MPL-2.0

package server

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"hidvedo/internal/agent"
	"hidvedo/internal/store"
)

func TestEnforce(t *testing.T) {
	d := newDevices(t)
	v := d.do("POST", "/services", obj{"name": "Wiki", "address": "10.0.0.1", "protocol": "tcp", "port": 443})
	d.want(v, 201, "")
	only := obj{"mode": "selected", "service_ids": []any{v.Body["id"]}}
	p := d.add(func(o obj) { o["access"], o["enforce"] = only, true })
	id := p["id"].(string)
	if p["enforce"] != true || p["held_back"] != true || len(d.f.guests) != 1 || d.f.guests[0].Allow[0] != (agent.Target{To: "10.0.0.1/32", Protocol: "tcp", Port: 443}) {
		t.Fatal(p, d.f.guests)
	}
	// Off and on again: the rules follow at once.
	a := d.do("PATCH", "/peers/"+id, obj{"enforce": false})
	d.want(a, 200, "")
	if a.Body["held_back"] != nil || len(d.f.guests) != 0 {
		t.Error("still held back", a.Raw, d.f.guests)
	}
	d.want(d.do("PATCH", "/peers/"+id, obj{"enforce": true}), 200, "")
	if len(d.f.guests) != 1 {
		t.Error("no rules")
	}
	// Somebody emptied the firewall.
	d.f.held = nil
	d.forget()
	if a := d.do("GET", "/status", nil); !strings.Contains(a.Raw, "guests_open") {
		t.Error(a.Raw)
	}
	// For a guest, it is always so. Asking for it changes nothing.
	if g := d.add(func(o obj) { o["kind"], o["enforce"] = "guest", true }); g["enforce"] != nil || g["held_back"] != true {
		t.Error(g)
	}
}

func TestEnforceRefuses(t *testing.T) {
	d := newDevices(t)
	refused := func(a answer, code string) {
		t.Helper()
		if a.Code < 400 || !strings.Contains(a.Raw, code) {
			t.Error("want", code, a.Raw)
		}
	}
	on := obj{"enforce": true}
	old := list(d.do("GET", "/peers", nil))[0].(obj)["id"].(string)
	refused(d.do("PATCH", "/peers/"+old, on), "profile_unknown") // taken over: nobody chose anything yet
	v := d.do("POST", "/services", obj{"name": "Wiki", "address": "10.0.0.1", "protocol": "tcp", "port": 443})
	// The tests come from 192.0.2.1. Here, that is the address of the device.
	i, err := d.Store.Interface(t.Context(), d.Tenant.ID, d.iface)
	if err != nil {
		t.Fatal(err)
	}
	mine := store.Peer{Kind: "computer", Enforce: true, AccessMode: "selected", PublicKey: pub(), InterfaceID: i.ID, Addresses: []string{"192.0.2.1/32"}}
	q := &request{addr: "192.0.2.1"}
	if err := d.checkEnforce(t.Context(), q, mine); !hasField(err, "own_device") {
		t.Error("somebody could lock themselves out", err)
	}
	mine.AccessMode = "everything"
	if err := d.checkEnforce(t.Context(), q, mine); err != nil {
		t.Error(err)
	}
	id := d.add(func(o obj) { o["access"] = obj{"mode": "selected", "service_ids": []any{v.Body["id"]}} })["id"].(string)
	d.f.protected = []string{d.do("GET", "/peers/"+id, nil).Body["public_key"].(string)}
	d.forget()
	refused(d.do("PATCH", "/peers/"+id, on), "limited_on_host")
	d.f.noGuest = true
	d.forget()
	refused(d.do("PATCH", "/peers/"+id, on), "guests_not_permitted")
	in := d.input()
	in["enforce"] = true
	refused(d.do("POST", "/peers", in), "guests_not_permitted")
	d.f.offline = true
	d.forget()
	if a := d.do("PATCH", "/peers/"+id, on); a.Code < 500 && a.Code != 409 {
		t.Error("promised without the agent", a.Raw)
	}
}

func TestPutEnforce(t *testing.T) {
	d := newDevices(t)
	in := d.input()
	put := func() answer { return d.do("PUT", "/peers-by-external-id/anna", in) }
	d.want(put(), 201, "")
	in["enforce"] = true
	if a := put(); a.Body["changed"] != true || a.Body["peer"].(obj)["enforce"] != true {
		t.Error(a.Raw)
	}
	if a := put(); a.Body["changed"] != false {
		t.Error("the second time changes something", a.Raw)
	}
}

func TestFirewallText(t *testing.T) {
	d := newDevices(t)
	d.want(d.do("POST", "/networks", obj{"name": "Servers", "range": "10.20.0.0/24"}), 201, "")
	d.want(d.do("POST", "/services", obj{"name": "Wiki", "address": "10.0.0.1", "protocol": "tcp", "port": 443}), 201, "")
	d.want(d.do("POST", "/services", obj{"name": "Mail", "address": "10.20.0.5", "protocol": "tcp", "port": 25}), 201, "")
	a := d.do("GET", "/interfaces/"+d.iface+"/firewall-suggestion", nil)
	if a.Code != 200 || !strings.HasPrefix(a.Header.Get("Content-Type"), "text/plain") {
		t.Fatal(a.Raw)
	}
	want := `# chain input
udp dport 51820 accept
iifname "wg0" ip daddr 10.0.0.1 tcp dport 443 accept

# chain forward
ct state established,related accept
iifname "wg0" ip daddr 10.0.0.0/24 accept
iifname "wg0" ip daddr 10.20.0.0/24 accept
`
	if a.Raw != want {
		t.Error(a.Raw)
	}
	i := store.Interface{Name: "wg0", ListenPort: 1, Addresses: []string{"10.0.0.1/24", "fd00::1/64"}, DNS: []string{"fd00::1", "192.168.3.3", "9.9.9.9"}}
	text := firewallText(i, []store.Network{{Range: "fd00::/64"}}, nil, []store.Peer{{Addresses: []string{"10.0.0.9/32", "192.168.50.0/24"}}})
	for _, l := range []string{`iifname "wg0" ip daddr 192.168.3.3 udp dport 53 accept`, `iifname "wg0" ip6 daddr fd00::1 udp dport 53 accept`, `iifname "wg0" ip6 daddr fd00::/64 accept`, `oifname "wg0" ip daddr 192.168.50.0/24 accept`} {
		if !strings.Contains(text, l) {
			t.Error("missing:", l, "\n", text)
		}
	}
	if strings.Contains(text, "9.9.9.9") {
		t.Error("a public DNS server isn't behind the tunnel")
	}
}

func hasField(err error, code string) bool {
	var p problem
	if !errors.As(err, &p) {
		return false
	}
	b, _ := json.Marshal(p.Fields)
	return strings.Contains(string(b), code)
}
