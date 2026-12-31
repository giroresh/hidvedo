// SPDX-License-Identifier: MPL-2.0

package server

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"hidvedo/internal/agent"
	"hidvedo/internal/store"
	"hidvedo/internal/vault/vaulttest"
	"hidvedo/internal/wgstate"
)

func TestInterfaceSettings(t *testing.T) {
	d := newDevices(t)
	id := d.add(nil)["id"].(string)
	d.want(d.do("POST", "/peers/"+id+"/profile/confirm", obj{"version": 1}), 200, "")
	old := list(d.do("GET", "/peers?q=old", nil))[0].(obj)["id"].(string)
	path := "/interfaces/" + d.iface
	reasons := func(a answer) (out []string) {
		for _, x := range a.Body["affected_peers"].([]any) {
			out = append(out, x.(obj)["reason"].(string))
		}
		return out
	}
	codes := func(a answer) (out []string) {
		for _, x := range a.Body["warnings"].([]any) {
			out = append(out, x.(obj)["code"].(string))
			if x.(obj)["detail"] == "" {
				t.Error("no explanation for", out)
			}
		}
		return out
	}
	text := func() string { return d.do("GET", "/peers/"+id+"/profile", nil).Raw }

	// Only looking.
	a := d.do("PATCH", path+"?dry_run=true", obj{"listen_port": 443, "ranges": []string{"10.0.0.0/23"}, "replace_key": true})
	d.want(a, 200, "")
	if r := reasons(a); !slices.Equal(r, []string{"server_key", "server_key"}) || len(d.f.changed) != 0 {
		t.Error(a.Raw)
	}
	if c := codes(a); !slices.Equal(c, []string{"firewall_port", "range_not_in_networks"}) {
		t.Error(c)
	}

	// Port: the endpoint had the same one and follows.
	a = d.do("PATCH", path, obj{"listen_port": 443})
	d.want(a, 200, "")
	if i := a.Body["interface"].(obj); i["endpoint"] != "vpn.example.com:443" || i["listen_port"] != 443.0 || i["in_sync"] != true || !slices.Equal(reasons(a), []string{"port", "port"}) {
		t.Error(a.Raw)
	}
	if !strings.Contains(text(), "Endpoint = vpn.example.com:443\n") {
		t.Error("the new profile wasn't made at once")
	}
	p := d.do("GET", "/peers/"+old, nil).Body["profile"].(obj)
	if p["needs_import"] != true || p["reasons"].([]any)[0] != "port" || len(list(d.do("GET", "/peers?needs_import=true", nil))) != 1 { // the other one still waits
		t.Error(p)
	}
	// It connects again, so somebody corrected its profile.
	d.f.handshake(d.oldKey)
	d.offset = 2 * time.Second
	d.forget()
	if p := list(d.do("GET", "/peers?q=old", nil))[0].(obj)["profile"].(obj); p["needs_import"] != false {
		t.Error(p)
	}
	// With a router in between, the port outside is another one and stays.
	d.want(d.do("PATCH", path, obj{"endpoint": "vpn.example.com:9999"}), 200, "")
	if a = d.do("PATCH", path, obj{"listen_port": 51820}); a.Body["interface"].(obj)["endpoint"] != "vpn.example.com:9999" || len(reasons(a)) != 0 {
		t.Error(a.Raw)
	}

	// Range: our own address stays, nobody needs a new profile.
	a = d.do("PATCH", path, obj{"ranges": []string{"10.0.0.0/23", "fd00:7::/64"}})
	d.want(a, 200, "")
	if x := d.f.changed[len(d.f.changed)-1]; !slices.Equal(x.Addresses, []string{"10.0.0.1/23", "fd00:7::1/64"}) || x.ListenPort != 0 || len(reasons(a)) != 0 {
		t.Error(x, a.Raw)
	}
	if n := d.add(func(o obj) { o["name"] = "v6" })["addresses"].([]any); len(n) != 2 {
		t.Error("a new device gets no address in the second range:", n)
	}
	n := len(d.f.changed)
	d.want(d.do("PATCH", path, obj{"ranges": []string{"10.0.0.0/23", "fd00:7::/64"}, "listen_port": 51820}), 200, "")
	if len(d.f.changed) != n {
		t.Error("nothing to change, but the host was asked")
	}
	for _, r := range [][]string{{}, {"x"}, {"0.0.0.0/0"}, {"10.0.0.1/32"}, {"1", "2", "3", "4", "5", "6", "7", "8", "9"}} {
		d.want(d.do("PATCH", path, obj{"ranges": r}), 422, "invalid_input")
	}

	// Key.
	before := d.f.pub
	d.want(d.do("PATCH", path, obj{"replace_key": true}), 200, "")
	if d.f.pub == before || !strings.Contains(text(), "PublicKey = "+d.f.pub) {
		t.Error("the profile has the old key")
	}
	d.f.refuse = "limited_on_host"
	d.want(d.do("PATCH", path, obj{"replace_key": true}), 409, "limited_on_host")
	d.f.refuse = ""
	d.offset = 20 * time.Minute
	d.want(d.do("PATCH", path, obj{"listen_port": 1}), 403, "login_again_needed")
	d.f.offline = true
	d.forget()
	d.offset = 0
	d.want(d.do("PATCH", path, obj{"listen_port": 1}), 503, "agent_offline")
}

// Port, key and range changed on the host by hand.
func TestInterfaceChangedOutside(t *testing.T) {
	d := newDevices(t)
	d.f.set(func() { d.f.port, d.f.text = 7, strings.Replace(d.f.text, "10.0.0.1/24", "10.0.0.1/16", 1) })
	d.f.private, d.f.pub = "", pub()
	d.forget()
	ds := list(d.do("GET", "/interfaces/"+d.iface+"/drift", nil))
	if len(ds) != 2 {
		t.Fatal(ds)
	}
	d.want(d.do("POST", "/interfaces/"+d.iface+"/key-copy", nil), 409, "changed_meanwhile")
	d.want(d.do("POST", "/interfaces/"+d.iface+"/drift", obj{"decisions": []obj{{"drift_id": ds[0].(obj)["id"], "action": "take_over"}}}), 204, "")
	i := d.do("GET", "/interfaces/"+d.iface, nil)
	if i.Body["in_sync"] != true || i.Body["listen_port"] != 7.0 || i.Body["ranges"].([]any)[0] != "10.0.0.0/16" {
		t.Error(i.Raw)
	}
	if p := list(d.do("GET", "/peers", nil))[0].(obj)["profile"].(obj); p["reasons"].([]any)[0] != "server_key" {
		t.Error(p)
	}
}

func TestKeyCopy(t *testing.T) {
	d := newDevices(t)
	path := "/interfaces/" + d.iface + "/key-copy"
	d.want(d.do("GET", path, nil), 404, "not_found")
	d.want(d.do("DELETE", path, nil), 404, "not_found")
	d.f.refuse = "key_copy_not_permitted"
	d.want(d.do("POST", path, nil), 409, "key_copy_not_permitted")
	d.f.refuse = ""
	a := d.do("POST", path, nil)
	if d.want(a, 200, ""); a.Body["current"] != true || strings.Contains(a.Raw, d.f.private) {
		t.Error(a.Raw)
	}
	if a := d.do("GET", path, nil); a.Body["private_key"] != d.f.private || a.Body["public_key"] != d.f.pub {
		t.Error("another key")
	}
	if k, _ := d.Store.KeyCopy(t.Context(), "t1", d.iface); k.Place != "database" || k.Value == "" || strings.Contains(k.Value, d.f.private) {
		t.Error("not encrypted")
	}
	if l := d.do("GET", "/changes", nil).Raw; !strings.Contains(l, "interface.key_opened") || !strings.Contains(l, "interface.key_copied") {
		t.Error(l)
	}
	// It follows a new key, and says so if that fails.
	d.want(d.do("PATCH", "/interfaces/"+d.iface, obj{"replace_key": true}), 200, "")
	if a := d.do("GET", path, nil); a.Body["private_key"] != d.f.private {
		t.Error("the copy is old")
	}
	d.want(d.do("PUT", "/settings/secret-store", obj{"mode": "none"}), 200, "")
	d.want(d.do("POST", path, nil), 409, "key_storage_disabled")
	a = d.do("PATCH", "/interfaces/"+d.iface, obj{"replace_key": true})
	if !strings.Contains(a.Raw, "key_copy_outdated") || a.Body["interface"].(obj)["key_copy"].(obj)["current"] != false {
		t.Error(a.Raw)
	}
	d.want(d.do("DELETE", path, nil), 204, "")

	// In the secret management tool.
	f := vaulttest.New(t)
	in := obj{"mode": "secret_manager", "address": f.URL, "path": "secret/hidvedo", "role_id": "role", "secret_id": "secret-id"}
	d.want(d.do("PUT", "/settings/secret-store", in), 200, "")
	a = d.do("POST", path, nil)
	if d.want(a, 200, ""); a.Body["secret_path"] == nil {
		t.Error(a.Raw)
	}
	if a := d.do("GET", path, nil); a.Body["private_key"] != d.f.private {
		t.Error(a.Code)
	}
	other := maps.Clone(in)
	other["path"] = "secret/elsewhere"
	d.want(d.do("PUT", "/settings/secret-store", other), 409, "store_in_use")
	n := len(f.Paths())
	d.want(d.do("DELETE", "/interfaces/"+d.iface, nil), 204, "")
	d.Tick(t.Context())
	if len(f.Paths()) != n-1 {
		t.Error("the copy is still in the secret management tool")
	}
	d.offset = 20 * time.Minute
	for _, m := range []string{"GET", "POST"} {
		d.want(d.do(m, path, nil), 403, "login_again_needed")
	}
}

func TestStrangers(t *testing.T) {
	known, held, free := pub(), pub(), pub()
	r := &agent.Report{Restricted: []string{"10.0.0.8/32", "10.0.0.7/32"}, Running: &wgstate.Interface{Peers: []wgstate.Peer{
		{PublicKey: known, AllowedIPs: []string{"10.0.0.7/32"}}, {PublicKey: held, AllowedIPs: []string{"10.0.0.8/32"}}, {PublicKey: free, AllowedIPs: []string{"10.0.0.9/32"}}}}}
	out := strangers([]store.Peer{{PublicKey: known}}, r)
	if len(out) != 1 || out[0].Addresses[0] != "10.0.0.8/32" || out[0].Allow == nil || len(out[0].Allow) != 0 {
		t.Error(out)
	}
	if strangers(nil, &agent.Report{}) != nil {
		t.Error("an interface that is down")
	}
}

// The DNS server of the tunnel is in the profiles, and there is a way to it.
func TestDNS(t *testing.T) {
	d := newDevices(t)
	path := "/interfaces/" + d.iface
	v := d.do("POST", "/services", obj{"name": "Wiki", "address": "10.0.0.9", "protocol": "tcp", "port": 443})
	d.want(v, 201, "")
	only := obj{"mode": "selected", "service_ids": []string{v.Body["id"].(string)}}
	add := func(kind string) string {
		return d.add(func(o obj) { o["name"], o["kind"], o["access"] = kind, kind, only })["id"].(string)
	}
	phone, server, guest := add("phone"), add("server"), add("guest")
	text := func(id string) string { return d.do("GET", "/peers/"+id+"/profile", nil).Raw }
	if a := d.do("GET", path, nil); len(a.Body["dns"].([]any)) != 0 || strings.Contains(text(phone), "DNS") {
		t.Error("nobody asked for a DNS server", a.Raw)
	}
	for _, bad := range [][]string{{"dns.example.com"}, {"10.0.0.1\nPostUp = x"}, {"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"}} {
		d.want(d.do("PATCH", path, obj{"dns": bad}), 422, "invalid_input")
	}
	a := d.do("PATCH", path+"?dry_run=true", obj{"dns": []string{"10.0.0.1"}})
	if n := len(a.Body["affected_peers"].([]any)); n != 2 || strings.Contains(text(phone), "DNS") { // neither the server nor the old phone
		t.Error(a.Raw)
	}
	d.f.handshake(d.do("GET", "/peers/"+phone, nil).Body["public_key"].(string))
	d.forget()
	d.do("GET", "/peers/"+phone+"/connection", nil)
	d.want(d.do("PATCH", path, obj{"dns": []string{"10.0.0.1", "10.0.0.1", "9.9.9.9"}}), 200, "")
	for _, id := range []string{phone, guest} {
		if s := text(id); !strings.Contains(s, "\nDNS = 10.0.0.1, 9.9.9.9\n") || !strings.Contains(s, "AllowedIPs = 10.0.0.1/32, 10.0.0.9/32\n") {
			t.Error("the private one needs a way through the tunnel, the public one doesn't:", s)
		}
	}
	if s := text(server); strings.Contains(s, "DNS") || strings.Contains(s, "10.0.0.1/32") {
		t.Error("a server keeps its own DNS server:", s)
	}
	if r := d.do("GET", "/peers/"+phone, nil).Raw; !strings.Contains(r, `"dns"`) {
		t.Error("the reason is missing:", r)
	}
	if j := d.do("GET", "/peers/"+phone+"/profile", nil, accept("application/json")); len(j.Body["dns"].([]any)) != 2 {
		t.Error(j.Raw)
	}
	// The firewall lets the guest ask there, but opens nothing else at this address.
	if err := d.Tick(t.Context()); err != nil {
		t.Error(err)
	}
	want := []agent.Target{{To: "10.0.0.9/32", Protocol: "tcp", Port: 443}, {To: "10.0.0.1/32", Protocol: "udp", Port: 53}, {To: "10.0.0.1/32", Protocol: "tcp", Port: 53}}
	if len(d.f.guests) != 1 || !slices.Equal(d.f.guests[0].Allow, want) {
		t.Error(d.f.guests)
	}
	d.want(d.do("PATCH", path, obj{"dns": []string{}}), 200, "")
	if strings.Contains(text(phone), "DNS") {
		t.Error("it can't be removed")
	}
	// A device that was taken over reports at once with its new key.
	old := list(d.do("GET", "/peers?q=old", nil))[0].(obj)["id"].(string)
	d.want(d.do("POST", "/peers/"+old+"/replace-key", obj{"origin": "server", "access": only}), 200, "")
	if !strings.Contains(text(old), "PersistentKeepalive = 25\n") {
		t.Error("no keepalive:", text(old))
	}
}
