// SPDX-License-Identifier: MPL-2.0

package server

import (
	"slices"
	"strings"
	"testing"
)

func TestConnectNetwork(t *testing.T) {
	d := newDevices(t)
	d.want(d.do("POST", "/networks", obj{"name": "Servers", "range": "10.20.0.0/24"}), 201, "")
	in := d.input()
	in["kind"], in["name"], in["routed_networks"] = "network", "Office", []string{"192.168.50.0/24"}
	a := d.do("POST", "/peers", in)
	d.want(a, 422, "invalid_input")
	if !strings.Contains(a.Raw, "network_not_permitted") {
		t.Error(a.Raw)
	}
	d.f.networks = []string{"192.168.0.0/16"}
	d.forget()
	for r, code := range map[string]string{"10.20.0.0/25": "network_overlaps", "10.0.0.0/16": "network_overlaps", "x": "range_invalid", "192.168.50.1/32": "range_invalid", "0.0.0.0/0": "range_invalid"} {
		in["routed_networks"] = []string{r}
		if a := d.do("POST", "/peers", in); a.Code != 422 || !strings.Contains(a.Raw, code) {
			t.Error(r, a.Raw)
		}
	}
	in["routed_networks"] = slices.Repeat([]string{"192.168.50.0/24"}, 17)
	if a := d.do("POST", "/peers", in); !strings.Contains(a.Raw, "too_many") {
		t.Error(a.Raw)
	}
	for field, v := range map[string]any{"routed_networks": []string{"192.168.50.0/24"}, "one_way": true} {
		o := d.input()
		o[field] = v
		if a := d.do("POST", "/peers", o); a.Code != 422 || !strings.Contains(a.Raw, "only_for_network") {
			t.Error(field, a.Raw)
		}
	}

	in["routed_networks"] = []string{"192.168.50.0/24"}
	a = d.do("POST", "/peers", in)
	d.want(a, 201, "")
	p := a.Body["peer"].(obj)
	id, key := p["id"].(string), p["public_key"].(string)
	if len(p["addresses"].([]any)) != 1 || p["routed_networks"].([]any)[0] != "192.168.50.0/24" || p["held_back"] != true {
		t.Error(a.Raw)
	}
	if !slices.Contains(d.f.peers[key].AllowedIPs, "192.168.50.0/24") {
		t.Error(d.f.peers[key])
	}
	allowed := func(id string) string {
		_, rest, _ := strings.Cut(d.do("GET", "/peers/"+id+"/profile", nil).Raw, "AllowedIPs = ")
		line, _, _ := strings.Cut(rest, "\n")
		return line
	}
	pr := d.do("GET", "/peers/"+id+"/profile", nil)
	if l := allowed(id); !strings.Contains(l, "10.0.0.0/24") || !strings.Contains(l, "10.20.0.0/24") || strings.Contains(l, "192.168.50") || strings.Contains(pr.Raw, "DNS") || strings.Contains(pr.Raw, "Address = 10.0.0.3/32, 192") {
		t.Error("the network would send its own traffic to us:", pr.Raw)
	}
	tos := func() (out []string) {
		for _, x := range d.f.guests[0].Allow {
			out = append(out, x.To)
		}
		return out
	}
	if g := d.f.guests[0]; !slices.Contains(g.Addresses, "192.168.50.0/24") || !slices.Contains(tos(), "10.20.0.0/24") || slices.Contains(tos(), "192.168.50.0/24") {
		t.Error(d.f.guests)
	}
	// Others can be given access to it now, and "everything" has it.
	if !strings.Contains(d.do("GET", "/networks", nil).Raw, `"192.168.50.0/24"`) {
		t.Error("not in the list of networks")
	}
	if l := allowed(d.add(nil)["id"].(string)); !strings.Contains(l, "192.168.50.0/24") {
		t.Error(l)
	}
	in["name"] = "Second"
	if a := d.do("POST", "/peers", in); !strings.Contains(a.Raw, "network_overlaps") {
		t.Error("the same network twice", a.Raw)
	}

	// Only our direction: nothing is allowed, answers get through anyway.
	d.want(d.do("PATCH", "/peers/"+id, obj{"one_way": true}), 200, "")
	if g := d.f.guests[0]; len(g.Allow) != 0 || g.Allow == nil {
		t.Error(g)
	}
	if a := d.do("GET", "/peers/"+id, nil); a.Body["one_way"] != true {
		t.Error(a.Raw)
	}
	// A new key keeps the network.
	d.want(d.do("POST", "/peers/"+id+"/replace-key", obj{"origin": "server"}), 200, "")
	k := d.do("GET", "/peers/"+id, nil).Body["public_key"].(string)
	if k == key || !slices.Contains(d.f.peers[k].AllowedIPs, "192.168.50.0/24") {
		t.Error(d.f.peers[k])
	}
	d.want(d.do("DELETE", "/peers/"+id, nil), 204, "")
	if err := d.Tick(t.Context()); err != nil {
		t.Error(err)
	}
	if strings.Contains(d.do("GET", "/networks", nil).Raw, "192.168.50") || len(d.f.guests) != 0 {
		t.Error("the network is still there", d.f.guests)
	}
}

func TestOneWayNeedsFirewall(t *testing.T) {
	d := newDevices(t)
	d.f.networks, d.f.noGuest = []string{"192.168.0.0/16"}, true
	d.forget()
	in := d.input()
	in["kind"], in["routed_networks"], in["one_way"] = "network", []string{"192.168.50.0/24", "192.168.51.0/24"}, true
	if a := d.do("POST", "/peers", in); a.Code != 422 || !strings.Contains(a.Raw, "guests_not_permitted") {
		t.Fatal(a.Raw)
	}
	in["one_way"] = false
	a := d.do("POST", "/peers", in)
	d.want(a, 201, "")
	id := a.Body["peer"].(obj)["id"].(string)
	if a := d.do("PATCH", "/peers/"+id, obj{"one_way": true}); a.Code != 422 {
		t.Error("promised what nobody keeps", a.Raw)
	}
	d.want(d.do("PATCH", "/peers/"+d.add(nil)["id"].(string), obj{"one_way": true}), 422, "invalid_input")
	if l := d.do("GET", "/networks", nil).Raw; !strings.Contains(l, "(192.168.51.0/24)") {
		t.Error("two networks need two names", l)
	}
}

// Without the permission to change, the page says what to enter.
func TestNetworkByHand(t *testing.T) {
	d := newDevices(t)
	d.f.deny = true
	d.forget()
	in := d.input()
	in["kind"], in["routed_networks"] = "network", []string{"192.168.50.0/24"}
	a := d.do("POST", "/peers", in)
	d.want(a, 201, "")
	if !strings.Contains(a.Raw, "ip route add 192.168.50.0/24 dev wg0") {
		t.Error(a.Raw)
	}
}

func TestPutNetwork(t *testing.T) {
	d := newDevices(t)
	d.f.networks = []string{"192.168.0.0/16"}
	d.forget()
	in := d.input()
	in["kind"], in["routed_networks"] = "network", []string{"192.168.50.0/24"}
	put := func() answer { return d.do("PUT", "/peers-by-external-id/office", in) }
	d.want(put(), 201, "")
	if a := put(); a.Code != 200 || a.Body["changed"] != false {
		t.Error("the second time changes something", a.Raw)
	}
	in["one_way"] = true
	if a := put(); a.Code != 200 || a.Body["changed"] != true || a.Body["peer"].(obj)["one_way"] != true {
		t.Error(a.Raw)
	}
	in["routed_networks"] = []string{"192.168.60.0/24"}
	if a := put(); a.Code != 422 || !strings.Contains(a.Raw, "cannot_change") {
		t.Error(a.Raw)
	}
}
