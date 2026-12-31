// SPDX-License-Identifier: MPL-2.0

package server

import (
	"strings"
	"testing"
)

func TestGuestsHeldBack(t *testing.T) {
	d := newDevices(t)
	in := d.input()
	in["kind"] = "guest"
	a := d.do("POST", "/peers", in)
	d.want(a, 201, "")
	p := a.Body["peer"].(obj)
	id := p["id"].(string)
	if len(d.f.guests) != 1 || len(d.f.guests[0].Allow) == 0 || p["held_back"] != true {
		t.Fatal(d.f.guests, a.Raw)
	}
	if n := d.add(nil); n["held_back"] != nil || len(d.f.guests) != 1 {
		t.Error("only guests are held back", n)
	}
	// Another choice changes the rules at once.
	d.want(d.do("PATCH", "/peers/"+id, obj{"access": obj{"mode": "everything"}}), 200, "")
	if d.f.guests[0].Allow == nil || len(d.f.guests) != 1 {
		t.Error(d.f.guests)
	}
	// Somebody emptied the firewall: the page says so, and the next tick repairs it.
	d.f.held = nil
	d.offset += 0
	d.forget()
	if a := d.do("GET", "/peers/"+id, nil); a.Body["held_back"] != false {
		t.Error(a.Raw)
	}
	if a := d.do("GET", "/status", nil); !strings.Contains(a.Raw, "guests_open") {
		t.Error(a.Raw)
	}
	if err := d.Tick(t.Context()); err != nil {
		t.Error(err)
	}
	if a := d.do("GET", "/peers/"+id, nil); a.Body["held_back"] != true {
		t.Error(a.Raw)
	}
	// If the rules can't be set, the guest doesn't get in at all.
	in["name"] = "second"
	before := len(d.f.peers)
	d.f.refuse = "limited_on_host"
	d.want(d.do("POST", "/peers", in), 409, "limited_on_host")
	d.f.refuse = ""
	if len(d.f.peers) != before {
		t.Error("a guest without rules")
	}
	// Without the permission it works as before, and says that nothing holds it back.
	d.f.noGuest, d.f.held = true, nil
	d.forget()
	a = d.do("POST", "/peers", in)
	d.want(a, 201, "")
	if a.Body["peer"].(obj)["held_back"] != false {
		t.Error(a.Raw)
	}
	d.want(d.do("DELETE", "/peers/"+id, nil), 204, "")
}
