// SPDX-License-Identifier: MPL-2.0

package server

import (
	"strings"
	"testing"
	"time"

	"hidvedo/internal/agent"
	"hidvedo/internal/store"
	"hidvedo/internal/wgstate"
)

func TestDiagnosis(t *testing.T) {
	d := newDevices(t)
	p := d.add(nil)
	id := p["id"].(string)
	path := "/peers/" + id + "/diagnoses"
	d.want(d.do("POST", path, obj{}), 422, "invalid_input")
	for _, n := range []int{29, 601} {
		d.want(d.do("POST", path, obj{"debug_logging": true, "duration_seconds": n}), 422, "invalid_input")
	}
	d.f.refuse = "debug_not_permitted"
	d.want(d.do("POST", path, obj{"debug_logging": true}), 409, "debug_not_permitted")
	d.f.refuse = ""
	start := func() string {
		a := d.do("POST", path, obj{"debug_logging": true})
		d.want(a, 202, "")
		return "/diagnoses/" + a.Body["id"].(string)
	}
	code := func(a answer) any { return a.Body["findings"].([]any)[0].(obj)["code"] }
	first := start()
	if !d.f.debug || !strings.Contains(d.do("GET", "/changes", nil).Raw, "diagnosis.started") {
		t.Error("not switched on, or not in the log")
	}
	if a := d.do("GET", first, nil); code(a) != "nothing_arrives" || a.Body["state"] != "running" || len(a.Body["commands"].([]any)) != 3 {
		t.Error(a.Raw)
	}
	d.f.set(func() { d.f.lines = []string{"Invalid MAC of handshake, dropping packet from 203.0.113.4:5"} })
	if a := d.do("GET", first, nil); code(a) != "wrong_server_key" || !strings.Contains(a.Raw, `"from":"203.0.113.4"`) {
		t.Error(a.Raw)
	}
	second := start() // replaces the first
	d.want(d.do("GET", first, nil), 404, "not_found")
	d.want(d.do("DELETE", first, nil), 404, "not_found")
	time.Sleep(time.Millisecond)
	d.f.handshake(p["public_key"].(string))
	d.forget()
	if a := d.do("GET", second, nil); code(a) != "connected" || a.Body["state"] != "finished" || d.f.debug {
		t.Error("connected, but still searching:", a.Raw)
	}

	// The page was closed.
	d.f.set(func() { d.f.peers[p["public_key"].(string)].LastHandshake = nil })
	start()
	d.offset = 50 * time.Second
	d.Tick(t.Context())
	if !d.f.debug {
		t.Error("stopped too early")
	}
	d.offset = 70 * time.Second
	d.Tick(t.Context())
	if d.f.debug {
		t.Error("nobody looks, but the messages are still on")
	}
	d.offset = 0
	d.want(d.do("DELETE", start(), nil), 204, "")
	if d.f.debug {
		t.Error("still on")
	}
	d.want(d.do("POST", path, obj{"debug_logging": false}), 202, "")
	if d.f.debug {
		t.Error("switched on without consent")
	}
	d.want(d.do("POST", "/peers/"+id+"/pause", nil), 200, "")
	d.want(d.do("POST", path, obj{"debug_logging": true}), 409, "resume_first")
}

func TestExplainMessages(t *testing.T) {
	start := time.Now()
	own := wgstate.Peer{PublicKey: "me", Endpoint: "198.51.100.7:4000"}
	r := &agent.Report{Running: &wgstate.Interface{Peers: []wgstate.Peer{own, {PublicKey: "b", Endpoint: "[2001:db8::1]:9"}}}}
	d := &diagnosis{peer: store.Peer{PublicKey: "me"}, started: start, debug: true}
	for _, c := range []struct{ lines, want string }{
		{"", "nothing_arrives"},
		{"Receiving handshake initiation from peer 3 (198.51.100.7:4000)|Sending handshake response to peer 3 (198.51.100.7:4000)", "answer_gets_lost"},
		// Another device, known or not: its handshakes say nothing about ours.
		{"Receiving handshake initiation from peer 4 ([2001:db8::1]:9)|Invalid MAC of handshake, dropping packet from [2001:db8::1]:9", "nothing_arrives"},
		{"Receiving handshake initiation from peer 4 (192.0.2.9:1)", "unknown"},
		{"Invalid handshake initiation from 192.0.2.9:1", "handshake_refused"},
		{"Packet has unallowed src IP (10.0.0.9) from peer 3 (198.51.100.7:4000)", "wrong_device_address"},
		{"Keypair 5 created for peer 3", "nothing_arrives"},
		{"Something new from 192.0.2.9:1", "unknown"},
	} {
		var lines []string
		if c.lines != "" {
			lines = strings.Split(c.lines, "|")
		}
		if got := explainMessages(r, d, lines); got[0].Code != c.want || got[0].Lines == nil {
			t.Errorf("%s: %+v", c.lines, got)
		}
	}
	at := start.Add(time.Second)
	r.Running.Peers[0].LastHandshake = &at
	if got := explainMessages(r, d, []string{"Packet has unallowed src IP (10.0.0.9) from peer 3 (198.51.100.7:4000)"}); got[0].Code != "wrong_device_address" {
		t.Error("the handshake works, but no data:", got)
	}
	r.Running.Peers[0].LastHandshake = nil
	d.debug = false
	if got := explainMessages(nil, d, nil); got[0].Code != "unknown" {
		t.Error(got)
	}
}
