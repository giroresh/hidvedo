// SPDX-License-Identifier: MPL-2.0

package server

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"hidvedo/internal/agentlink"
	"hidvedo/internal/ids"
	"hidvedo/internal/profile"
	"hidvedo/internal/wgstate"
)

// forget makes the next request ask all agents again.
func (s *testServer) forget() {
	s.liveLock.Lock()
	defer s.liveLock.Unlock()
	for _, l := range s.lives {
		l.at = time.Time{}
	}
}

// fakeAgents are the connections of other servers.
type fakeAgents struct {
	mu      sync.Mutex
	m       map[string]Agent
	dropped []string
	secret  string
}

func (f *fakeAgents) Agent(h string) Agent {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.m[h]
}
func (f *fakeAgents) Drop(h string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dropped = append(f.dropped, h)
	delete(f.m, h)
}
func (f *fakeAgents) NewCode() (string, string) {
	f.secret = ids.Token()
	return "code-" + f.secret, f.secret
}

type twoServers struct {
	*deviceTest
	hub           *fakeAgents
	far           *fakeAgent
	host, farHost string
	farIface      string
	farKey        string // of a device that is only on the far server
}

// newTwo has a second server with an interface of the same name and range.
func newTwo(t *testing.T) *twoServers {
	t.Helper()
	d := newDevices(t)
	x := &twoServers{deviceTest: d, hub: &fakeAgents{m: map[string]Agent{}}, farKey: pub()}
	d.want(d.do("POST", "/hosts", obj{"name": "Vienna"}), 409, "agents_not_enabled")
	d.Agents, d.AgentsAddress = x.hub, "vpn.example.com:8734"
	x.host = list(d.do("GET", "/hosts", nil))[0].(obj)["id"].(string)
	a := d.do("POST", "/hosts", obj{"name": " Vienna "})
	d.want(a, 201, "")
	h := a.Body["host"].(obj)
	if a.Body["address"] != "vpn.example.com:8734" || a.Body["join_code"] != "code-"+x.hub.secret || h["name"] != "Vienna" || h["online"] != false || h["joined"] != false || h["remote"] != true || h["join_code_until"] == nil {
		t.Error(a.Raw)
	}
	x.farHost = h["id"].(string)
	private, public, _ := profile.NewKeys()
	x.far = &fakeAgent{pub: public, private: private, port: 51820, psk: map[string]string{}, peers: map[string]*wgstate.Peer{x.farKey: {PublicKey: x.farKey, AllowedIPs: []string{"10.0.0.2/32"}}},
		text: "[Interface]\nAddress = 10.0.0.1/24\n\n[Peer]\n# Far laptop\nPublicKey = " + x.farKey + "\nAllowedIPs = 10.0.0.2/32\n"}
	got, name, err := d.AdmitAgent(t.Context(), agentlink.Visitor{Key: "agent1", Secret: x.hub.secret, Addr: "192.0.2.9"})
	if err != nil || got != x.farHost || name != "Vienna" {
		t.Fatal(got, name, err)
	}
	x.connect()
	in := obj{"host_id": x.farHost, "name": "wg0", "endpoint": "vienna.example.com:51820"}
	b := d.do("POST", "/interfaces/import", in)
	d.want(b, 200, "")
	x.farIface = b.Body["interface"].(obj)["id"].(string)
	return x
}

func (x *twoServers) connect() {
	x.hub.mu.Lock()
	x.hub.m[x.farHost] = x.far
	x.hub.mu.Unlock()
	x.AgentArrived(x.farHost)
}

func (x *twoServers) device(iface, name string) obj {
	x.t.Helper()
	in := x.input()
	in["interface_id"], in["name"], in["access"] = iface, name, obj{"mode": "everything"}
	a := x.do("POST", "/peers", in)
	x.want(a, 201, "")
	return a.Body["peer"].(obj)
}

func TestSecondServer(t *testing.T) {
	x := newTwo(t)
	hs := list(x.do("GET", "/hosts", nil))
	if len(hs) != 2 || hs[0].(obj)["remote"] != false || hs[1].(obj)["online"] != true || hs[1].(obj)["last_seen"] == nil || hs[1].(obj)["join_code_until"] != nil {
		t.Error(hs)
	}
	// The change reaches the right agent, though both interfaces are called wg0.
	near, far := len(x.f.peers), len(x.far.peers)
	p := x.device(x.farIface, "Phone in Vienna")
	if len(x.f.peers) != near || len(x.far.peers) != far+1 {
		t.Error("the wrong server was changed:", len(x.f.peers), len(x.far.peers))
	}
	// Both have 10.0.0.0/24, and each device gets the address of its own server.
	id := p["id"].(string)
	if a := x.do("GET", "/peers/"+id+"/profile", nil); a.Code != 200 || !strings.Contains(a.Raw, "vienna.example.com:51820") {
		t.Error(a.Raw)
	}
	if ds := list(x.do("GET", "/interfaces/"+x.farIface+"/drift", nil)); len(ds) != 0 {
		t.Error(ds)
	}

	// What is behind one server isn't promised to devices of the other one.
	x.want(x.do("POST", "/networks", obj{"name": "Office", "range": "192.168.7.0/24"}), 422, "invalid_input") // which server?
	n := x.do("POST", "/networks", obj{"host_id": x.host, "name": "Office", "range": "192.168.7.0/24"})
	x.want(n, 201, "")
	x.want(x.do("POST", "/networks", obj{"host_id": x.farHost, "name": "Office Vienna", "range": "192.168.7.0/24"}), 201, "")
	x.want(x.do("POST", "/networks", obj{"host_id": "other", "name": "x", "range": "192.168.8.0/24"}), 422, "invalid_input")
	net := "/networks/" + n.Body["id"].(string)
	x.want(x.do("PUT", net, obj{"host_id": x.farHost, "name": "Office", "range": "192.168.7.0/24"}), 422, "invalid_input")
	x.want(x.do("PUT", net, obj{"name": "Office", "range": "192.168.9.0/24"}), 200, "")
	x.want(x.do("PUT", "/networks/none", obj{"name": "Office", "range": "192.168.10.0/24"}), 404, "not_found")
	x.want(x.do("POST", "/services", obj{"host_id": x.farHost, "name": "Wiki", "address": "192.168.9.4", "protocol": "tcp", "port": 443}), 422, "invalid_input")
	v := x.do("POST", "/services", obj{"host_id": x.host, "name": "Wiki", "address": "192.168.9.4", "protocol": "tcp", "port": 443})
	x.want(v, 201, "")
	x.want(x.do("PUT", "/services/"+v.Body["id"].(string), obj{"name": "Wiki", "address": "192.168.9.5", "protocol": "tcp", "port": 443}), 200, "")
	x.want(x.do("PUT", "/services/none", obj{"name": "Wiki", "address": "192.168.9.5", "protocol": "tcp", "port": 443}), 404, "not_found")
	if err := x.Tick(t.Context()); err != nil {
		t.Error(err)
	}
	if a := x.do("GET", "/peers/"+id+"/profile", nil); !strings.Contains(a.Raw, "192.168.7.0/24") || strings.Contains(a.Raw, "192.168.9.") {
		t.Error("the profile has a network of the other server:", a.Raw)
	}
	near1 := x.device(x.iface, "Phone at home")["id"].(string)
	if a := x.do("GET", "/peers/"+near1+"/profile", nil); strings.Contains(a.Raw, "192.168.7.0/24") || !strings.Contains(a.Raw, "192.168.9.0/24") {
		t.Error(a.Raw)
	}
	in := x.input()
	in["interface_id"], in["access"] = x.farIface, obj{"mode": "selected", "service_ids": []string{v.Body["id"].(string)}}
	x.want(x.do("POST", "/peers", in), 422, "invalid_input")
}

func TestOneServerAway(t *testing.T) {
	x := newTwo(t)
	id := x.device(x.farIface, "Phone in Vienna")["id"].(string)
	x.hub.Drop(x.farHost)
	x.forget()
	x.want(x.do("POST", "/peers/"+id+"/pause", nil), 503, "agent_offline")
	x.want(x.do("GET", "/peers", nil), 200, "")
	x.device(x.iface, "Phone at home") // the other one still works
	if err := x.Tick(t.Context()); err == nil || !strings.Contains(err.Error(), "Vienna") || strings.Contains(err.Error(), "This server") {
		t.Error("the check must name the server that is away:", err)
	}
	a := x.do("GET", "/status", nil)
	if !strings.Contains(a.Raw, `"server":"Vienna"`) || !strings.Contains(a.Raw, "agent_offline") || !strings.Contains(a.Raw, `"server":"This server"`) {
		t.Error(a.Raw)
	}
	x.connect()
	x.want(x.do("POST", "/peers/"+id+"/pause", nil), 200, "")
}

func TestHandshakesOfTheRightServer(t *testing.T) {
	x := newTwo(t)
	p := x.device(x.farIface, "Phone in Vienna")
	at := time.Now()
	key := p["public_key"].(string)
	// The near server claims to know that key too. That must not count.
	x.f.set(func() {
		x.f.peers[key] = &wgstate.Peer{PublicKey: key, AllowedIPs: []string{"10.0.0.77/32"}, LastHandshake: &at}
	})
	x.forget()
	if a := x.do("GET", "/peers/"+p["id"].(string), nil); a.Body["state"] != "waiting" {
		t.Error(a.Body["state"])
	}
	x.do("GET", "/peers", nil)
	if a := x.do("GET", "/peers/"+p["id"].(string), nil); a.Body["state"] != "waiting" {
		t.Error("the handshake of another server counted")
	}
	x.far.set(func() { x.far.peers[key].LastHandshake = &at })
	x.forget()
	x.do("GET", "/peers", nil)
	if a := x.do("GET", "/peers/"+p["id"].(string), nil); a.Body["state"] != "active" {
		t.Error(a.Body["state"])
	}
}

func TestHostNamesAndCodes(t *testing.T) {
	x := newTwo(t)
	far := "/hosts/" + x.farHost
	x.want(x.do("POST", "/hosts", obj{"name": "vienna"}), 422, "invalid_input")
	x.want(x.do("POST", "/hosts", obj{"name": ""}), 422, "invalid_input")
	x.want(x.do("PATCH", far, obj{"name": "Wien"}), 200, "")
	x.want(x.do("PATCH", far, obj{"name": "This server"}), 422, "invalid_input")
	x.want(x.do("PATCH", "/hosts/none", obj{"name": "a"}), 404, "not_found")
	x.want(x.do("POST", "/hosts/"+x.host+"/join-code", nil), 409, "host_is_local")
	x.want(x.do("POST", "/hosts/none/join-code", nil), 404, "not_found")
	x.want(x.do("DELETE", "/hosts/"+x.host, nil), 409, "host_is_local")

	ctx := context.Background()
	admit := func(key, secret string) error {
		_, _, err := x.AdmitAgent(ctx, agentlink.Visitor{Key: key, Secret: secret})
		return err
	}
	x.want(x.do("POST", far+"/join-code", nil), 201, "")
	first := x.hub.secret
	x.want(x.do("POST", far+"/join-code", nil), 201, "")
	if admit("agent2", first) != agentlink.CodeInvalid || admit("agent1", "") != nil {
		t.Error("a replaced code worked, or the old agent was thrown out too early")
	}
	if admit("agent2", x.hub.secret) != nil || admit("agent2", "") != nil || admit("agent1", "") != agentlink.Unknown || admit("", "") != agentlink.Unknown {
		t.Error("the new agent must replace the old one")
	}
	if admit("agent3", x.hub.secret) != agentlink.CodeInvalid {
		t.Error("a code worked twice")
	}
	x.want(x.do("POST", far+"/join-code", nil), 201, "")
	x.offset = joinFor + time.Minute
	if admit("agent3", x.hub.secret) != agentlink.CodeInvalid {
		t.Error("an old code worked")
	}
	x.want(x.do("POST", far+"/join-code", nil), 403, "login_again_needed")
	x.want(x.do("POST", "/hosts", obj{"name": "Graz"}), 403, "login_again_needed")
	x.want(x.do("DELETE", far, nil), 403, "login_again_needed")
	x.offset = 0

	x.want(x.do("DELETE", far, nil), 409, "host_has_interfaces")
	x.want(x.do("DELETE", "/interfaces/"+x.farIface, nil), 204, "")
	x.want(x.do("DELETE", far, nil), 204, "")
	if len(x.hub.dropped) != 1 || admit("agent2", "") != agentlink.Unknown {
		t.Error("a removed server is still connected")
	}
	for _, n := range list(x.do("GET", "/networks", nil)) {
		if n.(obj)["host_id"] == x.farHost {
			t.Error("its networks are still there")
		}
	}
	// All of that is in the log.
	raw := x.do("GET", "/changes", nil).Raw
	for _, a := range []string{"host.added", "host.joined", "host.renamed", "host.new_code", "host.removed"} {
		if !strings.Contains(raw, a) {
			t.Error("not in the log:", a)
		}
	}
	if strings.Contains(raw, x.hub.secret) {
		t.Error("the code is in the log")
	}
}

// HídVédő can run on a computer without WireGuard.
func TestOnlyOtherServers(t *testing.T) {
	s := newTest(t)
	s.admin()
	hub := &fakeAgents{m: map[string]Agent{}}
	s.Agents, s.AgentsAddress = hub, "vpn.example.com:8734"
	if hs := list(s.do("GET", "/hosts", nil)); len(hs) != 1 || hs[0].(obj)["online"] != false {
		t.Error(hs)
	}
	s.want(s.do("POST", "/hosts", obj{"name": "Vienna"}), 201, "")
	hs := list(s.do("GET", "/hosts", nil))
	if len(hs) != 1 || hs[0].(obj)["name"] != "Vienna" {
		t.Error("this computer has no agent and shouldn't be shown:", hs)
	}
	if a := s.do("GET", "/status", nil); !strings.Contains(a.Raw, "agent_not_joined") {
		t.Error(a.Raw)
	}
	s.want(s.do("POST", "/networks", obj{"name": "Office", "range": "192.168.7.0/24"}), 201, "") // the only one
}
