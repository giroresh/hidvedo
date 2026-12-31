// SPDX-License-Identifier: MPL-2.0

package server

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"hidvedo/internal/agent"
	"hidvedo/internal/agentapi"
	"hidvedo/internal/ids"
	"hidvedo/internal/masterkey"
	"hidvedo/internal/profile"
	"hidvedo/internal/vault/vaulttest"
	"hidvedo/internal/wgconf"
	"hidvedo/internal/wgstate"
)

// fakeAgent is a WireGuard host in memory.
type fakeAgent struct {
	lock      sync.Mutex
	text      string
	peers     map[string]*wgstate.Peer
	psk       map[string]string
	pub       string
	offline   bool
	deny      bool   // no permission to change
	refuse    string // code of the next refusal
	down      bool
	guests    []agent.Guest
	held      []string // addresses that the firewall holds back
	noGuest   bool     // no permission for that
	networks  []string // that may be behind a device
	protected []string // public keys
	private   string   // key of the interface, if a test needs it
	port      int
	changed   []agent.InterfaceChange
	debug     bool
	lines     []string // messages of WireGuard
	made      map[string]agent.NewInterface
}

func (f *fakeAgent) StartSearch(context.Context, string, time.Duration) (agent.SearchState, error) {
	f.lock.Lock()
	defer f.lock.Unlock()
	if f.refuse != "" {
		return agent.SearchState{}, agentapi.Refused{Notice: wgconf.Notice{Code: f.refuse}}
	}
	f.debug = true
	return agent.SearchState{On: true}, nil
}

func (f *fakeAgent) StopSearch(context.Context, string) error {
	f.set(func() { f.debug = false })
	return nil
}

func (f *fakeAgent) Messages(context.Context, string, time.Time) (agent.SearchState, error) {
	f.lock.Lock()
	defer f.lock.Unlock()
	return agent.SearchState{Lines: f.lines}, nil
}

func (f *fakeAgent) ChangeInterface(_ context.Context, _ string, x agent.InterfaceChange) (string, error) {
	f.lock.Lock()
	defer f.lock.Unlock()
	if f.refuse != "" {
		return "", agentapi.Refused{Notice: wgconf.Notice{Code: f.refuse}}
	}
	if x.FileHash != wgconf.Parse([]byte(f.text)).Hash {
		return "", agentapi.Refused{Notice: wgconf.Notice{Code: "file_changed"}}
	}
	f.changed = append(f.changed, x)
	if x.ListenPort != 0 {
		f.port = x.ListenPort
	}
	if x.Addresses != nil {
		f.text = string(wgconf.SetInterface([]byte(f.text), "Address", strings.Join(x.Addresses, ", ")))
	}
	if x.ReplaceKey {
		f.private, f.pub, _ = profile.NewKeys()
	}
	return f.pub, nil
}

func (f *fakeAgent) CreateInterface(_ context.Context, name string, x agent.NewInterface) (string, error) {
	f.lock.Lock()
	defer f.lock.Unlock()
	if f.refuse != "" {
		return "", agentapi.Refused{Notice: wgconf.Notice{Code: f.refuse}}
	}
	f.made = map[string]agent.NewInterface{name: x}
	return f.pub, nil
}

func (f *fakeAgent) PrivateKey(context.Context, string) (string, error) {
	f.lock.Lock()
	defer f.lock.Unlock()
	if f.refuse != "" {
		return "", agentapi.Refused{Notice: wgconf.Notice{Code: f.refuse}}
	}
	return f.private, nil
}

func (f *fakeAgent) State(context.Context) (*agent.State, error) {
	f.lock.Lock()
	defer f.lock.Unlock()
	if f.offline {
		return nil, agentapi.ErrOffline
	}
	file := wgconf.Parse([]byte(f.text))
	r := &agent.Report{Name: "wg0", File: &file, Restricted: f.held}
	if !f.down {
		r.Running = &wgstate.Interface{PublicKey: f.pub, HasPrivateKey: true, ListenPort: f.port}
		for _, p := range f.peers {
			r.Running.Peers = append(r.Running.Peers, *p)
		}
	}
	st := &agent.State{Permissions: map[string]bool{"change": !f.deny, "guests": !f.noGuest, "logs": true}, Interfaces: []*agent.Report{r}, Creatable: []string{"wg1"}, Limits: agent.Limits{Networks: f.networks, Protected: f.protected}}
	for name, x := range f.made {
		file := wgconf.Parse([]byte("[Interface]\nAddress = " + strings.Join(x.Addresses, ", ") + "\n"))
		st.Interfaces = append(st.Interfaces, &agent.Report{Name: name, File: &file, Running: &wgstate.Interface{PublicKey: f.pub, HasPrivateKey: true, ListenPort: x.ListenPort}})
		st.Creatable = nil
	}
	return st, nil
}

func (f *fakeAgent) Guests(_ context.Context, _ string, l []agent.Guest) error {
	f.lock.Lock()
	defer f.lock.Unlock()
	if f.refuse != "" {
		return agentapi.Refused{Notice: wgconf.Notice{Code: f.refuse}}
	}
	f.guests, f.held = l, nil
	for _, g := range l {
		f.held = append(f.held, g.Addresses...)
	}
	return nil
}

func (f *fakeAgent) Change(_ context.Context, _ string, c agent.Change) error {
	f.lock.Lock()
	defer f.lock.Unlock()
	no := func(code string) error { return agentapi.Refused{Notice: wgconf.Notice{Code: code}} }
	if f.refuse != "" {
		return no(f.refuse)
	}
	if c.FileHash != wgconf.Parse([]byte(f.text)).Hash {
		return no("file_changed")
	}
	for _, a := range c.Actions {
		var b []byte
		var err error
		o := wgconf.Settings{PublicKey: a.PublicKey, PresharedKey: a.PresharedKey, AllowedIPs: slices.Concat(a.AllowedIPs, a.Networks)}
		switch a.Do {
		case "add":
			b = wgconf.Add([]byte(f.text), a.Name, o)
		case "remove":
			b, err = wgconf.Remove([]byte(f.text), a.PublicKey)
		case "pause":
			b, _, err = wgconf.Pause([]byte(f.text), a.PublicKey)
		case "resume":
			b, o, err = wgconf.Resume([]byte(f.text), a.PublicKey)
		}
		if err != nil {
			return no("peer_unknown")
		}
		f.text = string(b)
		delete(f.peers, a.PublicKey)
		if a.Do == "add" || a.Do == "resume" {
			f.peers[a.PublicKey] = &wgstate.Peer{PublicKey: a.PublicKey, AllowedIPs: o.AllowedIPs, HasPresharedKey: o.PresharedKey != ""}
			f.psk[a.PublicKey] = o.PresharedKey
		}
	}
	return nil
}

func (f *fakeAgent) set(change func()) { f.lock.Lock(); change(); f.lock.Unlock() }

func (f *fakeAgent) handshake(key string) {
	f.set(func() {
		now := time.Now().UTC()
		f.peers[key].LastHandshake, f.peers[key].Endpoint = &now, "198.51.100.7:4000"
	})
}

func pub() string { _, p, _ := profile.NewKeys(); return p }

// deviceTest is a finished setup: admin, imported wg0 with one old phone.
type deviceTest struct {
	*testServer
	f            *fakeAgent
	iface, admin string
	oldKey       string
}

func newDevices(t *testing.T) *deviceTest {
	t.Helper()
	s := newTest(t)
	old := pub()
	private, public, _ := profile.NewKeys()
	f := &fakeAgent{pub: public, private: private, port: 51820, psk: map[string]string{}, peers: map[string]*wgstate.Peer{old: {PublicKey: old, AllowedIPs: []string{"10.0.0.2/32"}}},
		text: "[Interface]\nAddress = 10.0.0.1/24\nPostUp = load-keys\n\n[Peer]\n# Old phone (Anna)\nPublicKey = " + old + "\nAllowedIPs = 10.0.0.2/32\n"}
	s.Agent = f
	s.admin()
	d := &deviceTest{testServer: s, f: f, oldKey: old}
	d.admin = s.do("GET", "/me", nil).Body["user"].(obj)["id"].(string)
	host := list(s.do("GET", "/hosts", nil))[0].(obj)
	in := obj{"host_id": host["id"], "name": "wg0", "endpoint": ""}
	dry := s.do("POST", "/interfaces/import?dry_run=true", in)
	s.want(dry, 200, "")
	if len(list(s.do("GET", "/interfaces", nil))) != 0 {
		t.Fatal("a test run stored something")
	}
	if !strings.Contains(dry.Raw, "commands_read_only") || !strings.Contains(dry.Raw, "PostUp = load-keys") {
		t.Error("the commands aren't mentioned:", dry.Raw)
	}
	s.want(s.do("POST", "/interfaces/import", in), 422, "invalid_input") // address missing
	in["endpoint"] = "vpn.example.com:51820"
	a := s.do("POST", "/interfaces/import", in)
	s.want(a, 200, "")
	d.iface = a.Body["interface"].(obj)["id"].(string)
	p := a.Body["peers"].([]any)[0].(obj)
	if p["name"] != "Old phone" || p["kind"] != "phone" || p["state"] != "active" || p["key_origin"] != "imported" || p["access"] != nil {
		t.Error(p)
	}
	s.want(s.do("POST", "/interfaces/import", in), 409, "already_exists")
	return d
}

func list(a answer) (out []any) {
	if strings.HasPrefix(a.Raw, "[") {
		jsonInto(a.Raw, &out)
		return out
	}
	out, _ = a.Body["items"].([]any)
	return out
}

func (d *deviceTest) input() obj {
	return obj{"interface_id": d.iface, "kind": "phone", "name": "Anna's phone", "owner": obj{"type": "user", "id": d.admin}, "access": obj{"mode": "everything"}, "key": obj{"origin": "server"}}
}

func (d *deviceTest) add(change func(obj)) obj {
	d.t.Helper()
	in := d.input()
	if change != nil {
		change(in)
	}
	a := d.do("POST", "/peers", in)
	d.want(a, 201, "")
	p, _ := a.Body["peer"].(obj)
	return p
}

func accept(kind string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Accept", kind) }
}

func TestDeviceFromWizardToConnection(t *testing.T) {
	d := newDevices(t)
	dry := d.do("POST", "/peers?dry_run=true", d.input())
	d.want(dry, 200, "")
	if len(d.f.peers) != 1 || len(list(d.do("GET", "/peers", nil))) != 1 {
		t.Error("a test run did something")
	}
	p := d.add(nil)
	id, key := p["id"].(string), p["public_key"].(string)
	if p["state"] != "waiting" || p["addresses"].([]any)[0] != "10.0.0.3/32" || p["profile"].(obj)["stored"] != true || p["profile"].(obj)["needs_import"] != false {
		t.Error(p)
	}
	if d.f.peers[key] == nil || d.f.psk[key] == "" || !strings.Contains(d.f.text, "# Anna's phone") {
		t.Fatal("not on the host")
	}
	a := d.do("GET", "/peers/"+id+"/profile", nil)
	priv, _ := strings.CutPrefix(strings.Split(a.Raw, "\n")[1], "PrivateKey = ")
	if got, _ := profile.PublicKey(priv); got != key || !strings.Contains(a.Raw, d.f.psk[key]) || !strings.Contains(a.Raw, "AllowedIPs = 10.0.0.0/24\n") || !strings.Contains(a.Raw, "Endpoint = vpn.example.com:51820") {
		t.Error(a.Raw)
	}
	if q := d.do("GET", "/peers/"+id+"/profile", nil, accept("image/svg+xml")); !strings.HasPrefix(q.Raw, "<svg") || q.Header.Get("Content-Type") != "image/svg+xml" || q.Header.Get("Cache-Control") != "no-store" {
		t.Error(q.Header)
	}
	if j := d.do("GET", "/peers/"+id+"/profile", nil, accept("application/json")); j.Body["private_key"] != priv {
		t.Error(j.Raw)
	}
	h := d.do("GET", "/peers/"+id+"/profile?hide_keys=true", nil)
	if strings.Contains(h.Raw, priv) || strings.Contains(h.Raw, d.f.psk[key]) || !strings.Contains(h.Raw, profile.Hidden) {
		t.Error("keys aren't hidden")
	}
	log := d.do("GET", "/changes?record_id="+id, nil)
	if n := strings.Count(log.Raw, "profile.opened"); n != 3 {
		t.Errorf("%d of 3 openings are in the change log", n)
	}
	if strings.Contains(d.do("GET", "/changes", nil).Raw, priv) {
		t.Error("a key is in the change log")
	}

	c := d.do("GET", "/peers/"+id+"/connection", nil)
	if c.Body["connected"] != false {
		t.Error(c.Raw)
	}
	d.f.handshake(key)
	d.forget()
	c = d.do("GET", "/peers/"+id+"/connection", nil)
	if c.Body["connected"] != true || c.Body["remote_address"] != "198.51.100.7:4000" {
		t.Error(c.Raw)
	}
	a = d.do("GET", "/peers/"+id, nil)
	if a.Body["state"] != "active" || a.Header.Get("ETag") == "" || a.Body["profile"].(obj)["confirmed_at"] == nil {
		t.Error(a.Raw)
	}
	d.offset = 5 * time.Minute
	if c = d.do("GET", "/peers/"+id+"/connection", nil); c.Body["connected"] != false {
		t.Error("an old handshake counts as connected")
	}
}

func TestDeviceInputs(t *testing.T) {
	d := newDevices(t)
	for name, c := range map[string]struct {
		status      int
		code, field string
		change      func(obj)
	}{
		"interface":        {422, "invalid_input", "interface_id", func(o obj) { o["interface_id"] = ids.New() }},
		"name":             {422, "invalid_input", "name", func(o obj) { o["name"] = " " }},
		"network":          {422, "invalid_input", "routed_networks", func(o obj) { o["kind"] = "network" }},
		"kind":             {422, "invalid_input", "kind", func(o obj) { o["kind"] = "car" }},
		"no owner":         {422, "invalid_input", "owner", func(o obj) { delete(o, "owner") }},
		"unknown group":    {422, "invalid_input", "owner.id", func(o obj) { o["owner"] = obj{"type": "group", "id": "x"} }},
		"owner type":       {422, "invalid_input", "owner.type", func(o obj) { o["owner"] = obj{"type": "cat", "id": "x"} }},
		"unknown owner":    {422, "invalid_input", "owner.id", func(o obj) { o["owner"] = obj{"type": "user", "id": "x"} }},
		"nothing chosen":   {422, "invalid_input", "access", func(o obj) { o["access"] = obj{"mode": "selected"} }},
		"unknown service":  {422, "invalid_input", "access.service_ids", func(o obj) { o["access"] = obj{"mode": "selected", "service_ids": []string{"x"}} }},
		"unknown network":  {422, "invalid_input", "access.network_ids", func(o obj) { o["access"] = obj{"mode": "selected", "network_ids": []string{"x"}} }},
		"mode":             {422, "invalid_input", "access.mode", func(o obj) { o["access"] = obj{"mode": "internet"} }},
		"past":             {422, "invalid_input", "expires_at", func(o obj) { o["expires_at"] = "2020-01-01T00:00:00Z" }},
		"keepalive":        {422, "invalid_input", "persistent_keepalive", func(o obj) { o["persistent_keepalive"] = -1 }},
		"external":         {422, "invalid_input", "external_id", func(o obj) { o["external_id"] = "a b" }},
		"origin":           {422, "invalid_input", "key.origin", func(o obj) { o["key"] = obj{"origin": "moon"} }},
		"no key":           {422, "invalid_input", "key.public_key", func(o obj) { o["key"] = obj{"origin": "device"} }},
		"wrong private":    {422, "invalid_input", "key.private_key", func(o obj) { o["key"] = obj{"origin": "device", "public_key": pub(), "private_key": pub()} }},
		"private browser":  {422, "invalid_input", "key.private_key", func(o obj) { o["key"] = obj{"origin": "browser", "public_key": pub(), "private_key": pub()} }},
		"key and server":   {422, "invalid_input", "key.origin", func(o obj) { o["key"] = obj{"origin": "server", "public_key": pub()} }},
		"used key":         {409, "public_key_in_use", "", func(o obj) { o["key"] = obj{"origin": "device", "public_key": d.oldKey} }},
		"server key":       {409, "public_key_in_use", "", func(o obj) { o["key"] = obj{"origin": "device", "public_key": d.f.pub} }},
		"used address":     {422, "invalid_input", "addresses", func(o obj) { o["addresses"] = []string{"10.0.0.2"} }},
		"address outside":  {422, "invalid_input", "addresses", func(o obj) { o["addresses"] = []string{"10.9.0.2"} }},
		"whole range":      {422, "invalid_input", "addresses", func(o obj) { o["addresses"] = []string{"10.0.0.0/24"} }},
		"command":          {400, "invalid_json", "", func(o obj) { o["post_up"] = "evil" }},
		"address nonsense": {422, "invalid_input", "addresses", func(o obj) { o["addresses"] = []string{"x\nPostUp = y"} }},
	} {
		t.Run(name, func(t *testing.T) {
			in := d.input()
			c.change(in)
			a := d.do("POST", "/peers", in)
			d.want(a, c.status, c.code)
			if c.field != "" {
				if f := a.Body["fields"].([]any)[0].(obj); f["field"] != c.field || f["detail"] == nil {
					t.Error(a.Raw)
				}
			}
		})
	}
	if len(d.f.peers) != 1 || len(list(d.do("GET", "/peers", nil))) != 1 {
		t.Error("something was created")
	}
}

func TestAgentTroubleLeavesNothingBehind(t *testing.T) {
	d := newDevices(t)
	d.f.refuse = "file_changed"
	d.want(d.do("POST", "/peers", d.input()), 409, "file_changed")
	d.f.refuse, d.f.offline = "", true
	d.want(d.do("POST", "/peers", d.input()), 503, "agent_offline")
	d.forget()
	if ps := list(d.do("GET", "/peers", nil)); len(ps) != 1 {
		t.Error("a device without WireGuard stayed in the list")
	}
	d.f.offline = false
	// The address isn't blocked by the failed attempt.
	if p := d.add(nil); p["addresses"].([]any)[0] != "10.0.0.3/32" {
		t.Error(p)
	}
}

func TestWithoutPermissionToChange(t *testing.T) {
	d := newDevices(t)
	d.f.deny = true
	a := d.do("POST", "/peers", d.input())
	d.want(a, 201, "")
	by, _ := a.Body["by_hand"].(obj)
	p := a.Body["peer"].(obj)
	if len(d.f.peers) != 1 || !strings.Contains(by["section"].(string), p["public_key"].(string)) || !strings.HasPrefix(by["command"].(string), "wg set wg0 peer ") || strings.Contains(by["command"].(string), "Preshared") {
		t.Error(a.Raw)
	}
	a = d.do("POST", "/peers/"+p["id"].(string)+"/pause", nil)
	d.want(a, 409, "change_not_permitted")
	if a.Body["params"].(obj)["command"] != "wg set wg0 peer "+p["public_key"].(string)+" remove" {
		t.Error(a.Raw)
	}
}

func TestPauseResumeRemove(t *testing.T) {
	d := newDevices(t)
	p := d.add(nil)
	id, key := p["id"].(string), p["public_key"].(string)
	psk := d.f.psk[key]
	d.f.handshake(key)
	d.Tick(t.Context())
	if a := d.do("POST", "/peers/"+id+"/pause", nil); a.Body["state"] != "paused" || d.f.peers[key] != nil {
		t.Error(a.Raw)
	}
	d.want(d.do("POST", "/peers/"+id+"/replace-key", obj{"origin": "server"}), 409, "resume_first")
	if a := d.do("POST", "/peers/"+id+"/resume", nil); a.Body["state"] != "active" || d.f.peers[key] == nil || d.f.psk[key] != psk {
		t.Error(a.Raw)
	}
	d.want(d.do("DELETE", "/peers/"+id, nil), 204, "")
	d.want(d.do("GET", "/peers/"+id, nil), 404, "not_found")
	if d.f.peers[key] != nil || strings.Contains(d.f.text, key) {
		t.Error("still on the host")
	}
	// Firewall rules may still know this address.
	if p := d.add(nil); p["addresses"].([]any)[0] != "10.0.0.4/32" {
		t.Error("the address of a removed device was given away at once:", p["addresses"])
	}
}

func TestExpiry(t *testing.T) {
	d := newDevices(t)
	p := d.add(func(o obj) { o["kind"], o["expires_at"] = "guest", time.Now().Add(time.Hour).Format(time.RFC3339) })
	id, key := p["id"].(string), p["public_key"].(string)
	if err := d.Tick(t.Context()); err != nil || d.f.peers[key] == nil {
		t.Fatal("too early", err)
	}
	d.offset = 61 * time.Minute
	if err := d.Tick(t.Context()); err != nil || d.f.peers[key] != nil {
		t.Fatal("still connected", err)
	}
	if a := d.do("GET", "/peers/"+id, nil); a.Body["state"] != "expired" {
		t.Error(a.Raw)
	}
	d.want(d.do("POST", "/peers/"+id+"/resume", nil), 409, "expired")
	d.want(d.do("PATCH", "/peers/"+id, obj{"expires_at": nil}), 200, "")
	if a := d.do("POST", "/peers/"+id+"/resume", nil); a.Body["state"] != "waiting" || d.f.peers[key] == nil {
		t.Error(a.Raw)
	}
}

func TestReplaceKey(t *testing.T) {
	d := newDevices(t)
	old := list(d.do("GET", "/peers", nil))[0].(obj)
	id := old["id"].(string)
	d.want(d.do("GET", "/peers/"+id+"/profile", nil), 409, "profile_unknown")
	d.want(d.do("PATCH", "/peers/"+id, obj{"access": obj{"mode": "everything"}}), 409, "profile_unknown")
	d.want(d.do("POST", "/peers/"+id+"/replace-key", obj{"origin": "server"}), 422, "invalid_input") // what may it reach?
	a := d.do("POST", "/peers/"+id+"/replace-key", obj{"origin": "server", "access": obj{"mode": "everything"}})
	d.want(a, 200, "")
	key := a.Body["public_key"].(string)
	if key == d.oldKey || d.f.peers[d.oldKey] != nil || d.f.peers[key] == nil || a.Body["state"] != "waiting" || a.Body["addresses"].([]any)[0] != "10.0.0.2/32" {
		t.Error(a.Raw)
	}
	if p := d.do("GET", "/peers/"+id+"/profile", nil); !strings.Contains(p.Raw, d.f.psk[key]) {
		t.Error(p.Raw)
	}
	d.f.refuse = "change_undone"
	d.want(d.do("POST", "/peers/"+id+"/replace-key", obj{"origin": "server"}), 409, "change_undone")
	if b := d.do("GET", "/peers/"+id, nil); b.Body["public_key"] != key {
		t.Error("the database has a key that WireGuard refused")
	}
}

func TestNewVersions(t *testing.T) {
	d := newDevices(t)
	outside := obj{"name": "Wiki", "address": "10.0.7.5", "protocol": "tcp", "port": 443}
	d.want(d.do("POST", "/services", outside), 422, "invalid_input")
	d.want(d.do("POST", "/networks", obj{"name": "Servers", "range": "10.0.7.0/24"}), 201, "")
	v := d.do("POST", "/services", obj{"name": "Wiki", "address": "10.0.7.5", "protocol": "tcp", "port": 443})
	d.want(v, 201, "")
	p := d.add(func(o obj) { o["access"] = obj{"mode": "selected", "service_ids": []any{v.Body["id"]}} })
	id := p["id"].(string)
	text := func() string { return d.do("GET", "/peers/"+id+"/profile", nil).Raw }
	if !strings.Contains(text(), "AllowedIPs = 10.0.7.5/32\n") {
		t.Error(text())
	}
	d.f.handshake(p["public_key"].(string))
	d.Tick(t.Context())
	pro := func() obj { d.forget(); return d.do("GET", "/peers/"+id, nil).Body["profile"].(obj) }
	if pro()["needs_import"] != false {
		t.Error(pro())
	}
	// Another address of the service: every device with it needs a new profile.
	d.want(d.do("PUT", "/services/"+v.Body["id"].(string), obj{"name": "Wiki", "address": "10.0.7.6", "protocol": "tcp", "port": 443}), 200, "")
	d.Tick(t.Context())
	if x := pro(); x["needs_import"] != true || x["version"] != 2.0 || !strings.Contains(text(), "10.0.7.6/32") {
		t.Error(x)
	}
	d.want(d.do("POST", "/peers/"+id+"/profile/confirm", obj{"version": 1}), 409, "changed_meanwhile")
	d.want(d.do("POST", "/peers/"+id+"/profile/confirm", obj{"version": 2}), 200, "")
	if pro()["needs_import"] != false {
		t.Error(pro())
	}
	dry := d.do("PATCH", "/interfaces/"+d.iface+"?dry_run=true", obj{"endpoint": "new.example.com:51820"})
	if n := len(dry.Body["affected_peers"].([]any)); n != 1 {
		t.Error(dry.Raw)
	}
	if strings.Contains(text(), "new.example.com") {
		t.Error("a test run changed the address")
	}
	d.want(d.do("PATCH", "/interfaces/"+d.iface, obj{"endpoint": "new.example.com:51820"}), 200, "")
	d.want(d.do("PATCH", "/interfaces/"+d.iface, obj{"endpoint": "x\nPostUp = y"}), 422, "invalid_input")
	d.want(d.do("PATCH", "/interfaces/"+d.iface, obj{"endpoint": "a.example:1", "listen_port": 0}), 422, "invalid_input")
	d.Tick(t.Context())
	if x := pro(); x["reasons"].([]any)[0] != "endpoint" || !strings.Contains(text(), "new.example.com") {
		t.Error(x)
	}
	d.want(d.do("DELETE", "/services/"+v.Body["id"].(string), nil), 409, "still_used")

	et := d.do("GET", "/peers/"+id, nil).Header.Get("ETag")
	match := func(r *http.Request) { r.Header.Set("If-Match", et) }
	d.want(d.do("PATCH", "/peers/"+id, obj{"name": "New"}, match), 200, "")
	d.want(d.do("PATCH", "/peers/"+id, obj{"name": "Newer"}, match), 412, "changed_meanwhile")
	a := d.do("PATCH", "/peers/"+id, obj{"access": obj{"mode": "everything"}, "persistent_keepalive": 0, "external_id": "e1"})
	if a.Body["name"] != "New" || a.Body["external_id"] != "e1" || !strings.Contains(text(), "AllowedIPs = 10.0.0.0/24, 10.0.7.0/24\n") || strings.Contains(text(), "Keepalive") {
		t.Error(a.Raw, text())
	}
	for _, bad := range []obj{{"name": ""}, {"external_id": "ä"}, {"persistent_keepalive": 99999}, {"expires_at": "x"}, {"expires_at": "2020-01-01T00:00:00Z"}, {"owner": obj{"type": "user", "id": "x"}}, {"access": obj{"mode": "x"}}} {
		d.want(d.do("PATCH", "/peers/"+id, bad), 422, "invalid_input")
	}
}

// Members only see and stop their own devices.
func TestMember(t *testing.T) {
	d := newDevices(t)
	admin := d.cookie
	a := d.do("POST", "/users", obj{"name": "Béla", "role": "member", "language": "hu", "mail": "b@example.com"})
	d.want(a, 201, "")
	bela, code := a.Body["user"].(obj)["id"].(string), a.Body["start_code"].(string)
	foreign := d.add(nil)["id"].(string)
	p := d.add(func(o obj) { o["owner"] = obj{"type": "user", "id": bela} })
	own := p["id"].(string)

	d.cookie = ""
	d.want(d.do("POST", "/auth/login", obj{"name": "Béla", "password": goodPass}), 401, "login_failed")
	d.want(d.do("POST", "/auth/start", obj{"name": "Béla", "code": "WRONG", "password": goodPass}), 403, "start_code_wrong")
	d.want(d.do("POST", "/auth/start", obj{"name": "Anna", "code": code, "password": goodPass}), 403, "start_code_wrong")
	d.want(d.do("POST", "/auth/start", obj{"name": "Béla", "code": code, "password": "short"}), 422, "invalid_input")
	d.want(d.do("POST", "/auth/start", obj{"name": "béla", "code": strings.ToLower(code), "password": goodPass}), 200, "")
	// A password alone doesn't open profiles, also not after another login.
	if a := d.do("POST", "/auth/login", obj{"name": "Béla", "password": goodPass}); a.Body["complete"] != false || a.Body["must_enrol"] != true {
		t.Error(a.Raw)
	}
	d.want(d.do("GET", "/peers/"+own+"/profile", nil), 401, "second_factor_needed")
	_, factor := d.addTOTP()
	d.want(d.do("DELETE", "/me/second-factors/"+factor, nil), 409, "last_second_factor")
	member := d.cookie
	d.want(d.do("POST", "/auth/start", obj{"name": "Béla", "code": code, "password": goodPass}), 403, "start_code_wrong") // only once

	if ps := list(d.do("GET", "/peers", nil)); len(ps) != 1 || ps[0].(obj)["id"] != own {
		t.Error("sees devices of others:", ps)
	}
	if ps := list(d.do("GET", "/peers?owner_id="+d.admin, nil)); len(ps) != 0 {
		t.Error("a filter shows devices of others:", ps)
	}
	for _, x := range []string{"GET /peers/" + foreign, "GET /peers/" + foreign + "/profile", "GET /peers/" + foreign + "/profile?hide_keys=true", "GET /peers/" + foreign + "/connection", "POST /peers/" + foreign + "/pause", "POST /peers/" + foreign + "/resume", "GET /changes?record_id=" + foreign, "GET /changes"} {
		m, path, _ := strings.Cut(x, " ")
		d.want(d.do(m, path, nil), 404, "not_found")
	}
	d.want(d.do("POST", "/peers/"+foreign+"/profile/confirm", obj{"version": 1}), 404, "not_found")
	// Everything else is refused, whatever is added later.
	for _, r := range d.routes() {
		if r.access == adminOnly {
			m, path, _ := strings.Cut(r.pattern, " ")
			path = strings.NewReplacer("{peer_id}", own, "{interface_id}", d.iface, "{user_id}", bela, "{network_id}", "x", "{service_id}", "x").Replace(path)
			d.want(d.do(m, path, obj{}), 403, "not_allowed")
		}
	}
	d.want(d.do("GET", "/peers/"+own+"/profile", nil), 200, "")
	d.want(d.do("POST", "/peers/"+own+"/pause", nil), 200, "")
	d.want(d.do("POST", "/peers/"+own+"/resume", nil), 200, "")

	d.cookie = admin
	d.want(d.do("GET", "/peers/"+own+"/profile", nil), 200, "")
	d.want(d.do("POST", "/peers/"+own+"/pause", nil), 200, "")
	d.cookie = member
	d.want(d.do("POST", "/peers/"+own+"/resume", nil), 403, "paused_by_admin")
	log := d.do("GET", "/changes?record_id="+own, nil)
	if !strings.Contains(log.Raw, `"Anna"`) || strings.Count(log.Raw, "profile.opened") != 2 || strings.Contains(log.Raw, `"address"`) {
		t.Error("the owner must see that an admin opened the profile, but no addresses:", log.Raw)
	}
	// A member who pauses first can't trick the admin's decision away.
	d.cookie = admin
	d.do("POST", "/peers/"+own+"/resume", nil)
	d.cookie = member
	d.do("POST", "/peers/"+own+"/pause", nil)
	d.cookie = admin
	d.want(d.do("POST", "/peers/"+own+"/pause", nil), 200, "")
	d.cookie = member
	d.want(d.do("POST", "/peers/"+own+"/resume", nil), 403, "paused_by_admin")
	d.cookie = admin
	d.do("POST", "/peers/"+own+"/resume", nil)

	// Locking ends the session and all connections at once.
	d.want(d.do("PATCH", "/users/"+bela, obj{"state": "locked"}), 200, "")
	if d.f.peers[p["public_key"].(string)] != nil {
		t.Error("still connected")
	}
	d.cookie = member
	d.want(d.do("GET", "/me", nil), 401, "not_logged_in")
	d.cookie = admin
	d.want(d.do("DELETE", "/users/"+bela, nil), 422, "invalid_input")
	d.want(d.do("DELETE", "/users/"+bela+"?peers=transfer&transfer_to="+bela, nil), 422, "invalid_input")
	d.want(d.do("DELETE", "/users/"+bela+"?peers=transfer&transfer_to="+d.admin, nil), 204, "")
	if a := d.do("GET", "/peers/"+own, nil); a.Body["owner"].(obj)["id"] != d.admin {
		t.Error(a.Raw)
	}
}

// If WireGuard can't be changed for a moment, a locked person must not stay connected.
func TestLockIsTriedAgain(t *testing.T) {
	d := newDevices(t)
	bela := d.do("POST", "/users", obj{"name": "Béla", "role": "member"}).Body["user"].(obj)["id"].(string)
	mine := func(o obj) { o["owner"] = obj{"type": "user", "id": bela} }
	first, second := d.add(mine), d.add(mine)
	d.f.refuse = "change_undone"
	a := d.do("PATCH", "/users/"+bela, obj{"state": "locked"})
	d.want(a, 409, "locked_but_connected")
	if n := a.Body["params"].(obj)["peer_name"].(string); strings.Count(n, ",") != 1 {
		t.Errorf("both devices must be named: %s", n)
	}
	d.f.refuse = ""
	if err := d.Tick(t.Context()); err != nil {
		t.Error(err)
	}
	for _, p := range []obj{first, second} {
		if d.f.peers[p["public_key"].(string)] != nil {
			t.Error("still connected:", p["name"])
		}
	}
	d.want(d.do("POST", "/peers/"+first["id"].(string)+"/resume", nil), 409, "owner_locked")
}

func TestOldProfileNeedsFreshLogin(t *testing.T) {
	d := newDevices(t)
	path := "/peers/" + d.add(nil)["id"].(string) + "/profile"
	d.offset = 20 * time.Minute // the login is old, but this one was never handed out
	d.want(d.do("GET", path, nil), 200, "")
	d.want(d.do("GET", path, nil), 200, "")
	d.offset = 40 * time.Minute
	d.want(d.do("GET", path, nil), 403, "login_again_needed")
	d.want(d.do("GET", path+"?hide_keys=true", nil), 200, "")
}

func TestUsers(t *testing.T) {
	d := newDevices(t)
	for _, bad := range []obj{{"name": "", "role": "member"}, {"name": "x", "role": "auditor"}, {"name": "x", "role": "king"}, {"name": "x", "role": "member", "mail": "x"}, {"name": "x", "role": "member", "language": "xx"}} {
		d.want(d.do("POST", "/users", bad), 422, "invalid_input")
	}
	d.want(d.do("POST", "/users", obj{"name": "ANNA", "role": "member"}), 409, "already_exists")
	for _, x := range []obj{{"role": "member"}, {"state": "locked"}} {
		d.want(d.do("PATCH", "/users/"+d.admin, x), 409, "last_admin")
	}
	d.want(d.do("DELETE", "/users/"+d.admin+"?peers=delete", nil), 409, "not_yourself")
	d.want(d.do("GET", "/users/none", nil), 404, "not_found")
	a := d.do("POST", "/users", obj{"name": "Zoe", "role": "admin"})
	zoe := a.Body["user"].(obj)["id"].(string)
	d.want(d.do("GET", "/users/"+zoe, nil), 200, "")
	if us := d.do("GET", "/users?limit=1", nil); len(list(us)) != 1 || us.Body["next_cursor"] == nil {
		t.Error(us.Raw)
	} else if us := d.do("GET", "/users?cursor="+us.Body["next_cursor"].(string), nil); len(list(us)) != 1 || us.Body["next_cursor"] != nil {
		t.Error(us.Raw)
	}
	d.add(func(o obj) { o["owner"] = obj{"type": "user", "id": zoe} })
	d.want(d.do("PATCH", "/users/"+zoe, obj{"name": "Zoé", "role": "member"}), 200, "")
	for _, bad := range []obj{{"name": ""}, {"role": "x"}, {"state": "x"}} {
		d.want(d.do("PATCH", "/users/"+zoe, bad), 422, "invalid_input")
	}
	c := d.do("POST", "/users/"+zoe+"/start-code", nil)
	d.want(c, 201, "")
	d.want(d.do("POST", "/users/none/start-code", nil), 404, "not_found")
	d.want(d.do("DELETE", "/users/"+zoe+"?peers=delete", nil), 204, "")
	if len(d.f.peers) != 1 {
		t.Error("the device of a removed person still works")
	}
	d.offset = 20 * time.Minute
	d.want(d.do("POST", "/users", obj{"name": "x", "role": "member"}), 403, "login_again_needed")
}

func TestDrift(t *testing.T) {
	d := newDevices(t)
	p := d.add(nil)
	get := func() []any { d.forget(); return list(d.do("GET", "/interfaces/"+d.iface+"/drift", nil)) }
	if x := get(); len(x) != 0 || list(d.do("GET", "/interfaces", nil))[0].(obj)["in_sync"] != true {
		t.Fatal(x)
	}
	resolve := func(action string, status int, code string) {
		t.Helper()
		ds := get()
		if len(ds) == 0 {
			t.Fatal("no difference")
		}
		d.want(d.do("POST", "/interfaces/"+d.iface+"/drift", obj{"decisions": []obj{{"drift_id": ds[0].(obj)["id"], "action": action}}}), status, code)
	}
	stranger := func(ip string) string {
		k := pub()
		d.f.set(func() {
			d.f.text += "\n[Peer]\n# stranger\nPublicKey = " + k + "\nAllowedIPs = " + ip + "\n"
			d.f.peers[k] = &wgstate.Peer{PublicKey: k, AllowedIPs: []string{ip}}
		})
		return k
	}
	k := stranger("10.0.0.50/32")
	if x := get(); len(x) != 1 || x[0].(obj)["type"] != "peer_added" || x[0].(obj)["name"] != "stranger" || get()[0].(obj)["id"] != x[0].(obj)["id"] {
		t.Fatal(x)
	}
	resolve("ignore", 422, "invalid_input")
	resolve("restore", 204, "")
	if d.f.peers[k] != nil || len(get()) != 0 {
		t.Error("the unknown device is still there")
	}
	stranger("10.0.0.51/32")
	resolve("take_over", 204, "")
	if ps := list(d.do("GET", "/peers?q=STRANG", nil)); len(ps) != 1 || len(get()) != 0 {
		t.Error(ps)
	}
	// Somebody switches on what was paused here.
	id, key := p["id"].(string), p["public_key"].(string)
	d.do("POST", "/peers/"+id+"/pause", nil)
	d.f.Change(t.Context(), "wg0", agent.Change{FileHash: wgconf.Parse([]byte(d.f.text)).Hash, Actions: []agent.Action{{Do: "resume", PublicKey: key}}})
	resolve("restore", 204, "")
	if d.f.peers[key] != nil {
		t.Error("the paused device is connected")
	}
	d.do("POST", "/peers/"+id+"/resume", nil)
	d.f.set(func() {
		d.f.text = strings.Replace(d.f.text, "10.0.0.3/32", "10.0.0.77/32", 1)
		d.f.peers[key].AllowedIPs = []string{"10.0.0.77/32"}
	})
	resolve("take_over", 204, "")
	if a := d.do("GET", "/peers/"+id, nil); a.Body["addresses"].([]any)[0] != "10.0.0.77/32" {
		t.Error(a.Raw)
	}
	d.f.set(func() { b, _ := wgconf.Remove([]byte(d.f.text), key); d.f.text = string(b); delete(d.f.peers, key) })
	resolve("take_over", 204, "")
	d.want(d.do("GET", "/peers/"+id, nil), 404, "not_found")
	d.f.set(func() { d.f.text = strings.Replace(d.f.text, "load-keys", "other-command", 1) })
	if x := get(); len(x) != 1 || x[0].(obj)["type"] != "interface_changed" {
		t.Error(x)
	}
	resolve("take_over", 204, "")
	d.want(d.do("POST", "/interfaces/"+d.iface+"/drift", obj{"decisions": []obj{{"drift_id": "old", "action": "take_over"}}}), 409, "changed_meanwhile")
	if len(get()) != 0 {
		t.Error(get())
	}
	d.want(d.do("DELETE", "/interfaces/"+d.iface, nil), 204, "")
	if len(d.f.peers) != 2 || len(list(d.do("GET", "/peers", nil))) != 0 {
		t.Error("releasing an interface must not touch WireGuard")
	}
	for _, x := range []string{"GET /interfaces/none", "DELETE /interfaces/none", "GET /interfaces/none/drift"} {
		m, path, _ := strings.Cut(x, " ")
		d.want(d.do(m, path, nil), 404, "not_found")
	}
}

func TestImportRefuses(t *testing.T) {
	s := newTest(t)
	f := &fakeAgent{pub: pub(), text: "[Interface]\nAddress = 10.0.0.1/24\n", down: true}
	s.Agent = f
	s.admin()
	host := list(s.do("GET", "/hosts", nil))[0].(obj)["id"]
	in := obj{"host_id": host, "name": "wg0", "endpoint": "a.example:1"}
	s.want(s.do("POST", "/interfaces/import", in), 409, "interface_down")
	f.down = false
	in["name"] = "wg9"
	s.want(s.do("POST", "/interfaces/import", in), 422, "invalid_input")
	in["host_id"] = "x"
	s.want(s.do("POST", "/interfaces/import", in), 422, "invalid_input")
	f.offline = true
	in["host_id"] = host
	s.want(s.do("POST", "/interfaces/import", in), 503, "agent_offline")
	s.forget()
	if h := list(s.do("GET", "/hosts", nil))[0].(obj); h["online"] != false {
		t.Error(h)
	}
}

func TestNetworksAndServices(t *testing.T) {
	d := newDevices(t)
	n := d.do("POST", "/networks", obj{"name": "Office", "range": "10.5.0.9/16"})
	d.want(n, 201, "")
	if n.Body["range"] != "10.5.0.0/16" {
		t.Error(n.Raw)
	}
	id := n.Body["id"].(string)
	d.want(d.do("PUT", "/networks/"+id, obj{"name": "Office 2", "range": "10.6.0.0/16"}), 200, "")
	d.want(d.do("PUT", "/networks/none", obj{"name": "x", "range": "10.7.0.0/16"}), 404, "not_found")
	d.want(d.do("POST", "/networks", obj{"name": "x", "range": "10.6.0.0/16"}), 409, "already_exists")
	for _, bad := range []obj{{"name": "x", "range": "0.0.0.0/0"}, {"name": "x", "range": "::/0"}, {"name": "x", "range": "0.0.0.0/1"}, {"name": "", "range": "10.0.0.0/24"}} {
		d.want(d.do("POST", "/networks", bad), 422, "invalid_input")
	}
	d.add(func(o obj) { o["access"] = obj{"mode": "selected", "network_ids": []string{id, id}} })
	d.want(d.do("DELETE", "/networks/"+id, nil), 409, "still_used")
	d.want(d.do("DELETE", "/networks/none", nil), 404, "not_found")
	if len(list(d.do("GET", "/networks", nil))) != 2 {
		t.Error("networks")
	}
	ok := obj{"name": "x", "address": "10.0.0.5", "protocol": "udp", "port": 53}
	v := d.do("POST", "/services", ok)
	d.want(v, 201, "")
	d.want(d.do("POST", "/services", ok), 409, "already_exists")
	for k, bad := range map[string]any{"name": "", "address": "127.0.0.1", "protocol": "icmp", "port": 0} {
		in := obj{"name": "x", "address": "10.0.0.5", "protocol": "udp", "port": 54}
		in[k] = bad
		d.want(d.do("POST", "/services", in), 422, "invalid_input")
	}
	for _, a := range []string{"0.0.0.0", "x", "fe80::1%eth0", "224.0.0.1"} {
		d.want(d.do("POST", "/services", obj{"name": "x", "address": a, "protocol": "udp", "port": 54}), 422, "invalid_input")
	}
	d.want(d.do("DELETE", "/services/"+v.Body["id"].(string), nil), 204, "")
	d.want(d.do("DELETE", "/services/none", nil), 404, "not_found")
	if len(list(d.do("GET", "/services", nil))) != 0 {
		t.Error("services")
	}
}

func TestSecretManager(t *testing.T) {
	d := newDevices(t)
	f := vaulttest.New(t)
	in := obj{"mode": "secret_manager", "address": f.URL, "path": "secret/hidvedo", "role_id": "role", "secret_id": "secret-id"}
	put := func(q string) answer { return d.do("PUT", "/settings/secret-store"+q, in) }
	inDB := d.add(nil)["id"].(string)

	d.want(put("?dry_run=true"), 200, "")
	if a := d.do("GET", "/settings/secret-store", nil); a.Body["mode"] != "database" || a.Body["chosen"] != false {
		t.Error(a.Raw)
	}
	f.Set(func(f *vaulttest.Fake) { f.TooMuch = true })
	if a := put(""); !strings.Contains(a.Raw, "store_too_many_rights") {
		t.Error(a.Raw)
	}
	if a := d.do("GET", "/settings/secret-store", nil); a.Body["mode"] != "secret_manager" || strings.Contains(a.Raw, "secret-id") {
		t.Error("shows the password:", a.Raw)
	}
	p := d.add(nil)
	id, key := p["id"].(string), p["public_key"].(string)
	path := p["profile"].(obj)["secret_path"].(string)
	e := f.Get(path)
	if e == nil || !strings.HasPrefix(path, "secret/hidvedo/t1/users/"+d.admin+"/") || e["preshared_key"] != d.f.psk[key] || !strings.Contains(e["profile"], e["private_key"]) {
		t.Fatal(path, f.Paths())
	}
	if _, err := d.Store.Secret(t.Context(), "t1", id); err == nil {
		t.Error("the key is also in the database")
	}
	if a := d.do("GET", "/peers/"+id+"/profile", nil); a.Raw != e["profile"] {
		t.Error("the profile here and there differ")
	}
	d.want(d.do("GET", "/peers/"+inDB+"/profile", nil), 200, "") // from before

	// A new address of the server also arrives there, even if it was sealed at first.
	f.Set(func(f *vaulttest.Fake) { f.Sealed = true })
	d.want(d.do("PATCH", "/interfaces/"+d.iface, obj{"endpoint": "new.example.com:1"}), 200, "")
	if d.Tick(t.Context()) == nil {
		t.Error("no error although it is sealed")
	}
	a := d.do("POST", "/peers", d.input())
	d.want(a, 503, "secret_store_unavailable")
	if a.Body["params"].(obj)["reason"] != "store_sealed" || len(d.f.peers) != 3 {
		t.Error(a.Raw)
	}
	d.want(d.do("GET", "/peers/"+id+"/profile", nil), 503, "secret_store_unavailable")
	if a := d.do("GET", "/status", nil); !strings.Contains(a.Raw, `"secret_store","state":"error"`) {
		t.Error(a.Raw)
	}
	// Removing works at once, the entry is deleted later.
	gone := id
	d.want(d.do("DELETE", "/peers/"+gone, nil), 204, "")
	if d.f.peers[key] != nil || f.Get(path) == nil {
		t.Error("removing")
	}
	f.Set(func(f *vaulttest.Fake) { f.Sealed = false })
	if err := d.Tick(t.Context()); err != nil {
		t.Error(err)
	}
	if f.Get(path) != nil {
		t.Error("the entry of a removed device is still there")
	}

	// A new key deletes nothing that is still needed and leaves nothing behind.
	b := d.do("POST", "/peers/"+inDB+"/replace-key", obj{"origin": "server"})
	d.want(b, 200, "")
	path = b.Body["profile"].(obj)["secret_path"].(string)
	if len(f.Paths()) != 1 || !strings.Contains(f.Get(path)["profile"], "new.example.com:1") {
		t.Error(f.Paths())
	}
	if _, err := d.Store.Secret(t.Context(), "t1", inDB); err == nil {
		t.Error("the old key is still in the database")
	}
	// If the new key can't be stored, the old one still stops working.
	f.Set(func(f *vaulttest.Fake) { f.ReadOnly = true })
	d.want(d.do("POST", "/peers/"+inDB+"/replace-key", obj{"origin": "server"}), 503, "secret_store_unavailable")
	if d.f.peers[b.Body["public_key"].(string)] != nil {
		t.Error("the old key still works")
	}
	f.Set(func(f *vaulttest.Fake) { f.ReadOnly = false })
	d.want(d.do("POST", "/peers/"+inDB+"/replace-key", obj{"origin": "server"}), 200, "")

	in["path"] = "secret/hidvedo/other"
	d.want(put(""), 409, "store_in_use")
	in["path"] = "secret/hidvedo"
	for field, c := range map[string][2]string{"address": {"http://bao.example.com", "store_address_invalid"}, "path": {"secret", "store_path_invalid"}, "ca_file": {"/missing", "store_ca_unreadable"}, "secret_id": {"wrong", "store_login_failed"}} {
		old := in[field]
		in[field] = c[0]
		if a := put(""); a.Code != 422 || !strings.Contains(a.Raw, `"`+field+`","code":"`+c[1]) {
			t.Error(a.Raw)
		}
		in[field] = old
		if old == nil {
			delete(in, field)
		}
	}
	// After a restart everything is still there.
	again := New(d.Config)
	if err := again.Load(t.Context()); err != nil || again.secrets.Load().Mode != modeManager || again.secrets.Load().vault == nil {
		t.Error(err)
	}
	d.want(d.do("PUT", "/settings/secret-store", obj{"mode": "database", "master_key": "file"}), 422, "invalid_input")
	d.want(d.do("PUT", "/settings/secret-store", obj{"mode": "database", "master_key": "secret_manager"}), 422, "invalid_input")
	d.want(d.do("PUT", "/settings/secret-store", obj{"mode": "database", "master_key": "file", "backup_confirmed": true}), 200, "")
	d.want(d.do("GET", "/peers/"+inDB+"/profile", nil), 200, "") // still in the manager
	d.want(d.do("PUT", "/settings/secret-store", obj{"mode": "x"}), 422, "invalid_input")
}

func TestMasterKeyInManager(t *testing.T) {
	d := newDevices(t)
	f := vaulttest.New(t)
	id := d.add(nil)["id"].(string)
	transit := obj{"address": f.URL, "key_name": "hidvedo", "role_id": "role", "secret_id": "secret-id"}
	put := func(q string) answer {
		return d.do("PUT", "/settings/secret-store"+q, obj{"mode": "database", "master_key": "secret_manager", "transit": transit})
	}
	files := func() (out []string) {
		l, _ := os.ReadDir(d.KeyDir)
		for _, e := range l {
			out = append(out, e.Name())
		}
		return out
	}
	// What is wrong doesn't change anything.
	for field, bad := range map[string]string{"address": "http://bao.example.com", "secret_id": "wrong", "key_name": "other"} {
		good := transit[field]
		transit[field] = bad
		if a := put(""); a.Code != 422 || !strings.Contains(a.Raw, `"transit.`+field+`"`) {
			t.Error(field, a.Raw)
		}
		transit[field] = good
	}
	d.want(put("?dry_run=true"), 200, "")
	if l := files(); len(l) != 1 || l[0] != "master.key" {
		t.Fatal(l)
	}
	a := put("")
	d.want(a, 200, "")
	l := files()
	if len(l) != 1 || !strings.HasPrefix(l[0], "transit-") {
		t.Fatal(l)
	}
	if st, _ := os.Stat(filepath.Join(d.KeyDir, l[0])); st.Mode().Perm() != 0o600 {
		t.Error(st.Mode())
	}
	if a := d.do("GET", "/settings/secret-store", nil); a.Body["master_key"] != "secret_manager" || a.Body["transit"].(obj)["key_name"] != "transit/hidvedo" || strings.Contains(a.Raw, "secret-id") {
		t.Error(a.Raw)
	}
	// The database says the same, and the old profile still opens after a restart.
	tn, err := d.Store.OnlyTenant(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if k, err := masterkey.Open(t.Context(), d.KeyDir, tn.ID, tn.WrappedKey); err != nil || k != d.TenantKey {
		t.Error(err)
	}
	d.want(d.do("GET", "/peers/"+id+"/profile", nil), 200, "")
	d.want(put(""), 200, "") // again, for example with a new login
	if len(files()) != 1 {
		t.Error(files())
	}
	// Back to a file: it is a new one, so an old backup doesn't count.
	back := obj{"mode": "database", "master_key": "file", "backup_confirmed": true}
	if a := d.do("PUT", "/settings/secret-store", back); a.Code != 422 || !strings.Contains(a.Raw, "master_key_new") {
		t.Error(a.Raw)
	}
	d.want(d.do("PUT", "/settings/secret-store", back), 200, "")
	if l := files(); len(l) != 1 || l[0] != "master.key" {
		t.Error(l)
	}
	d.want(d.do("PUT", "/settings/secret-store", obj{"mode": "database", "master_key": "x"}), 422, "invalid_input")
}

func TestKeysNotStored(t *testing.T) {
	d := newDevices(t)
	d.want(d.do("PUT", "/settings/secret-store", obj{"mode": "none"}), 200, "")
	d.want(d.do("POST", "/peers", d.input()), 422, "invalid_input") // we may not make the key
	key := pub()
	in := d.input()
	in["key"] = obj{"origin": "browser", "public_key": key}
	a := d.do("POST", "/peers", in)
	d.want(a, 201, "")
	once, _ := a.Body["profile_once"].(string)
	if !strings.Contains(once, d.f.psk[key]) || strings.Contains(once, "PrivateKey") {
		t.Error(a.Raw)
	}
	id := a.Body["peer"].(obj)["id"].(string)
	d.want(d.do("GET", "/peers/"+id+"/profile", nil), 409, "profile_not_stored")
	d.want(d.do("GET", "/peers/"+id+"/profile?hide_keys=true", nil), 200, "")
	key = pub()
	b := d.do("POST", "/peers/"+id+"/replace-key", obj{"origin": "device", "public_key": key})
	if s, _ := b.Body["profile_once"].(string); !strings.Contains(s, d.f.psk[key]) {
		t.Error(b.Raw)
	}
}

func TestDeviceMadeItsKey(t *testing.T) {
	d := newDevices(t)
	key := pub()
	p := d.add(func(o obj) { o["key"], o["kind"] = obj{"origin": "device", "public_key": key}, "server" })
	a := d.do("GET", "/peers/"+p["id"].(string)+"/profile", nil)
	if strings.Contains(a.Raw, "PrivateKey") || !strings.Contains(a.Raw, d.f.psk[key]) {
		t.Error(a.Raw)
	}
	d.want(d.do("GET", "/peers/"+p["id"].(string)+"/profile", nil, accept("image/svg+xml")), 409, "private_key_unknown")
	priv, public, _ := profile.NewKeys()
	p = d.add(func(o obj) { o["key"] = obj{"origin": "device", "public_key": public, "private_key": priv} })
	d.want(d.do("GET", "/peers/"+p["id"].(string)+"/profile", nil, accept("image/svg+xml")), 200, "")
}

func TestStatusAndSetupSteps(t *testing.T) {
	s := newTest(t)
	f := &fakeAgent{offline: true}
	s.Agent = f
	if a := s.do("GET", "/setup", nil); a.Body["open_steps"] != nil {
		t.Error(a.Raw)
	}
	s.admin()
	a := s.do("GET", "/setup", nil)
	steps, _ := a.Body["open_steps"].([]any)
	if !slices.Equal(steps, []any{"secret_store", "agent", "interface"}) {
		t.Error(a.Raw)
	}
	s.Cert = func() *x509.Certificate {
		return &x509.Certificate{NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"vpn.example.com"}, IPAddresses: []net.IP{net.IPv4(10, 0, 0, 1)}}
	}
	s.service.Store(newLoginService(OIDC{Issuer: "http://127.0.0.1:1"}))
	a = s.do("GET", "/status", nil)
	for _, want := range []string{`"agent","state":"error"`, `"certificate","state":"warning"`, `"login_service","state":"error"`, `store_not_chosen`,
		`{"name":"engine","value":"`, `{"name":"encrypted_by","value":"generated"}`, `"vpn.example.com, 10.0.0.1"`, `"fingerprint"`} {
		if !strings.Contains(a.Raw, want) {
			t.Errorf("%s is missing: %s", want, a.Raw)
		}
	}
	s.forget()
	f.offline, f.deny, s.PlainHTTP = false, true, true
	s.do("PUT", "/settings/secret-store", obj{"mode": "none"})
	a = s.do("GET", "/status", nil)
	for _, want := range []string{"change_not_permitted", "plain_http", `"secret_store","state":"off"`} {
		if !strings.Contains(a.Raw, want) {
			t.Errorf("%s is missing: %s", want, a.Raw)
		}
	}
	s.PublicURL = "https://vpn.example.com"
	if a = s.do("GET", "/status", nil); strings.Contains(a.Raw, "plain_http") || !strings.Contains(a.Raw, "https_by_proxy") {
		t.Error("a proxy with HTTPS is called unencrypted", a.Raw)
	}
	if strings.Contains(a.Raw, "proxy_address") || !strings.Contains(a.Raw, `{"name":"encrypted_by","value":"proxy"},{"name":"address","value":"https://vpn.example.com"}`) {
		t.Error(a.Raw)
	}
	// Only a trusted proxy is named, and only if the request really came through one.
	r := &http.Request{RemoteAddr: "10.9.0.1:1234", Header: http.Header{"X-Forwarded-For": {"192.0.2.7"}}}
	if f := s.certificateFacts(r); len(f) != 2 {
		t.Error("an unknown proxy is believed", f)
	}
	s.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")}
	if f := s.certificateFacts(r); len(f) != 3 || f[2].Value != "10.9.0.1" {
		t.Error(f)
	}
	s.PlainHTTP, s.CertFile = false, "/etc/ssl/page.pem"
	if f := s.certificateFacts(r); f[0].Value != "files" || f[1].Value != "/etc/ssl/page.pem" {
		t.Error(f)
	}
}

func TestCreateInterface(t *testing.T) {
	d := newDevices(t)
	h := list(d.do("GET", "/hosts", nil))[0].(obj)
	if fmt.Sprint(h["creatable_interfaces"]) != "[wg1]" {
		t.Error(h)
	}
	with := func(k string, v any) obj {
		o := obj{"host_id": h["id"], "name": "wg1", "listen_port": 51821, "endpoint": "vpn.example.com:51821", "ranges": []string{"10.1.0.0/24"}, "dns": []string{}}
		if k != "" {
			o[k] = v
		}
		return o
	}
	for _, x := range []struct {
		field string
		value any
		code  string
	}{
		{"host_id", "x", "not_one_of"}, {"listen_port", 0, "port_invalid"}, {"endpoint", "x", "endpoint_invalid"}, {"dns", []string{"x"}, "dns_invalid"},
		{"ranges", []string{}, "required"}, {"name", "wg0", "interface_exists"}, {"name", "wg7", "create_not_permitted"},
	} {
		if a := d.do("POST", "/interfaces", with(x.field, x.value)); a.Code != 422 || !strings.Contains(a.Raw, x.code) {
			t.Errorf("%s: %d %s", x.field, a.Code, a.Raw)
		}
	}
	d.f.set(func() { d.f.refuse = "port_in_use" })
	if a := d.do("POST", "/interfaces", with("", nil)); !strings.Contains(a.Raw, "port_in_use") {
		t.Error(a.Raw)
	}
	d.f.set(func() { d.f.refuse = "" })
	a := d.do("POST", "/interfaces", with("", nil))
	if a.Code != 201 || a.Body["in_sync"] != true || fmt.Sprint(a.Body["ranges"]) != "[10.1.0.0/24]" {
		t.Fatal(a.Code, a.Raw)
	}
	if got := d.f.made["wg1"]; got.ListenPort != 51821 || !slices.Equal(got.Addresses, []string{"10.1.0.1/24"}) {
		t.Error(got)
	}
	if a := d.do("GET", "/networks", nil); !strings.Contains(a.Raw, "10.1.0.0/24") {
		t.Error("its network can't be chosen", a.Raw)
	}
	if a := d.do("GET", "/changes", nil); !strings.Contains(a.Raw, "interface.created") {
		t.Error("it isn't in the activity log")
	}
	d.now = func() time.Time { return time.Now().Add(time.Hour) }
	if a := d.do("POST", "/interfaces", with("", nil)); !strings.Contains(a.Raw, "login_again_needed") {
		t.Error("an old login is enough", a.Raw)
	}
}

func TestPages(t *testing.T) {
	d := newDevices(t)
	for range 3 {
		d.add(nil)
	}
	a := d.do("GET", "/peers?limit=2", nil)
	b := d.do("GET", "/peers?limit=2&cursor="+a.Body["next_cursor"].(string), nil)
	if len(list(a)) != 2 || len(list(b)) != 2 || b.Body["next_cursor"] != nil || list(a)[1].(obj)["id"] == list(b)[0].(obj)["id"] {
		t.Error(a.Raw, b.Raw)
	}
	a = d.do("GET", "/changes?limit=2", nil)
	if b := d.do("GET", "/changes?limit=2&cursor="+a.Body["next_cursor"].(string), nil); len(list(b)) != 2 {
		t.Error(b.Raw)
	}
	if x := list(d.do("GET", "/peers?needs_import=true", nil)); len(x) != 0 {
		t.Error(x)
	}
	if x := list(d.do("GET", "/peers?kind=phone&state=active&interface_id="+d.iface, nil)); len(x) != 1 {
		t.Error(x)
	}
}
