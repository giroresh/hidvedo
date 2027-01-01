// SPDX-License-Identifier: MPL-2.0

package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hidvedo/internal/agent"
	"hidvedo/internal/limit"
	"hidvedo/internal/store"
	"hidvedo/internal/vault"
)

func atAddr(addr string) func(*http.Request) {
	return func(r *http.Request) { r.RemoteAddr = addr + ":1" }
}

func TestStartDoesNotResetTheLimit(t *testing.T) {
	s := newTest(t)
	s.admin()
	s.cookie = ""
	n := 0
	for range 20 {
		if s.do("POST", "/auth/login", obj{"name": "anna", "password": "wrong"}).Code == 401 {
			n++
		}
		s.want(s.do("POST", "/auth/start", obj{"name": "anna", "code": "x", "password": "short"}), 422, "invalid_input")
	}
	if n > 6 {
		t.Errorf("%d attempts", n)
	}
	a := s.do("POST", "/auth/start", obj{"name": "anna", "code": "x", "password": strings.Repeat("x", 2000)})
	if !strings.Contains(a.Raw, "too_long") {
		t.Error(a.Raw)
	}
}

func TestNobodyLocksOutOthers(t *testing.T) {
	s := newTest(t)
	s.admin()
	s.cookie = ""
	for range 300 {
		s.do("POST", "/auth/login", obj{"name": "anna", "password": "wrong"}, atAddr("192.0.2.1"))
	}
	s.want(s.do("POST", "/auth/login", obj{"name": "anna", "password": "wrong"}, atAddr("192.0.2.2")), 401, "login_failed")
	s.want(s.do("POST", "/auth/login", obj{"name": "anna", "password": goodPass}, atAddr("192.0.2.2")), 200, "")
	// From many addresses, there is a limit as well.
	a := answer{}
	for i := range 80 {
		if a = s.do("POST", "/auth/login", obj{"name": "anna", "password": "wrong"}, atAddr("198.51.100."+fmt.Sprint(i))); a.Code == 429 {
			return
		}
	}
	t.Error("no limit", a.Raw)
}

// A login that only knew the password is worth nothing once there is a second factor.
func TestOldEnrolSession(t *testing.T) {
	d := newDevices(t)
	a := d.do("POST", "/users", obj{"name": "Béla", "role": "member"})
	d.want(a, 201, "")
	d.cookie = ""
	d.want(d.do("POST", "/auth/start", obj{"name": "Béla", "code": a.Body["start_code"], "password": goodPass}), 200, "")
	person := d.cookie
	d.cookie = ""
	d.want(d.do("POST", "/auth/login", obj{"name": "Béla", "password": goodPass}), 200, "")
	other := d.cookie
	d.cookie = person
	d.addTOTP()
	person, d.cookie = d.cookie, other
	d.want(d.do("POST", "/me/second-factors", obj{"type": "totp", "name": "x"}), 401, "not_logged_in")
	d.cookie = person
	d.want(d.do("GET", "/me", nil), 200, "")

	// Also if both are exactly at the same time.
	id := a.Body["user"].(obj)["id"].(string)
	token, n := d.newSession(id, store.LevelEnrol)
	if err := d.Store.CreateSession(t.Context(), token, n); err != nil {
		t.Fatal(err)
	}
	d.cookie = token
	for _, kind := range []string{"totp", "webauthn"} {
		if kind == "webauthn" && d.webAuthn == nil {
			continue
		}
		d.want(d.do("POST", "/me/second-factors", obj{"type": kind, "name": "x"}), 403, "login_again_needed")
	}
}

func TestChangePassword(t *testing.T) {
	d := newDevices(t)
	const next = "another long password"
	old, n := d.newSession(d.admin, store.LevelFull)
	if err := d.Store.CreateSession(t.Context(), old, n); err != nil {
		t.Fatal(err)
	}
	put := func(now, then string) answer {
		return d.do("PUT", "/me/password", obj{"current_password": now, "new_password": then})
	}
	d.want(put(goodPass, "short"), 422, "invalid_input")
	if a := put("wrong", next); a.Code != 422 || !strings.Contains(a.Raw, `"current_password","code":"password_wrong"`) {
		t.Error(a.Raw)
	}
	d.want(put(goodPass, next), 204, "")
	d.want(d.do("GET", "/me", nil), 200, "")
	if log := d.do("GET", "/changes", nil).Raw; !strings.Contains(log, "password.changed") || strings.Contains(log, next) {
		t.Error(log)
	}
	mine := d.cookie
	d.cookie = old
	d.want(d.do("GET", "/me", nil), 401, "not_logged_in")
	d.cookie = ""
	d.want(d.do("POST", "/auth/login", obj{"name": "anna", "password": goodPass}), 401, "login_failed")
	d.want(d.do("POST", "/auth/login", obj{"name": "anna", "password": next}), 200, "")
	d.cookie = mine
	a := answer{}
	for range 10 {
		a = put("wrong", next)
	}
	d.want(a, 429, "too_many_attempts")
}

// What a token can't read, it must not get in a roundabout way either.
func TestTokensAndExistingProfiles(t *testing.T) {
	d := newDevices(t)
	d.PublicURL = "https://vpn.example.com"
	id := d.add(nil)["id"].(string)
	user := func(name string) string {
		return d.do("POST", "/users", obj{"name": name, "role": "member"}).Body["user"].(obj)["id"].(string)
	}
	bela, cili := user("Béla"), user("Cili")
	g := d.do("POST", "/groups", obj{"name": "Team", "member_ids": []string{bela}}).Body["id"].(string)
	team := func(ids ...string) obj { return obj{"name": "Team", "member_ids": ids} }
	few, _, _ := d.token("users:write", "share:write", "peers:write")
	more, _, _ := d.token("users:write", "share:write", "peers:write", "profiles:read")
	for _, x := range []struct {
		m, p   string
		b      any
		status int
	}{
		{"POST", "/peers/" + id + "/share-links", obj{}, 201},
		{"PATCH", "/peers/" + id, obj{"owner": obj{"type": "user", "id": bela}}, 200},
		{"PUT", "/groups/" + g, team(bela, cili), 200},
		{"DELETE", "/users/" + bela + "?peers=transfer&transfer_to=" + cili, nil, 204},
	} {
		d.want(few(x.m, x.p, x.b), 403, "scope_missing")
		if a := more(x.m, x.p, x.b); a.Code != x.status {
			t.Error(x.p, a.Raw)
		}
	}
	d.want(few("PUT", "/groups/"+g, team()), 200, "") // taking away is fine
	d.want(few("PATCH", "/peers/"+id, obj{"name": "x"}), 200, "")
}

func TestChangeUserTogether(t *testing.T) {
	d := newDevices(t)
	a := d.do("POST", "/users", obj{"name": "Béla", "role": "admin"})
	id := a.Body["user"].(obj)["id"].(string)
	d.want(d.do("PATCH", "/users/"+id, obj{"state": "x", "area_id": "bela"}), 422, "invalid_input")
	a = d.do("PATCH", "/users/"+id, obj{"name": "Béla B.", "role": "member", "area_id": "bela"})
	d.want(a, 200, "")
	if b := d.do("GET", "/users/"+id, nil).Body; b["name"] != "Béla B." || b["role"] != "member" || b["area_id"] != "bela" {
		t.Error(b)
	}
}

func TestInterfaceIfMatch(t *testing.T) {
	d := newDevices(t)
	path := "/interfaces/" + d.iface
	tag := d.do("GET", path, nil).Header.Get("ETag")
	with := func(r *http.Request) { r.Header.Set("If-Match", tag) }
	a := d.do("PATCH", path, obj{"endpoint": "a.example.com:1"}, with)
	d.want(a, 200, "")
	d.want(d.do("PATCH", path, obj{"endpoint": "b.example.com:1"}, with), 412, "changed_meanwhile")
	if next := a.Header.Get("ETag"); next == "" || next == tag || next != d.do("GET", path, nil).Header.Get("ETag") {
		t.Error(tag, next)
	}
}

// slowAgent lets something happen while WireGuard is changed.
type slowAgent struct {
	*fakeAgent
	during func()
}

func (s slowAgent) Change(ctx context.Context, name string, c agent.Change) error {
	err := s.fakeAgent.Change(ctx, name, c)
	s.during()
	return err
}

func TestNewKeyWhileConnecting(t *testing.T) {
	d := newDevices(t)
	p := d.add(nil)
	id := p["id"].(string)
	before, err := d.Store.Peer(t.Context(), "t1", id)
	if err != nil {
		t.Fatal(err)
	}
	d.Agent = slowAgent{d.f, func() {
		if err := d.Store.Delivered(t.Context(), "t1", before, d.now()); err != nil {
			t.Error(err)
		}
		if err := d.Store.Connected(t.Context(), "t1", before, d.now(), d.now(), store.Change{ActorType: "system", ActorName: "agent", Action: "peer.connected", RecordID: id}); err != nil {
			t.Error(err)
		}
	}}
	a := d.do("POST", "/peers/"+id+"/replace-key", obj{"origin": "server"})
	d.want(a, 200, "")
	now := d.do("GET", "/peers/"+id, nil).Body
	if now["public_key"] != a.Body["public_key"] || now["state"] != "waiting" || now["last_handshake"] != nil {
		t.Error(now)
	}
	d.want(d.do("GET", "/peers/"+id+"/profile", nil), 200, "")
}

func TestHangingSecretStore(t *testing.T) {
	d := newDevices(t)
	d.perAddr = limit.New(1000)
	hang := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-hang:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(slow.Close)
	t.Cleanup(func() { close(hang) })
	v, err := vault.New(vault.Config{Address: slow.URL, Path: "secret/x", RoleID: "r", SecretID: "s"})
	if err != nil {
		t.Fatal(err)
	}
	d.secrets.Store(&secretStore{storeSettings: storeSettings{Mode: modeManager}, vault: v, chosen: true})
	began := time.Now()
	done := make(chan struct{})
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	go func() { d.Tick(ctx); close(done) }()
	time.Sleep(200 * time.Millisecond)
	id := list(d.do("GET", "/peers", nil))[0].(obj)["id"].(string)
	d.want(d.do("POST", "/peers/"+id+"/pause", nil), 200, "")
	if x := time.Since(began); x > 3*time.Second {
		t.Error("pausing had to wait", x)
	}
	stop()
	<-done
}
