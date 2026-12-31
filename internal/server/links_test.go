// SPDX-License-Identifier: MPL-2.0

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hidvedo/internal/ids"
	"hidvedo/internal/limit"
	"hidvedo/internal/portal"
)

func TestLink(t *testing.T) {
	d := newDevices(t)
	d.perAddr = limit.New(1000)
	p := d.add(nil)
	id, path := p["id"].(string), "/peers/"+p["id"].(string)+"/share-links"
	d.want(d.do("POST", path, obj{}), 409, "public_url_missing")
	d.PublicURL = "https://vpn.example.com"
	make := func() (link, token, code string) {
		a := d.do("POST", path, obj{})
		if a.Code != 201 {
			t.Fatal(a.Code)
		}
		base, token, _ := strings.Cut(a.Body["url"].(string), "#")
		if !strings.HasSuffix(base, "/share") || len(token) != 43 {
			t.Error(base)
		}
		return a.Body["link"].(obj)["id"].(string), token, a.Body["code"].(string)
	}
	state := func(n int) any { return list(d.do("GET", path, nil))[n].(obj)["state"] }
	open := func(token, code string) answer { return d.do("POST", "/share/open", obj{"token": token, "code": code}) }

	_, first, firstCode := make()
	_, token, code := make()
	if state(0) != "open" || state(1) != "withdrawn" {
		t.Error("the older link still works")
	}
	if raw := d.do("GET", path, nil).Raw; strings.Contains(raw, token) || strings.Contains(raw, code) || strings.Contains(raw, "hash") {
		t.Error("the list contains secrets")
	}
	admin := d.cookie
	d.cookie = "" // from here on without any login
	d.want(open(first, firstCode), 410, "link_withdrawn")
	d.want(open("x", code), 404, "link_unknown")
	if a := d.do("POST", "/share/info", obj{"token": token}); a.Body["state"] != "open" || strings.Contains(a.Raw, "phone") {
		t.Error("more than needed:", a.Raw)
	}
	a := open(token, "AAAA-AAAA")
	if d.want(a, 422, "link_code_wrong"); a.Body["params"].(obj)["left"] != 4.0 {
		t.Error(a.Raw)
	}
	d.want(d.do("POST", "/share/connection", obj{"token": token, "code": code}), 410, "link_open")
	a = open(token, " "+strings.ToLower(strings.ReplaceAll(code, "-", " ")))
	if d.want(a, 200, ""); !strings.Contains(a.Body["profile"].(string), "PrivateKey = ") || !strings.Contains(a.Body["qr"].(string), "<svg") || a.Body["by"] != "Anna" {
		t.Error(a.Code)
	}
	d.want(open(token, code), 410, "link_used")
	watch := func() answer { return d.do("POST", "/share/connection", obj{"token": token, "code": code}) }
	if a := watch(); a.Body["connected"] != false {
		t.Error(a.Raw)
	}
	d.f.handshake(p["public_key"].(string))
	d.f.set(func() {
		at := time.Now().UTC().Truncate(time.Second) // as WireGuard says it
		d.f.peers[p["public_key"].(string)].LastHandshake = &at
	})
	d.forget()
	if a := watch(); a.Body["connected"] != true {
		t.Error(a.Raw)
	}
	d.offset = 2 * time.Hour
	d.want(watch(), 410, "link_used")
	d.offset = 0
	d.cookie = admin
	if a := d.do("GET", "/changes?record_id="+id, nil).Raw; !strings.Contains(a, "link.opened") || !strings.Contains(a, "link.wrong_code") || strings.Contains(a, token) {
		t.Error(a)
	}
	if state(0) != "used" || d.do("GET", "/peers/"+id, nil).Body["profile"].(obj)["delivered_at"] == nil {
		t.Error("the admin doesn't see that it was used")
	}

	// Five wrong codes.
	_, token, code = make()
	for range 4 {
		d.want(open(token, "x"), 422, "link_code_wrong")
	}
	d.want(open(token, "x"), 410, "link_blocked")
	d.want(open(token, code), 410, "link_blocked")
	if state(0) != "blocked" {
		t.Error(state(0))
	}

	// A new key: the old link must not give it out.
	link, token, code := make()
	d.want(d.do("POST", "/peers/"+id+"/replace-key", obj{"origin": "server"}), 200, "")
	d.want(open(token, code), 410, "link_withdrawn")
	d.want(d.do("DELETE", "/share-links/"+link, nil), 404, "not_found")
	link, token, code = make()
	d.want(d.do("DELETE", "/share-links/"+link, nil), 204, "")
	d.want(open(token, code), 410, "link_withdrawn")

	_, token, code = make()
	d.want(d.do("POST", "/peers/"+id+"/pause", nil), 200, "")
	d.want(open(token, code), 409, "link_device_off")
	d.want(d.do("POST", path, obj{}), 409, "resume_first")
	d.offset = 25 * time.Hour
	d.want(open(token, code), 410, "link_expired")
	d.want(open(token, "wrong"), 410, "link_expired")
	d.offset = 60 * 24 * time.Hour
	if err := d.Tick(t.Context()); err != nil {
		t.Error(err)
	}
	if l, _ := d.Store.Links(t.Context(), "t1", id); len(l) != 0 {
		t.Error("old links stay for ever")
	}
}

func TestLinkRefuses(t *testing.T) {
	d := newDevices(t)
	d.PublicURL, d.PortalURL = "https://vpn.example.com", "https://share.example.com:8443/"
	id := d.add(nil)["id"].(string)
	path := "/peers/" + id + "/share-links"
	for _, n := range []int{0, 299, 604801} {
		d.want(d.do("POST", path, obj{"valid_for_seconds": n}), 422, "invalid_input")
	}
	a := d.do("POST", path, obj{"valid_for_seconds": 300})
	if !strings.HasPrefix(a.Body["url"].(string), "https://share.example.com:8443/share#") || a.Body["outside"] != true {
		t.Error(a.Body["url"])
	}
	old := list(d.do("GET", "/peers?q=old", nil))[0].(obj)["id"].(string)
	d.want(d.do("POST", "/peers/"+old+"/share-links", obj{}), 409, "profile_unknown")
	own := d.add(func(o obj) { o["key"] = obj{"origin": "device", "public_key": pub()} })["id"].(string)
	if a := d.do("POST", "/peers/"+own+"/share-links", obj{}); a.Code == 201 {
		_, token, _ := strings.Cut(a.Body["url"].(string), "#")
		if o := d.do("POST", "/share/open", obj{"token": token, "code": a.Body["code"]}); o.Body["qr"] != nil || strings.Contains(o.Raw, "PrivateKey") {
			t.Error("a QR code without a key is useless")
		}
	}
	d.want(d.do("PUT", "/settings/secret-store", obj{"mode": "none"}), 200, "")
	none := d.do("POST", "/peers", func() obj {
		o := d.input()
		o["name"], o["key"] = "n", obj{"origin": "browser", "public_key": pub()}
		return o
	}())
	d.want(d.do("POST", "/peers/"+none.Body["peer"].(obj)["id"].(string)+"/share-links", obj{}), 409, "profile_not_stored")
	// Guessing links is slowed down.
	last := answer{}
	for range 40 {
		last = d.do("POST", "/share/info", obj{"token": "x"})
	}
	d.want(last, 429, "too_many_attempts")
	d.offset = 20 * time.Minute
	d.want(d.do("POST", path, obj{}), 403, "login_again_needed")
	if codeHash("t", "ab-cd") != codeHash("t", " ABCD ") || codeHash("t", "x") == codeHash("u", "x") || codeHash("t", "x") == ids.Hash("X") {
		t.Error("hash")
	}
}

func TestPortalHandler(t *testing.T) {
	d := newDevices(t)
	d.PublicURL = "https://vpn.example.com"
	id := d.add(nil)["id"].(string)
	a := d.do("POST", "/peers/"+id+"/share-links", obj{})
	_, token, _ := strings.Cut(a.Body["url"].(string), "#")
	h := d.PortalHandler()
	ask := func(method, path string, body obj) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(method, "/api/v1"+path, bytes.NewReader(b))
		r.Header.Set(ownPageHeader, "1")
		r.Header.Set(portal.VisitorHeader, "203.0.113.5")
		r.AddCookie(&http.Cookie{Name: cookieName, Value: d.cookie})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	// Nothing else, not even for an admin.
	for _, p := range []string{"/peers", "/me", "/setup", "/peers/" + id + "/profile", "/openapi.yaml", "/health"} {
		if w := ask("GET", p, nil); w.Code != 404 {
			t.Error(p, w.Code)
		}
	}
	if w := ask("POST", "/auth/login", obj{}); w.Code != 404 {
		t.Error(w.Code)
	}
	if w := ask("POST", "/share/open", obj{"token": token, "code": a.Body["code"]}); w.Code != 200 {
		t.Error(w.Code, w.Body)
	}
	if l := d.do("GET", "/changes?record_id="+id, nil).Raw; !strings.Contains(l, "203.0.113.5") {
		t.Error("the address of the visitor is missing", l)
	}
}
