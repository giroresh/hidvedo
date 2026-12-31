// SPDX-License-Identifier: MPL-2.0

package server

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"hidvedo/api"
	"hidvedo/internal/profile"
)

// token makes one and returns a function that sends requests only with it.
func (d *deviceTest) token(scope ...string) (use func(method, path string, body any) answer, id, value string) {
	d.t.Helper()
	a := d.do("POST", "/tokens", obj{"name": "Ansible", "scopes": scope, "expires_at": d.now().Add(24 * time.Hour)})
	d.want(a, 201, "")
	value, id = a.Body["value"].(string), a.Body["token"].(obj)["id"].(string)
	return func(method, path string, body any) answer {
		return d.do(method, path, body, func(r *http.Request) {
			r.Header.Del("Cookie")
			r.Header.Del(ownPageHeader)
			r.Header.Set("Authorization", "Bearer "+value)
		})
	}, id, value
}

func TestTokens(t *testing.T) {
	d := newDevices(t)
	for name, bad := range map[string]obj{
		"no scope": {"name": "x", "scopes": []string{}, "expires_at": d.now().Add(time.Hour)}, "unknown scope": {"name": "x", "scopes": []string{"everything"}, "expires_at": d.now().Add(time.Hour)},
		"no name": {"name": "", "scopes": []string{"peers:read"}, "expires_at": d.now().Add(time.Hour)}, "no end": {"name": "x", "scopes": []string{"peers:read"}},
		"too long": {"name": "x", "scopes": []string{"peers:read"}, "expires_at": d.now().Add(400 * 24 * time.Hour)},
	} {
		if a := d.do("POST", "/tokens", bad); a.Code != 422 {
			t.Errorf("%s: %s", name, a.Raw)
		}
	}
	use, id, value := d.token("peers:read", "peers:read")
	if len(value) < 40 || !strings.HasPrefix(value, tokenPrefix) {
		t.Error("too short")
	}
	if a := use("GET", "/peers", nil); a.Code != 200 || len(list(a)) != 1 {
		t.Error(a.Raw)
	}
	l := d.do("GET", "/tokens", nil)
	if strings.Contains(l.Raw, value) || !strings.Contains(l.Raw, `"scopes":["peers:read"]`) || strings.Contains(l.Raw, `"last_used_at":null`) || !strings.Contains(l.Raw, `"created_by":"Anna"`) {
		t.Error(l.Raw)
	}
	if log := d.do("GET", "/changes", nil).Raw; strings.Contains(log, value) || !strings.Contains(log, "token.created") {
		t.Error(log)
	}
	d.want(use("POST", "/peers", d.input()), 403, "scope_missing")
	for _, h := range []string{"Bearer hv_wrong", "Bearer " + d.cookie, "Basic x", value} {
		d.want(d.do("GET", "/peers", nil, func(r *http.Request) { r.Header.Set("Authorization", h) }), 401, "token_invalid") // the cookie next to it doesn't help
	}
	d.offset = 25 * time.Hour
	d.want(use("GET", "/peers", nil), 401, "token_invalid")
	d.offset = 0
	d.want(d.do("DELETE", "/tokens/"+id, nil), 204, "")
	d.want(d.do("DELETE", "/tokens/"+id, nil), 404, "not_found")
	d.want(use("GET", "/peers", nil), 401, "token_invalid")
	d.offset = 20 * time.Minute
	d.want(d.do("POST", "/tokens", obj{"name": "x", "scopes": []string{"peers:read"}, "expires_at": d.now().Add(time.Hour)}), 403, "login_again_needed")
}

// The description and the program must agree about scopes.
func TestScopesAsDescribed(t *testing.T) {
	d := newDevices(t)
	_, all, _ := strings.Cut(string(api.Spec), "\npaths:\n")
	want := map[string]string{}
	path, method := "", ""
	for _, l := range strings.Split(all, "\n") {
		switch s := strings.TrimSpace(l); {
		case strings.HasPrefix(l, "  /"):
			path = strings.TrimSuffix(s, ":")
		case slices.Contains([]string{"get:", "post:", "put:", "patch:", "delete:"}, s) && strings.HasPrefix(l, "    ") && !strings.HasPrefix(l, "     "):
			method = strings.ToUpper(strings.TrimSuffix(s, ":"))
		case strings.HasPrefix(l, "      security: ["):
			if _, x, ok := strings.Cut(s, "token: ['"); ok {
				want[method+" "+path], _, _ = strings.Cut(x, "'")
			}
		}
	}
	for _, r := range d.routes() {
		if scopes[r.pattern] != want[r.pattern] {
			t.Errorf("%s: %q, but described as %q", r.pattern, scopes[r.pattern], want[r.pattern])
		}
	}
	// With all scopes, everything that needs a person is still closed.
	var every []string
	for _, x := range scopes {
		every = append(every, x)
	}
	use, _, _ := d.token(every...)
	for _, r := range d.routes() {
		if r.access != public && scopes[r.pattern] == "" {
			m, p, _ := strings.Cut(r.pattern, " ")
			d.want(use(m, p, obj{}), 403, "not_with_token")
		}
	}
	d.want(use("PATCH", "/interfaces/"+d.iface, obj{"replace_key": true}), 403, "not_with_token")
	d.want(use("PATCH", "/interfaces/"+d.iface, obj{"listen_port": 4}), 403, "not_with_token")
	d.want(use("PATCH", "/interfaces/"+d.iface, obj{"dns": []string{"10.0.0.1"}}), 200, "")
}

// A token for people must not become an admin.
func TestTokenAndAdmins(t *testing.T) {
	d := newDevices(t)
	use, _, _ := d.token("users:write", "users:read")
	d.want(use("POST", "/users", obj{"name": "Eve", "role": "admin"}), 403, "not_with_token")
	a := use("POST", "/users", obj{"name": "Béla", "role": "member"})
	d.want(a, 201, "")
	bela := a.Body["user"].(obj)["id"].(string)
	d.want(use("PATCH", "/users/"+bela, obj{"role": "admin"}), 403, "not_with_token")
	d.want(use("PATCH", "/users/"+bela, obj{"name": "Béla B."}), 200, "")
	d.want(use("POST", "/users/"+bela+"/start-code", nil), 403, "not_with_token") // it would open the account
	for _, x := range []struct {
		m, p string
		b    any
	}{{"PATCH", "/users/" + d.admin, obj{"state": "locked"}}, {"POST", "/users/" + d.admin + "/start-code", nil}, {"DELETE", "/users/" + d.admin + "?peers=delete", nil}} {
		d.want(use(x.m, x.p, x.b), 403, "not_with_token")
	}
	d.want(use("DELETE", "/users/"+bela+"?peers=delete", nil), 204, "")
	if log := d.do("GET", "/changes", nil).Raw; !strings.Contains(log, `"type":"token"`) {
		t.Error("the log doesn't say that it was a program")
	}
}

// Automation describes a device; the second time nothing changes.
func TestPutPeer(t *testing.T) {
	d := newDevices(t)
	use, _, _ := d.token("peers:read", "peers:write", "profiles:read")
	_, pub, _ := profile.NewKeys()
	in := d.input()
	in["name"], in["kind"], in["key"] = "web1", "server", obj{"origin": "device", "public_key": pub}
	path := "/peers-by-external-id/web1.example"
	d.want(use("GET", path, nil), 404, "not_found")
	a := use("PUT", path+"?dry_run=true", in)
	if d.want(a, 200, ""); a.Body["changed"] != true || len(d.f.peers) != 1 {
		t.Error("a test run did something:", a.Raw)
	}
	a = use("PUT", path, in)
	d.want(a, 201, "")
	p := a.Body["peer"].(obj)
	if p["external_id"] != "web1.example" || p["public_key"] != pub {
		t.Error(a.Raw)
	}
	changes := func(want bool) answer {
		t.Helper()
		a := use("PUT", path, in)
		if d.want(a, 200, ""); a.Body["changed"] != want || a.Body["peer"].(obj)["id"] != p["id"] {
			t.Error(a.Raw)
		}
		return a
	}
	changes(false)
	in["addresses"] = p["addresses"]
	changes(false)
	in["addresses"] = []string{strings.TrimSuffix(p["addresses"].([]any)[0].(string), "/32")}
	changes(false)
	in["name"] = "web1 (new)"
	if a := use("PUT", path+"?dry_run=true", in); a.Body["changed"] != true || a.Body["peer"].(obj)["name"] != "web1" {
		t.Error(a.Raw)
	}
	changes(true)
	in["expires_at"], in["persistent_keepalive"] = d.now().Add(time.Hour).UTC(), 0
	changes(true)
	changes(false)
	_, other, _ := profile.NewKeys()
	in["key"] = obj{"origin": "device", "public_key": other}
	if a := changes(true); a.Body["peer"].(obj)["public_key"] != other || d.f.peers[pub] != nil || d.f.peers[other] == nil {
		t.Error("the key wasn't replaced:", a.Raw)
	}
	changes(false)
	for field, v := range map[string]any{"kind": "phone", "interface_id": "x", "addresses": []string{"10.0.0.99"}, "external_id": "other", "name": "", "owner": nil, "access": obj{"mode": "x"}} {
		was := in[field]
		in[field] = v
		d.want(use("PUT", path, in), 422, "invalid_input")
		in[field] = was
	}
	d.want(use("PUT", path, "{"), 400, "invalid_json")
	d.want(use("PUT", "/peers-by-external-id/%C3%A4", in), 422, "invalid_input")
	d.want(use("GET", path, nil), 200, "")
	d.want(use("DELETE", path, nil), 204, "")
	d.want(use("GET", path, nil), 404, "not_found")
}
