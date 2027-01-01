// SPDX-License-Identifier: MPL-2.0

package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/coreos/go-oidc/v3/oidc/oidctest"
)

// fakeService is a login service. claims decides what it says about a person.
type fakeService struct {
	*httptest.Server
	claims, info obj
	challenge    string // of the last login
	nonce        string // empty: the right one
	broken       bool
	scopes       []string
	secret, as   string // the only client secret it takes, and where: "header" or "form". Empty: it doesn't look
	refusal      string // what it answers to a wrong one
	status       int
	noToken      bool // ends the connection when asked for a token
}

func newFakeService(t *testing.T) *fakeService {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f := &fakeService{claims: obj{"sub": "42", "name": "Béla", "email": "bela@example.com"}}
	keys := &oidctest.Server{PublicKeys: []oidctest.PublicKey{{PublicKey: key.Public(), KeyID: "k", Algorithm: oidc.ES256}}}
	mux := http.NewServeMux()
	send := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		if f.broken {
			w.WriteHeader(500)
			return
		}
		send(w, obj{"issuer": f.URL, "authorization_endpoint": f.URL + "/auth", "token_endpoint": f.URL + "/token", "jwks_uri": f.URL + "/keys", "userinfo_endpoint": f.URL + "/info", "scopes_supported": f.scopes, "id_token_signing_alg_values_supported": []string{"ES256"}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if f.noToken {
			panic(http.ErrAbortHandler)
		}
		_, got, _ := r.BasicAuth()
		if f.as == "form" {
			got = r.PostFormValue("client_secret")
		}
		if f.secret != "" && got != f.secret {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(f.status)
			send(w, obj{"error": f.refusal, "error_description": "secret detail"})
			return
		}
		h := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if b64(h[:]) != f.challenge || r.FormValue("code") != "good" {
			w.WriteHeader(400)
			send(w, obj{"error": "invalid_grant", "error_description": "secret detail"})
			return
		}
		c := obj{"iss": f.URL, "aud": "tool", "exp": time.Now().Add(time.Hour).Unix(), "nonce": f.nonce, "auth_time": time.Now().Unix()}
		for k, v := range f.claims {
			c[k] = v
		}
		b, _ := json.Marshal(c)
		send(w, obj{"access_token": "a", "token_type": "Bearer", "id_token": oidctest.SignIDToken(key, "k", oidc.ES256, string(b))})
	})
	mux.HandleFunc("/info", func(w http.ResponseWriter, _ *http.Request) { send(w, f.info) })
	mux.Handle("/", keys)
	f.Server = httptest.NewServer(mux)
	keys.SetIssuer(f.URL)
	t.Cleanup(f.Close)
	return f
}

func TestOIDC(t *testing.T) {
	f := newFakeService(t)
	s := newTest(t)
	s.want(s.do("GET", "/auth/oidc/main/start", nil), 404, "not_found")
	s.want(s.do("GET", "/auth/oidc/main/callback?state=x", nil), 404, "not_found")
	c := s.Config
	c.PublicURL = "https://vpn.example.com/"
	c.OIDC = &OIDC{Name: "Company", Issuer: f.URL, ClientID: "tool", ClientSecret: "s", GroupsClaim: "groups"}
	s.Server = New(c)
	s.now = func() time.Time { return time.Now().Add(s.offset) }
	s.h = s.Handler()
	if a := s.do("GET", "/auth/methods", nil); !strings.Contains(a.Raw, `"name":"Company"`) {
		t.Error(a.Raw)
	}

	cookie := ""
	start := func() url.Values {
		t.Helper()
		s.cookie = ""
		a := s.do("GET", "/auth/oidc/main/start", nil)
		u, err := url.Parse(a.Header.Get("Location"))
		if a.Code != 302 || err != nil || !strings.HasPrefix(u.String(), f.URL+"/auth?") {
			t.Fatal(a.Code, u, err)
		}
		cookie, s.cookie = s.cookie, ""
		q := u.Query()
		if q.Get("redirect_uri") != "https://vpn.example.com/api/v1/auth/oidc/main/callback" || q.Get("code_challenge_method") != "S256" {
			t.Error(u)
		}
		f.challenge, f.nonce = q.Get("code_challenge"), q.Get("nonce")
		return q
	}
	back := func(query, want string) {
		t.Helper()
		a := s.do("GET", "/auth/oidc/main/callback?"+query, nil, func(r *http.Request) { r.AddCookie(&http.Cookie{Name: oidcCookie, Value: cookie}) })
		if a.Code != 302 || a.Header.Get("Location") != want {
			t.Errorf("%d %q, want %q", a.Code, a.Header.Get("Location"), want)
		}
	}
	good := func(want string) { t.Helper(); q := start(); back("code=good&state="+q.Get("state"), want) }
	me := func() obj { t.Helper(); a := s.do("GET", "/me", nil); u, _ := a.Body["user"].(obj); return u }

	good("/?login_error=setup_first")
	s.cookie = ""
	s.admin()
	good("/")
	first := me()
	if first["name"] != "Béla" || first["role"] != "member" || first["mail"] != "bela@example.com" || first["sources"].([]any)[0] != "oidc" {
		t.Fatal(first)
	}
	// The same name as a local admin doesn't take over that account.
	f.claims["name"] = "Anna"
	good("/")
	if u := me(); u["id"] != first["id"] || u["name"] != "Anna" || u["role"] != "member" {
		t.Error(u)
	}
	q := start()
	back("code=good&state=invented", "/?login_error=login_expired")
	back("code=wrong&state="+q.Get("state"), "/?login_error=login_service_failed")
	back("error=access_denied&state="+q.Get("state"), "/?login_error=login_refused")
	f.nonce = "from another login"
	back("code=good&state="+q.Get("state"), "/?login_error=login_service_failed")
	q = start()
	s.offset = time.Hour
	back("code=good&state="+q.Get("state"), "/?login_error=login_expired")
	s.offset = 0

	// Groups decide, also if they only come with the separate question.
	s.service.Load().AdminGroup, s.service.Load().UserGroup = "vpn-admins", "vpn"
	good("/?login_error=not_in_group")
	f.claims["groups"] = []string{"vpn"}
	good("/")
	if me()["role"] != "member" {
		t.Error(me())
	}
	delete(f.claims, "groups")
	f.info = obj{"sub": "42", "groups": []string{"vpn-admins"}}
	good("/")
	if me()["role"] != "admin" {
		t.Error(me())
	}
	// Only a real login there counts as fresh.
	user := obj{"name": "New", "role": "member"}
	s.want(s.do("POST", "/users", user), 201, "")
	for _, at := range []any{time.Now().Add(-time.Hour).Unix(), nil} {
		f.claims["auth_time"] = at
		good("/")
		s.want(s.do("POST", "/users", user), 403, "login_again_needed")
	}
	delete(f.claims, "auth_time")
	if a := s.do("GET", "/auth/oidc/main/start?again=true", nil); !strings.Contains(a.Header.Get("Location"), "prompt=login") || !strings.Contains(a.Header.Get("Location"), "max_age=43200") {
		t.Error(a.Header.Get("Location"))
	}
	f.info["sub"] = "someone else"
	good("/?login_error=not_in_group")
}

func TestLoginServiceDown(t *testing.T) {
	f := newFakeService(t)
	f.broken = true
	s := newTest(t)
	s.service.Store(newLoginService(OIDC{Issuer: f.URL, ClientID: "tool"}))
	if a := s.do("GET", "/auth/oidc/main/start", nil); a.Header.Get("Location") != "/?login_error=login_service_unavailable" {
		t.Error(a.Header)
	}
	f.broken = false // it works again without a restart
	if a := s.do("GET", "/auth/oidc/main/start", nil); !strings.HasPrefix(a.Header.Get("Location"), f.URL) {
		t.Error(a.Header)
	}
}

// The secret is tried before it is stored, in both places a service may want it.
func TestLoginServiceSecret(t *testing.T) {
	s := newTest(t)
	s.admin()
	s.PublicURL = "https://vpn.example.com"
	for _, as := range []string{"header", "form"} {
		for refusal, status := range map[string]int{"invalid_client": 400, "unauthorized_client": 400, "": 401} {
			f := newFakeService(t)
			f.secret, f.as, f.refusal, f.status = "right", as, refusal, status
			in := obj{"issuer": f.URL, "client_id": "tool", "client_secret": "wrong", "user_group": "vpn"}
			for _, q := range []string{"?dry_run=true", ""} {
				a := s.do("PUT", "/settings/login-service"+q, in)
				if a.Code != 422 || !strings.Contains(a.Raw, `"client_secret_refused"`) || !strings.Contains(a.Raw, `"field":"client_secret"`) || strings.Contains(a.Raw, "secret detail") {
					t.Error(as, refusal, q, a.Code, a.Raw)
				}
			}
			if l := s.service.Load(); l != nil && l.Issuer == f.URL {
				t.Error("stored although the secret is wrong")
			}
			in["client_secret"] = "right"
			s.want(s.do("PUT", "/settings/login-service", in), 200, "")
			// Changed at the service later: saving again with an empty field tells it.
			f.secret = "new"
			delete(in, "client_secret")
			s.want(s.do("PUT", "/settings/login-service", in), 422, "invalid_input")
		}
	}
	// It tells its addresses, but doesn't answer when asked.
	f := newFakeService(t)
	f.noToken = true
	if a := s.do("PUT", "/settings/login-service", obj{"issuer": f.URL, "client_id": "tool", "client_secret": "x"}); a.Code != 422 || !strings.Contains(a.Raw, "issuer_unreachable") {
		t.Error(a.Raw)
	}
}

func TestLoginServiceInPage(t *testing.T) {
	f := newFakeService(t)
	f.scopes = []string{"openid", "groups"}
	s := newTest(t)
	s.admin()
	in := obj{"name": "Company", "issuer": f.URL, "client_id": "tool", "client_secret": "very-secret", "user_group": "vpn"}
	put := func(q string) answer { return s.do("PUT", "/settings/login-service"+q, in) }
	s.want(put(""), 409, "public_url_missing")
	s.PublicURL = "https://vpn.example.com"
	if a := s.do("GET", "/settings/login-service", nil); a.Body["active"] != false || a.Body["callback_url"] != "https://vpn.example.com/api/v1/auth/oidc/main/callback" {
		t.Error(a.Raw)
	}
	for field, bad := range map[string][]string{"issuer": {"", "http://auth.example.com", "https://u:p@auth.example.com", "http://127.0.0.1:1"}, "client_id": {""}, "client_secret": {""}} {
		good := in[field]
		for _, v := range bad {
			in[field] = v
			if a := put(""); a.Code != 422 || !strings.Contains(a.Raw, `"field":"`+field+`"`) {
				t.Error(field, v, a.Raw)
			}
		}
		in[field] = good
	}
	s.want(put("?dry_run=true"), 200, "")
	if s.service.Load() != nil {
		t.Error("a check switched it on")
	}
	s.want(put(""), 200, "")
	if a := s.do("GET", "/settings/login-service", nil); a.Body["active"] != true || strings.Contains(a.Raw, "very-secret") {
		t.Error(a.Raw)
	}
	if a := s.do("GET", "/auth/methods", nil); !strings.Contains(a.Raw, "Company") {
		t.Error(a.Raw)
	}
	mine := s.cookie
	if a := s.do("GET", "/auth/oidc/main/start", nil); !strings.Contains(a.Header.Get("Location"), "+groups") {
		t.Error("groups aren't asked for:", a.Header.Get("Location"))
	}
	s.cookie = mine
	// After a restart it is still there, also the secret.
	again := New(s.Config)
	if err := again.Load(t.Context()); err != nil || again.service.Load() == nil || again.service.Load().ClientSecret != "very-secret" {
		t.Fatal(err)
	}
	// Without the secret only for the same service.
	delete(in, "client_secret")
	delete(in, "user_group")
	if a := put(""); a.Code != 200 || !strings.Contains(a.Raw, "login_for_everyone") || s.service.Load().ClientSecret != "very-secret" {
		t.Error(a.Raw)
	}
	other := newFakeService(t)
	in["issuer"] = other.URL
	if a := put(""); a.Code != 422 || !strings.Contains(a.Raw, "client_secret") {
		t.Error("the secret would go to another service:", a.Raw)
	}
	s.offset = time.Hour
	s.want(put(""), 403, "login_again_needed")
	s.want(s.do("DELETE", "/settings/login-service", nil), 403, "login_again_needed")
	s.offset = 0
	s.want(s.do("DELETE", "/settings/login-service", nil), 204, "")
	again = New(s.Config)
	if err := again.Load(t.Context()); err != nil || again.service.Load() != nil || s.service.Load() != nil {
		t.Error("still on", err)
	}
	s.OIDC = &OIDC{}
	s.want(put(""), 409, "set_on_host")
	s.want(s.do("DELETE", "/settings/login-service", nil), 409, "set_on_host")
}
