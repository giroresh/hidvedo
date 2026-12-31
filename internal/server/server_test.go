// SPDX-License-Identifier: MPL-2.0

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"hidvedo/api"
	"hidvedo/internal/crypt"
	"hidvedo/internal/masterkey"
	"hidvedo/internal/store"
	"hidvedo/internal/store/storetest"
)

const (
	setupCode = "ABCD-EFGH-JKMN"
	goodPass  = "a very long password"
)

type testServer struct {
	*Server
	t      *testing.T
	h      http.Handler
	cookie string
	offset time.Duration
}

// testStore is PostgreSQL if HIDVEDO_TEST_POSTGRES names a server.
func testStore(t *testing.T) (*store.Store, error) {
	if u := storetest.Postgres(t); u != "" {
		return store.OpenPostgres(t.Context(), store.Postgres{URL: u})
	}
	return store.Open(t.Context(), filepath.Join(t.TempDir(), "x.db"))
}

func newTest(t *testing.T) *testServer {
	t.Helper()
	st, err := testStore(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	key, dir := crypt.NewKey(), t.TempDir()
	wrapped, _, err := masterkey.ToFile(dir, "t1", key)
	if err != nil {
		t.Fatal(err)
	}
	tn := store.Tenant{ID: "t1", Name: "Test", WrappedKey: wrapped}
	if err := st.CreateTenant(t.Context(), tn); err != nil {
		t.Fatal(err)
	}
	s := &testServer{Server: New(Config{Store: st, Tenant: tn, TenantKey: key, KeyDir: dir, SetupCode: setupCode}), t: t}
	s.now = func() time.Time { return time.Now().Add(s.offset) }
	s.h = s.Handler()
	return s
}

type answer struct {
	Code   int
	Header http.Header
	Body   map[string]any
	Raw    string
}

func (s *testServer) do(method, path string, body any, change ...func(*http.Request)) answer {
	s.t.Helper()
	var b bytes.Buffer
	if str, ok := body.(string); ok {
		b.WriteString(str)
	} else if body != nil {
		json.NewEncoder(&b).Encode(body)
	}
	r := httptest.NewRequestWithContext(s.t.Context(), method, "/api/v1"+path, &b)
	r.Header.Set(ownPageHeader, "1")
	if s.cookie != "" {
		r.AddCookie(&http.Cookie{Name: cookieName, Value: s.cookie})
	}
	for _, c := range change {
		c(r)
	}
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		s.cookie = c.Value
	}
	a := answer{Code: w.Code, Header: w.Header(), Raw: w.Body.String()}
	json.Unmarshal(w.Body.Bytes(), &a.Body)
	if m := nullList.FindString(a.Raw); m != "" {
		s.t.Errorf("%s %s: %s, programs expect an empty list", method, path, m)
	}
	return a
}

// nullList finds lists that were sent as null.
var nullList = regexp.MustCompile(`"(items|actions|commands|ranges|addresses|warnings|reasons|sources|peers|open_steps|second_factor|interface_names|fields|parts|affected_peers|service_ids|network_ids|oidc)":null`)

func (s *testServer) want(a answer, status int, code string) {
	s.t.Helper()
	if got, _ := a.Body["code"].(string); a.Code != status || got != code {
		s.t.Errorf("got %d %s, want %d %q", a.Code, a.Raw, status, code)
	}
	if code != "" && a.Body["detail"] == nil {
		s.t.Errorf("no explanation for %s", code)
	}
}

func jsonInto(s string, v any) { json.Unmarshal([]byte(s), v) }

type obj = map[string]any

func (s *testServer) codeAt(secret string, steps int) string {
	c, err := totp.GenerateCode(secret, s.now().Add(time.Duration(steps*totpPeriod)*time.Second))
	if err != nil {
		s.t.Fatal(err)
	}
	return c
}

// admin does the whole setup and returns the secret of the second factor.
func (s *testServer) admin() (secret, factor string) {
	s.t.Helper()
	s.want(s.do("POST", "/setup/admin", obj{"setup_code": setupCode, "name": "Anna", "password": goodPass}), 200, "")
	return s.addTOTP()
}

func (s *testServer) addTOTP() (secret, factor string) {
	s.t.Helper()
	a := s.do("POST", "/me/second-factors", obj{"type": "totp", "name": "phone"})
	s.want(a, 201, "")
	u, err := url.Parse(a.Body["totp_uri"].(string))
	if err != nil {
		s.t.Fatal(err)
	}
	secret, factor = u.Query().Get("secret"), a.Body["id"].(string)
	s.want(s.do("POST", "/me/second-factors/"+factor, obj{"totp_code": s.codeAt(secret, 0)}), 204, "")
	return secret, factor
}

func TestWholeWay(t *testing.T) {
	s := newTest(t)
	done := false
	s.SetupDone = func() { done = true }
	if a := s.do("GET", "/setup", nil); a.Body["finished"] != false {
		t.Error(a.Raw)
	}
	s.want(s.do("GET", "/me", nil), 401, "not_logged_in")
	a := s.do("POST", "/setup/admin", obj{"setup_code": " abcd-efgh-jkmn ", "name": " Anna ", "password": goodPass})
	if a.Body["complete"] != false || a.Body["must_enrol"] != true || !done {
		t.Fatal(a.Raw)
	}
	half := s.cookie
	s.want(s.do("GET", "/me", nil), 401, "second_factor_needed")
	secret, _ := s.addTOTP()
	if s.cookie == half {
		t.Error("the token stayed the same although the session got more rights")
	}
	me := s.do("GET", "/me", nil)
	if u := me.Body["user"].(obj); u["name"] != "Anna" || u["role"] != "admin" || u["mail"] != nil {
		t.Error(me.Raw)
	}
	s.want(s.do("POST", "/auth/second-factor", obj{"totp_code": "123456"}), 409, "already_logged_in")
	s.want(s.do("POST", "/auth/logout", nil), 204, "")
	s.want(s.do("GET", "/me", nil), 401, "not_logged_in")

	a = s.do("POST", "/auth/login", obj{"name": "ANNA", "password": goodPass})
	if a.Code != 200 || a.Body["complete"] != false || a.Body["second_factor"].([]any)[0] != "totp" {
		t.Fatal(a.Raw)
	}
	s.want(s.do("GET", "/me", nil), 401, "second_factor_needed")
	// With only the password, nobody may add another second factor.
	s.want(s.do("POST", "/me/second-factors", obj{"type": "totp", "name": "x"}), 401, "second_factor_needed")
	s.want(s.do("POST", "/auth/second-factor", obj{"totp_code": s.codeAt(secret, 0)}), 422, "code_wrong") // already used
	s.want(s.do("POST", "/auth/second-factor", obj{"totp_code": s.codeAt(secret, 5)}), 422, "code_wrong")
	s.want(s.do("POST", "/auth/second-factor", obj{"totp_code": "12"}), 422, "code_wrong")
	s.want(s.do("POST", "/auth/second-factor", obj{"totp_code": s.codeAt(secret, 1)}), 200, "")
	s.want(s.do("GET", "/me", nil), 200, "")
}

func TestSetupRefuses(t *testing.T) {
	s := newTest(t)
	in := func(code, name, pw string) obj { return obj{"setup_code": code, "name": name, "password": pw} }
	s.want(s.do("POST", "/setup/admin", in("WRON-GGGG-GGGG", "A", goodPass)), 403, "setup_code_wrong")
	s.want(s.do("POST", "/setup/admin", in("", "A", goodPass)), 403, "setup_code_wrong")
	for field, v := range map[string]obj{"name": in(setupCode, " ", goodPass), "password": in(setupCode, "A", "short")} {
		a := s.do("POST", "/setup/admin", v)
		s.want(a, 422, "invalid_input")
		if f := a.Body["fields"].([]any)[0].(obj); f["field"] != field || f["detail"] == nil {
			t.Error(a.Raw)
		}
	}
	s.want(s.do("POST", "/setup/admin", in(setupCode, strings.Repeat("x", 101), goodPass)), 422, "invalid_input")
	s.want(s.do("POST", "/setup/admin", in(setupCode, "A", strings.Repeat("x", 2000))), 422, "invalid_input")
	s.want(s.do("POST", "/setup/admin", in(setupCode, "A", goodPass)), 200, "")
	s.want(s.do("POST", "/setup/admin", in(setupCode, "B", goodPass)), 409, "already_set_up")
}

func TestLoginRefusesAndSlowsDown(t *testing.T) {
	s := newTest(t)
	s.admin()
	s.cookie = ""
	unknown := s.do("POST", "/auth/login", obj{"name": "nobody", "password": goodPass})
	s.want(unknown, 401, "login_failed")
	known := s.do("POST", "/auth/login", obj{"name": "anna", "password": "wrong"})
	s.want(known, 401, "login_failed")
	if known.Raw != unknown.Raw {
		t.Error("the answer tells which names exist")
	}
	if s.cookie != "" {
		t.Error("a session without login")
	}
	s.want(s.do("POST", "/auth/login", obj{"name": strings.Repeat("x", 2000), "password": "x"}), 401, "login_failed")
	var a answer
	for range 10 {
		if a = s.do("POST", "/auth/login", obj{"name": "anna", "password": "wrong"}); a.Code == 429 {
			break
		}
	}
	s.want(a, 429, "too_many_attempts")
	if a.Header.Get("Retry-After") == "" || a.Header.Get("Retry-After") == "0" {
		t.Error("no waiting time")
	}
	// Even the right password has to wait now.
	s.want(s.do("POST", "/auth/login", obj{"name": "anna", "password": goodPass}), 429, "too_many_attempts")
}

// Guessing codes with a known password must not reset the counter of failures.
func TestSecondFactorSlowsDown(t *testing.T) {
	s := newTest(t)
	s.admin()
	s.want(s.do("POST", "/auth/logout", nil), 204, "")
	for range 20 {
		if a := s.do("POST", "/auth/login", obj{"name": "anna", "password": goodPass}); a.Code == 429 {
			return
		}
		if a := s.do("POST", "/auth/second-factor", obj{"totp_code": "000000"}); a.Code == 429 {
			return
		}
	}
	t.Error("twenty codes could be tried")
}

func TestForeignPagesAndBadInput(t *testing.T) {
	s := newTest(t)
	noHeader := func(r *http.Request) { r.Header.Del(ownPageHeader) }
	s.want(s.do("POST", "/auth/login", obj{}, noHeader), 403, "own_page_header_missing")
	for _, bad := range []string{"", "{", `{"name":"a","password":"b","extra":1}`, `{"name":"a"}{}`, `{"name":1}`, `"` + strings.Repeat("x", 2<<20) + `"`} {
		s.want(s.do("POST", "/auth/login", bad), 400, "invalid_json")
	}
	s.want(s.do("GET", "/nothing", nil), 404, "not_found")
	s.want(s.do("DELETE", "/setup", nil), 404, "not_found")
	s.cookie = "invented"
	s.want(s.do("GET", "/me", nil), 401, "not_logged_in")
}

func TestCookieAndHeaders(t *testing.T) {
	s := newTest(t)
	a := s.do("POST", "/setup/admin", obj{"setup_code": setupCode, "name": "A", "password": goodPass})
	c := a.Header.Get("Set-Cookie")
	for _, part := range []string{"HttpOnly", "Secure", "SameSite=Lax"} {
		if !strings.Contains(c, part) {
			t.Errorf("%s is missing: %s", part, c)
		}
	}
	for _, h := range []string{"Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options"} {
		if a.Header.Get(h) == "" {
			t.Errorf("%s is missing", h)
		}
	}
	if a.Header.Get("Cache-Control") != "no-store" {
		t.Error("answers may be stored")
	}
	s.PlainHTTP = true
	if a := s.do("GET", "/setup", nil); a.Header.Get("Strict-Transport-Security") != "" {
		t.Error("asks for HTTPS although there is none")
	}
}

func TestSessionEnds(t *testing.T) {
	s := newTest(t)
	s.admin()
	s.offset = 90 * time.Minute
	s.want(s.do("GET", "/me", nil), 200, "") // counts as use
	s.offset = 3 * time.Hour
	s.want(s.do("GET", "/me", nil), 200, "")
	s.want(s.do("POST", "/me/second-factors", obj{"type": "totp", "name": "x"}), 403, "login_again_needed")
	s.offset = 6 * time.Hour
	s.want(s.do("GET", "/me", nil), 401, "not_logged_in")
	s.offset = 0
	s.want(s.do("GET", "/me", nil), 401, "not_logged_in") // really gone
}

func TestFactors(t *testing.T) {
	s := newTest(t)
	_, first := s.admin()
	s.want(s.do("DELETE", "/me/second-factors/"+first, nil), 409, "last_second_factor")
	s.want(s.do("DELETE", "/me/second-factors/none", nil), 404, "not_found")
	s.want(s.do("POST", "/me/second-factors/none", obj{"totp_code": "123456"}), 404, "not_found")
	s.want(s.do("POST", "/me/second-factors", obj{"type": "sms", "name": "x"}), 422, "invalid_input")
	s.want(s.do("POST", "/me/second-factors", obj{"type": "totp", "name": ""}), 422, "invalid_input")
	a := s.do("POST", "/me/second-factors", obj{"type": "totp", "name": "x"})
	s.want(s.do("POST", "/me/second-factors/"+a.Body["id"].(string), obj{"totp_code": "000000"}), 422, "code_wrong")
	_, second := s.addTOTP()
	s.want(s.do("DELETE", "/me/second-factors/"+first, nil), 204, "")
	if a := s.do("GET", "/me/second-factors", nil); !strings.Contains(a.Raw, second) || strings.Contains(a.Raw, first) || strings.Contains(a.Raw, "secret") {
		t.Error(a.Raw)
	}
}

func TestPreferences(t *testing.T) {
	s := newTest(t)
	s.admin()
	if a := s.do("PATCH", "/me", obj{"language": "hu", "theme": "dark"}); a.Body["language"] != "hu" || a.Body["theme"] != "dark" {
		t.Error(a.Raw)
	}
	for _, bad := range []obj{{}, {"language": "xx"}, {"theme": "pink"}} {
		s.want(s.do("PATCH", "/me", bad), 422, "invalid_input")
	}
}

func TestDatabaseGone(t *testing.T) {
	s := newTest(t)
	if a := s.do("GET", "/health", nil); a.Code != 200 {
		t.Error(a.Code)
	}
	s.admin()
	s.Store.Close()
	if a := s.do("GET", "/health", nil); a.Code != 503 {
		t.Error(a.Code)
	}
	for _, path := range []string{"/setup", "/me"} {
		a := s.do("GET", path, nil)
		s.want(a, 500, "internal_error")
		if strings.Contains(a.Raw, "sql") {
			t.Errorf("inner details in the answer: %s", a.Raw)
		}
	}
}

func TestCrash(t *testing.T) {
	s := newTest(t)
	w := httptest.NewRecorder()
	s.common(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("secret detail") })).ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 500 || strings.Contains(w.Body.String(), "secret detail") {
		t.Error(w.Code, w.Body)
	}
}

func TestAddrKey(t *testing.T) {
	if addrKey("2001:db8:1:2:3::4") != addrKey("2001:db8:1:2::9") || addrKey("2001:db8:1:3::4") == addrKey("2001:db8:1:2::9") || addrKey("1.2.3.4") != "1.2.3.4" {
		t.Error("IPv6 addresses aren't grouped by /64")
	}
}

// Every request must be described in openapi.yaml with the same access.
func TestRoutesAreDescribed(t *testing.T) {
	s := newTest(t)
	blocks := map[string]string{}
	path, method := "", ""
	paths, _, _ := strings.Cut(string(api.Spec), "\ncomponents:")
	for _, l := range strings.Split(paths, "\n") {
		switch {
		case strings.HasPrefix(l, "  /"):
			path, method = strings.TrimSuffix(strings.TrimSpace(l), ":"), ""
		case strings.HasPrefix(l, "    ") && !strings.HasPrefix(l, "     ") && path != "":
			method = strings.ToUpper(strings.TrimSuffix(strings.TrimSpace(l), ":"))
		case method != "":
			blocks[method+" "+path] += l + "\n"
		}
	}
	have := 0
	for k := range blocks {
		if m, _, _ := strings.Cut(k, " "); m != "PARAMETERS" {
			have++
		}
	}
	if have != len(s.routes()) {
		t.Errorf("%d requests are described, but there are %d", have, len(s.routes()))
	}
	for _, r := range s.routes() {
		b, ok := blocks[r.pattern]
		if !ok {
			t.Errorf("%s isn't described", r.pattern)
			continue
		}
		if strings.Contains(b, "      security: []\n") != (r.access == public) {
			t.Errorf("%s: login needed or not differs from the description", r.pattern)
		}
	}
	if a := s.do("GET", "/openapi.yaml", nil); a.Code != 200 || !strings.HasPrefix(a.Raw, "openapi: 3.2") {
		t.Error(a.Code)
	}
}

// Behind a proxy with HTTPS, the cookie must not travel without HTTPS either.
func TestCookieBehindProxy(t *testing.T) {
	for url, want := range map[string]bool{"https://vpn.example.com": true, "http://vpn.example.com": false, "": false} {
		s := newTest(t)
		s.PlainHTTP, s.PublicURL = true, url
		a := s.do("POST", "/setup/admin", obj{"setup_code": setupCode, "name": "Anna", "password": goodPass})
		if c := a.Header.Get("Set-Cookie"); strings.Contains(c, "Secure") != want || !strings.Contains(c, "HttpOnly") {
			t.Errorf("%q: %s", url, regexp.MustCompile(`=[^;]*`).ReplaceAllString(c, "=…"))
		}
	}
}
