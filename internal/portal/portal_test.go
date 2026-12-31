// SPDX-License-Identifier: MPL-2.0

package portal

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPortal(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	var got *http.Request
	var body string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got, body = r, string(b)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "7")
		w.Header().Set("Set-Cookie", "a=b")
		w.WriteHeader(429)
		io.WriteString(w, `{"x":1}`)
	})}
	go srv.Serve(l)
	h := Handler(socket, []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}, true)
	ask := func(method, path, in string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(in))
		r.Header.Set("X-Hidvedo-Request", "1")
		r.Header.Set("X-Forwarded-For", "203.0.113.5")
		r.Header.Set("Cookie", "hidvedo_session=x")
		r.Header.Set(VisitorHeader, "1.1.1.1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := ask("POST", "/api/v1/share/open?x=1", `{"token":"t"}`)
	if w.Code != 429 || w.Body.String() != `{"x":1}` || w.Header().Get("Retry-After") != "7" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("Content-Security-Policy") == "" {
		t.Error(w.Code, w.Body, w.Header())
	}
	if got.URL.String() != "/api/v1/share/open" || body != `{"token":"t"}` || got.Header.Get("Cookie") != "" || got.Header.Get("X-Hidvedo-Request") != "1" {
		t.Error(got.URL, body, got.Header)
	}
	if v := got.Header.Values(VisitorHeader); len(v) != 1 || v[0] != "203.0.113.5" {
		t.Error("the visitor could choose the address:", v)
	}
	got = nil
	for _, c := range []struct {
		method, path string
		code         int
	}{{"GET", "/", 404}, {"GET", "/api/v1/peers", 404}, {"POST", "/api/v1/auth/login", 404}, {"GET", "/api/v1/share/open", 405}, {"POST", "/api/v1/share/other", 404}, {"POST", "/share", 405}, {"GET", "/share/.gitkeep", 404}, {"GET", "/share/../../x", 0}} {
		if w := ask(c.method, c.path, ""); c.code != 0 && w.Code != c.code {
			t.Error(c.method, c.path, w.Code)
		}
	}
	if w := ask("POST", "/api/v1/share/open", strings.Repeat("x", 5000)); w.Code != 413 {
		t.Error(w.Code)
	}
	if got != nil {
		t.Error("something was passed on:", got.URL)
	}
	if w := ask("GET", "/share", ""); w.Code == 200 && !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Error("policy of the page")
	}
	srv.Close()
	if w := ask("POST", "/api/v1/share/info", "{}"); w.Code != 503 || !strings.Contains(w.Body.String(), "offline") {
		t.Error(w.Code, w.Body)
	}
}

// Visitors who send slowly must not keep others out.
func TestSlowVisitors(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	inner := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "{}") }))
	inner.Listener.Close()
	inner.Listener = l
	inner.Start()
	defer inner.Close()
	outer := httptest.NewServer(Handler(socket, nil, true))
	defer outer.CloseClientConnections()
	for range atOnce + 1 {
		c, err := net.Dial("tcp", outer.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		io.WriteString(c, "POST /api/v1/share/info HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n{")
	}
	time.Sleep(100 * time.Millisecond)
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Post(outer.URL+"/api/v1/share/info", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Error(resp.Status)
	}
}
