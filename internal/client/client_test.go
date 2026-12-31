// SPDX-License-Identifier: MPL-2.0

package client

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hidvedo/internal/tlscert"
)

func TestAddress(t *testing.T) {
	for in, want := range map[string]string{
		"vpn.example.com": "https://vpn.example.com", "https://vpn.example.com:8733/#/device": "https://vpn.example.com:8733",
		"http://localhost:8733/": "http://localhost:8733", "http://[::1]:1": "http://[::1]:1", "http://127.0.0.1": "http://127.0.0.1",
		"http://vpn.example.com": "", "http://localhost.example.com": "", "ftp://x": "", "https://": "", "https://a:b@x": "", "https://x/?a=b": "", "https://x:y:z": "",
	} {
		c, err := New(in, "")
		if want == "" {
			if err == nil {
				t.Errorf("%s is accepted", in)
			}
		} else if err != nil || c.Address() != want {
			t.Errorf("%s: %v", in, err)
		}
	}
}

func server(t *testing.T, h http.HandlerFunc) *Client {
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	c, err := New(s.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCertificate(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "{}") }))
	defer s.Close()
	s.Config.ErrorLog = nil
	ctx, print := t.Context(), tlscert.Fingerprint(s.Certificate())
	c, _ := New(s.URL, "old")
	err := c.Do(ctx, "GET", "/x", nil, nil)
	u, ok := errors.AsType[*UnknownCertificate](err)
	if !ok || u.Fingerprint != print || u.Known != "old" || !strings.Contains(u.Error(), print) {
		t.Fatalf("%v", err)
	}
	c.Trust(print)
	if err := c.Do(ctx, "GET", "/x", nil, nil); err != nil {
		t.Error("the compared certificate:", err)
	}
	// One that the system trusts needs no question, but only with the right name.
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	c, _ = New(s.URL, "")
	c.roots = pool
	if err := c.Do(ctx, "GET", "/x", nil, nil); err != nil {
		t.Error("trusted by the system:", err)
	}
	c, _ = New(strings.Replace(s.URL, "127.0.0.1", "localhost", 1), "")
	c.roots = pool
	if _, ok := errors.AsType[*UnknownCertificate](c.Do(ctx, "GET", "/x", nil, nil)); !ok {
		t.Error("a certificate for another name is accepted")
	}
}

func TestRequests(t *testing.T) {
	ctx := t.Context()
	c := server(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Hidvedo-Request") != "1" {
			t.Error("header is missing")
		}
		switch strings.TrimPrefix(r.URL.Path, "/api/v1") {
		case "/login":
			http.SetCookie(w, &http.Cookie{Name: "s", Value: "1", Path: "/"})
		case "/me":
			k, _ := r.Cookie("s")
			fmt.Fprintf(w, `{"name":"%v\u001b[2J\u202e\u009b\nx","id":"%s"}`, k != nil, r.Header.Get("Authorization"))
		case "/echo":
			if r.Header.Get("Content-Type") != "application/json" {
				t.Error("no type")
			}
			var x any
			json.NewDecoder(r.Body).Decode(&x)
			json.NewEncoder(w).Encode(map[string]any{"items": []any{x}})
		case "/bad":
			w.WriteHeader(422)
			fmt.Fprint(w, `{"code":"invalid_input","fields":[{"field":"name","code":"required"}],"params":{"n":1}}`)
		case "/proxy":
			w.WriteHeader(502)
			fmt.Fprint(w, "<html>")
		case "/html":
			fmt.Fprint(w, "<html>")
		case "/away":
			http.Redirect(w, r, "/api/v1/me", http.StatusFound)
		case "/huge":
			w.Write(make([]byte, maxAnswer+1))
		case "/text":
			fmt.Fprint(w, "a\r\n\x1b]0;x\x07b\n")
		case "/list":
			if r.URL.Query().Get("cursor") == "" {
				fmt.Fprint(w, `{"items":[1,2],"next_cursor":"a&b"}`)
			} else {
				fmt.Fprintf(w, `{"items":[3],"next_cursor":null}`)
			}
		}
	})
	me := func() User {
		u, err := Get[User](ctx, c, "/me")
		if err != nil {
			t.Error(err)
		}
		return u
	}
	c.Do(ctx, "POST", "/login", nil, nil)
	if u := me(); u.Name != "true[2J\nx" || u.ID != "" {
		t.Errorf("%q", u)
	}
	c.Forget()
	c.UseToken("hv_x")
	if u := me(); u.Name != "false[2J\nx" || u.ID != "Bearer hv_x" || !c.ByToken() {
		t.Errorf("%q", u)
	}
	var out struct{ Items []User }
	if err := c.Do(ctx, "POST", "/echo", User{Name: "É"}, &out); err != nil || out.Items[0].Name != "É" {
		t.Error(err, out)
	}
	err := c.Do(ctx, "GET", "/bad", nil, nil)
	if e, ok := err.(*Error); !ok || Code(err) != "invalid_input" || e.Status != 422 || e.Fields[0].Field != "name" || err.Error() != "invalid_input" {
		t.Errorf("%#v", err)
	}
	for _, p := range []string{"/proxy", "/html", "/away", "/huge"} {
		if err := c.Do(ctx, "GET", p, nil, &out); Code(err) != "offline" || !strings.HasPrefix(err.Error(), "offline: ") {
			t.Error(p, err)
		}
	}
	if s, err := c.Text(ctx, "/text"); s != "a\n]0;xb\n" || err != nil {
		t.Errorf("%q %v", s, err)
	}
	if n, err := All[int](ctx, c, "/list"); err != nil || len(n) != 3 {
		t.Error(n, err)
	}
	if _, err := All[int](ctx, c, "/bad"); err == nil {
		t.Error("no error")
	}
	if c.Do(ctx, "GET", "/x", func() {}, nil) == nil || c.Do(ctx, "bad method", "/x", nil, nil) == nil || Code(errors.New("x")) != "" {
		t.Error("wrong use isn't noticed")
	}
	stopped, stop := context.WithCancel(ctx)
	stop()
	if err := c.Do(stopped, "GET", "/me", nil, nil); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}

func TestKnown(t *testing.T) {
	file := filepath.Join(t.TempDir(), "a", "servers.json")
	k, err := LoadKnown(file)
	if err != nil || k.Last != "" {
		t.Fatal(err)
	}
	k.Last, k.Certificates["x:1"] = "https://x:1", "AA"
	if err := k.Save(file); err != nil {
		t.Fatal(err)
	}
	if i, _ := os.Stat(file); i.Mode().Perm() != 0o600 {
		t.Error(i.Mode())
	}
	if k, err = LoadKnown(file); err != nil || k.Certificates["x:1"] != "AA" || k.Last != "https://x:1" {
		t.Error(k, err)
	}
	os.WriteFile(file, []byte("{"), 0o600)
	if _, err := LoadKnown(file); err == nil {
		t.Error("a broken file is accepted")
	}
	if k.Save(filepath.Join(file, "x")) == nil {
		t.Error("a file as folder")
	}
}
