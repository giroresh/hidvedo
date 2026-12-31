// SPDX-License-Identifier: MPL-2.0

package agentlink

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"hidvedo/internal/agentapi"
)

type side struct {
	t       *testing.T
	id      Identity
	hub     *Hub
	addr    string
	mu      sync.Mutex
	secret  string            // the open code
	hosts   map[string]string // key of the agent → host
	arrived chan string
	broken  bool
	cancel  func()
}

func newSide(t *testing.T) *side {
	t.Helper()
	id, err := NewIdentity(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	s := &side{t: t, id: id, hosts: map[string]string{}, arrived: make(chan string, 9)}
	s.hub = NewHub(id, func(_ context.Context, v Visitor) (string, string, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.broken {
			return "", "", errors.New("no database")
		}
		if v.Secret != "" {
			if v.Secret != s.secret {
				return "", "", CodeInvalid
			}
			s.secret, s.hosts = "", map[string]string{v.Key: "h1"}
		}
		if s.hosts[v.Key] == "" {
			return "", "", Unknown
		}
		return s.hosts[v.Key], "Vienna", nil
	}, func(h string) { s.arrived <- h })
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.addr = l.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	done := make(chan error, 1)
	go func() { done <- s.hub.Serve(ctx, l) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return s
}

func (s *side) code() string {
	code, secret := NewCode(s.id)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.secret = secret
	return code
}

func (s *side) join() Membership {
	s.t.Helper()
	m, name, err := Join(context.Background(), s.addr, s.code())
	if err != nil || name != "Vienna" || m.ServerKey != s.id.Key() {
		s.t.Fatal(m.ServerKey, name, err)
	}
	return m
}

func (s *side) wait() {
	s.t.Helper()
	select {
	case h := <-s.arrived:
		if h != "h1" {
			s.t.Fatal(h)
		}
	case <-time.After(5 * time.Second):
		s.t.Fatal("no agent arrived")
	}
}

// local is an agent behind a socket, as on the other computer.
func local(t *testing.T) (socket string, asked *[]string) {
	t.Helper()
	socket = filepath.Join(t.TempDir(), "a.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	asked = &[]string{}
	var mu sync.Mutex
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		*asked = append(*asked, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		switch {
		case r.URL.Path == "/v1/interfaces":
			io.WriteString(w, `{"interfaces":[{"name":"wg0"}],"creatable":["wg7"]}`)
		case strings.HasSuffix(r.URL.Path, "/private-key"):
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `{"code":"key_copy_not_permitted"}`)
		default:
			io.WriteString(w, `{"public_key":"K"}`)
		}
	})}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return socket, asked
}

func (s *side) stay(m Membership, socket string) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); Stay(ctx, m, Proxy(socket)) }()
	stop = sync.OnceFunc(func() { cancel(); <-done })
	s.t.Cleanup(stop)
	return stop
}

func TestConnection(t *testing.T) {
	s := newSide(t)
	m := s.join()
	socket, asked := local(t)
	stop := s.stay(m, socket)
	s.wait()
	a := s.hub.Agent("h1")
	if a == nil || s.hub.Agent("h2") != nil {
		t.Fatal("wrong agents")
	}
	ctx := context.Background()
	st, err := a.State(ctx)
	if err != nil || len(st.Interfaces) != 1 || st.Interfaces[0].Name != "wg0" || st.Creatable[0] != "wg7" {
		t.Fatal(st, err)
	}
	// Several at the same time share the connection.
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := a.State(ctx); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	var no agentapi.Refused
	if _, err := a.PrivateKey(ctx, "wg0"); !errors.As(err, &no) || no.Code != "key_copy_not_permitted" {
		t.Error("a refusal of the agent must arrive:", err)
	}
	if _, err := a.Messages(ctx, "wg0", time.Unix(5, 0)); err != nil || (*asked)[len(*asked)-1] != "GET /v1/interfaces/wg0/search?since=5" {
		t.Error(*asked, err)
	}
	// After an interruption it comes back by itself.
	s.hub.Drop("h1")
	if s.hub.Agent("h1") != nil {
		t.Error("still there")
	}
	if _, err := a.State(ctx); !errors.Is(err, agentapi.ErrOffline) {
		t.Error("the old connection still works:", err)
	}
	s.wait()
	if _, err := s.hub.Agent("h1").State(ctx); err != nil {
		t.Error(err)
	}
	stop()
	for n := 0; s.hub.Agent("h1") != nil; n++ {
		if n > 300 {
			t.Fatal("the agent stopped, but nobody noticed")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestNewerConnectionWins(t *testing.T) {
	s := newSide(t)
	m := s.join()
	socket, _ := local(t)
	s.stay(m, socket)
	s.wait()
	if _, err := s.hub.Agent("h1").State(context.Background()); err != nil {
		t.Fatal(err)
	}
	c, _, _, err := dial(context.Background(), m, "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s.wait()
	s.mu.Lock()
	s.hosts = map[string]string{} // removed in the page
	s.mu.Unlock()
	if _, _, _, err := dial(context.Background(), m, ""); err != Unknown {
		t.Error("a removed agent got in:", err)
	}
}

// Joining again replaces the agent, also if the old one is still connected.
func TestJoiningEndsTheOldConnection(t *testing.T) {
	s := newSide(t)
	c, _, _, err := dial(context.Background(), s.join(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s.wait()
	s.join()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.Copy(io.Discard, c); err != nil && strings.Contains(err.Error(), "timeout") {
		t.Error("the old agent is still connected")
	}
	if s.hub.Agent("h1") != nil {
		t.Error("joining isn't staying")
	}
}

func TestNoAgentBehindTheProxy(t *testing.T) {
	s := newSide(t)
	s.stay(s.join(), filepath.Join(t.TempDir(), "none"))
	s.wait()
	if _, err := s.hub.Agent("h1").State(context.Background()); !errors.Is(err, agentapi.ErrOffline) {
		t.Error(err)
	}
	if s.hub.Agent("h1") == nil {
		t.Error("the connection itself is fine and must stay")
	}
}

func TestJoinRefused(t *testing.T) {
	s := newSide(t)
	ctx := context.Background()
	code := s.code()
	if _, _, err := Join(ctx, s.addr, code); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Join(ctx, s.addr, code); err != CodeInvalid {
		t.Error("a code worked twice:", err)
	}
	if _, _, err := Join(ctx, s.addr, "abc"); err == nil || !strings.Contains(err.Error(), "whole code") {
		t.Error(err)
	}
	for _, a := range []string{"", "vpn.example.com", "vpn.example.com:0", "vpn.example.com:x", ":8734", "https://vpn.example.com:8734", "a b:1"} {
		if _, _, err := Join(ctx, a, code); err == nil || ValidAddress(a) {
			t.Error("accepted:", a)
		}
	}
	if !ValidAddress("[2001:db8::1]:8734") || !ValidAddress("vpn.example.com:8734") {
		t.Error("good addresses were refused")
	}
	// Somebody in between has another key, and must not get the secret.
	other, _ := NewIdentity([]byte(strings.Repeat("x", 32)))
	foreign, _ := NewCode(other)
	if _, _, err := Join(ctx, s.addr, foreign); !errors.Is(err, ErrWrongServer) {
		t.Error(err)
	}
	s.mu.Lock()
	s.broken = true
	s.mu.Unlock()
	if _, _, err := Join(ctx, s.addr, s.codeUnlocked()); err == nil || errors.Is(err, CodeInvalid) {
		t.Error(err)
	}
	s.cancel()
	if _, _, err := Join(ctx, s.addr, code); err == nil {
		t.Error("joined with nobody")
	}
}

func (s *side) codeUnlocked() string { c, _ := NewCode(s.id); return c }

// Another TLS server, for example a web page behind a proxy.
func TestOtherServer(t *testing.T) {
	id, _ := NewIdentity(make([]byte, 32))
	cfg := id.config()
	cfg.NextProtos = []string{"h2"}
	l, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()
	code, _ := NewCode(id)
	if _, _, err := Join(context.Background(), l.Addr().String(), code); !errors.Is(err, ErrWrongServer) {
		t.Error(err)
	}
}

// Whoever has no certificate, sends nonsense or says nothing gets nothing.
func TestStrangers(t *testing.T) {
	s := newSide(t)
	try := func(certs []tls.Certificate, proto, first string) error {
		c, err := tls.Dial("tcp", s.addr, &tls.Config{InsecureSkipVerify: true, Certificates: certs, NextProtos: []string{proto}})
		if err != nil {
			return err
		}
		defer c.Close()
		io.WriteString(c, first)
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		b, err := io.ReadAll(c)
		if err == nil && len(b) > 0 {
			return errors.New(string(b))
		}
		return err
	}
	me, _ := NewIdentity([]byte(strings.Repeat("m", 32)))
	if err := try(nil, protocol, "{}\n"); err == nil {
		t.Error("no certificate was needed")
	}
	certs := []tls.Certificate{me.cert}
	if err := try(certs, "h2", "{}\n"); err == nil {
		t.Error("another protocol was accepted")
	}
	for _, x := range []string{"no json\n", strings.Repeat("x", 5000)} {
		if err := try(certs, protocol, x); err != nil && strings.Contains(err.Error(), "{") {
			t.Error(err)
		}
	}
	if err := try(certs, protocol, "{}\n"); err == nil || !strings.Contains(err.Error(), `{"refused":"unknown"}`) {
		t.Error(err)
	}
	// Many that say nothing don't use up everything.
	for range maxPerAddr {
		c, err := net.Dial("tcp", s.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	time.Sleep(50 * time.Millisecond)
	c, err := net.Dial("tcp", s.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) && (err == nil || strings.Contains(err.Error(), "timeout")) {
		t.Error("too many from one address:", err)
	}
	s.hub.mu.Lock()
	for a := range s.hub.waiting {
		s.hub.waiting[a] = 0
	}
	s.hub.total = maxWaiting
	s.hub.mu.Unlock()
	if s.hub.enter("192.0.2.1") {
		t.Error("too many altogether")
	}
}

func TestRefusalsDontFillTheLog(t *testing.T) {
	h := NewHub(Identity{}, nil, nil)
	if !h.worthNoting() || h.worthNoting() {
		t.Error("only the first one belongs into the log")
	}
}

func TestSave(t *testing.T) {
	file := filepath.Join(t.TempDir(), "link.json")
	if _, err := Load(file); err == nil || !strings.Contains(err.Error(), "didn't join yet") {
		t.Error(err)
	}
	id, _ := NewIdentity(make([]byte, 32))
	m := Membership{Address: "vpn.example.com:8734", ServerKey: id.Key(), Seed: make([]byte, 32)}
	if err := m.Save(file); err != nil {
		t.Fatal(err)
	}
	f, err := os.Stat(file)
	if err != nil || f.Mode().Perm() != 0o600 {
		t.Error("the own key must be readable only for its owner:", f.Mode(), err)
	}
	if n, err := Load(file); err != nil || n.Address != m.Address || n.ServerKey != m.ServerKey {
		t.Error(n.Address, err)
	}
	if err := m.Save(filepath.Join(file, "x")); err == nil {
		t.Error("saved nowhere")
	}
	os.WriteFile(file, []byte("{}"), 0o600)
	if _, err := Load(file); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Error(err)
	}
	if _, err := NewIdentity(nil); err == nil {
		t.Error("a key without a seed")
	}
	for _, r := range []Refused{Unknown, CodeInvalid, "other"} {
		if r.Error() == "" {
			t.Error(r)
		}
	}
}
