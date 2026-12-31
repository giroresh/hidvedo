// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hidvedo/internal/agentlink"
)

func TestJoinAndLink(t *testing.T) {
	id, err := agentlink.NewIdentity(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	code, secret := agentlink.NewCode(id)
	member := ""
	arrived := make(chan string, 5)
	hub := agentlink.NewHub(id, func(_ context.Context, v agentlink.Visitor) (string, string, error) {
		switch {
		case v.Secret == secret && member == "":
			member = v.Key
		case v.Secret != "":
			return "", "", agentlink.CodeInvalid
		case v.Key != member:
			return "", "", agentlink.Unknown
		}
		return "h", "Vienna\x1b[31m", nil
	}, func(h string) { arrived <- h })
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go hub.Serve(ctx, l)

	dir := t.TempDir()
	args := []string{"-dir", dir, l.Addr().String()}
	var out bytes.Buffer
	if err := link(ctx, []string{"-dir", dir}); err == nil || !strings.Contains(err.Error(), "didn't join") {
		t.Error(err)
	}
	if err := join(ctx, args, strings.NewReader(code+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Vienna") || strings.Contains(out.String(), "\x1b") || strings.Contains(out.String(), code) {
		t.Errorf("%q", out.String())
	}
	if err := join(ctx, args, strings.NewReader(code), &out); err != agentlink.CodeInvalid {
		t.Error(err)
	}

	socket := filepath.Join(dir, "a.sock")
	al, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{"creatable":["wg3"]}`) })}
	go srv.Serve(al)
	defer srv.Close()
	done := make(chan error, 1)
	go func() { done <- link(ctx, []string{"-dir", dir, "-socket", socket}) }()
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("no connection")
	}
	if s, err := hub.Agent("h").State(ctx); err != nil || s.Creatable[0] != "wg3" {
		t.Error(s, err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
}

func TestJoinRefuses(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f")
	os.WriteFile(file, nil, 0o600)
	for name, args := range map[string][]string{"no address": {}, "two": {"a:1", "b:2"}, "no port": {"vpn.example.com"}, "no folder": {"-dir", "/none", "a:1"}, "a file": {"-dir", file, "a:1"}, "flag": {"-x"}} {
		if err := join(t.Context(), args, strings.NewReader("x\n"), io.Discard); err == nil {
			t.Error("accepted:", name)
		}
	}
	if err := join(t.Context(), []string{"-dir", t.TempDir(), "127.0.0.1:1"}, strings.NewReader("x\n"), io.Discard); err == nil || !strings.Contains(err.Error(), "whole code") {
		t.Error(err)
	}
	if link(t.Context(), []string{"x"}) == nil || link(t.Context(), []string{"-x"}) == nil {
		t.Error("nonsense was accepted")
	}
	if join(t.Context(), []string{"-h"}, nil, io.Discard) != nil || link(t.Context(), []string{"-h"}) != nil {
		t.Error("help is no mistake")
	}
}
