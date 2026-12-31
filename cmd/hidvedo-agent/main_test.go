// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hidvedo/internal/agent"
	"hidvedo/internal/wgconf"
	"hidvedo/internal/wgstate"
)

func confDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "none0.conf"), []byte("[Interface]\nListenPort = 5\n[Peer]\n# phone\nAllowedIPs = 10.0.0.2/32\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestRunShow(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // no wg: the running state is unknown
	dir := confDir(t)
	var out bytes.Buffer
	if err := run([]string{"show", "-interfaces", "none0", "-dir", dir}, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"none0: down or unknown", "phone", "10.0.0.2/32", "unknown", "can't be read"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("%q is missing in:\n%s", want, out.String())
		}
	}
	out.Reset()
	t.Setenv("HIDVEDO_AGENT_INTERFACES", "none0")
	if err := run([]string{"show", "-json", "-dir", dir}, &out); err != nil {
		t.Fatal(err)
	}
	var list []agent.Report
	if err := json.Unmarshal(out.Bytes(), &list); err != nil || len(list) != 1 || list[0].File.ListenPort != 5 {
		t.Errorf("%v %+v", err, list)
	}
}

func TestRunRefuses(t *testing.T) {
	t.Setenv("LISTEN_PID", "")
	t.Setenv("HIDVEDO_AGENT_INTERFACES", "")
	for name, args := range map[string][]string{
		"no interface":        {"show"},
		"bad interface":       {"show", "-interfaces", "../x"},
		"unknown argument":    {"show", "-interfaces", "wg0", "extra"},
		"unknown setting":     {"-nonsense"},
		"json without show":   {"-json", "-interfaces", "wg0"},
		"no socket to listen": {"-interfaces", "wg0"},
	} {
		if err := run(args, io.Discard); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := run([]string{"show", "-h"}, io.Discard); err != nil {
		t.Errorf("help: %v", err)
	}
}

func TestLocalListener(t *testing.T) {
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	f, _ := tcp.(*net.TCPListener).File()
	if _, err := localListener(f); err == nil {
		t.Error("a network port was accepted")
	}
	r, w, _ := os.Pipe()
	defer w.Close()
	if _, err := localListener(r); err == nil {
		t.Error("something that isn't a socket was accepted")
	}
}

func TestServe(t *testing.T) {
	dir := confDir(t)
	unix, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	f, _ := unix.(*net.UnixListener).File()
	l, err := localListener(f)
	if err != nil {
		t.Fatal(err)
	}
	state, err := net.ListenPacket("unixgram", filepath.Join(dir, "notify"))
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	t.Setenv("NOTIFY_SOCKET", filepath.Join(dir, "notify"))
	told := func() string {
		b := make([]byte, 100)
		state.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, _, err := state.ReadFrom(b)
		if err != nil {
			t.Fatal(err)
		}
		return string(b[:n])
	}
	a, err := agent.New("none0", dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, a, l) }()
	if got := told(); got != "READY=1" {
		t.Error(got)
	}
	c := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(context.Context, string, string) (net.Conn, error) {
		return net.Dial("unix", filepath.Join(dir, "s"))
	}}}
	resp, err := c.Get("http://agent/v1/interfaces/none0")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Error(resp.Status)
	}
	stop()
	if got := told(); got != "STOPPING=1" {
		t.Error(got)
	}
	if err := <-done; err != nil {
		t.Error(err)
	}
}

func TestPrintReport(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	then := now.Add(-time.Minute)
	r := &agent.Report{
		Name: "wg0",
		File: &wgconf.File{Peers: []wgconf.Peer{
			{Name: "phone\x1b[31m", PublicKey: "AAAAAAAAAAAA", AllowedIPs: []string{"10.0.0.2/32"}},
			{PublicKey: "BBBB"},
		}},
		Running: &wgstate.Interface{ListenPort: 7, Peers: []wgstate.Peer{
			{PublicKey: "AAAAAAAAAAAA", LastHandshake: &then}, {PublicKey: "CCCC"},
		}},
		Differences: []wgconf.Notice{{Code: "peer_not_running", Params: map[string]string{"name": "", "public_key": "BBBB"}}},
	}
	var out bytes.Buffer
	printReport(&out, r, now)
	for _, want := range []string{"running, port 7", "just now", "AAAAAAAA…", "(no name)", "not running", "(not in the file)", "never", "BBBB: in the file, but not running"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("%q is missing in:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "\x1b") {
		t.Error("a comment can change the terminal")
	}
}

func TestAgo(t *testing.T) {
	now := time.Now()
	for d, want := range map[time.Duration]string{
		time.Second: "just now", 5 * time.Minute: "5 minutes ago", 3 * time.Hour: "3 hours ago", 72 * time.Hour: "3 days ago",
	} {
		then := now.Add(-d)
		if got := ago(&then, now); got != want {
			t.Errorf("%v: %s", d, got)
		}
	}
}

func TestTextUnknownCode(t *testing.T) {
	if got := agent.Text(wgconf.Notice{Code: "new_code"}); got != "new_code" {
		t.Error(got)
	}
}

func TestCreateSettings(t *testing.T) {
	t.Setenv("HIDVEDO_AGENT_INTERFACES", "")
	t.Setenv("HIDVEDO_AGENT_STATE_DIR", t.TempDir())
	t.Setenv("HIDVEDO_AGENT_CREATE", "wg-test")
	if err := run([]string{"show"}, io.Discard); err == nil {
		t.Error("works without the permission")
	}
	t.Setenv("HIDVEDO_AGENT_ALLOW_CREATE", "yes")
	if err := run([]string{"show", "-dir", t.TempDir()}, io.Discard); err != nil {
		t.Error("an agent that may only create doesn't start:", err)
	}
	t.Setenv("HIDVEDO_AGENT_CREATE", "../x")
	if err := run([]string{"show"}, io.Discard); err == nil {
		t.Error("a bad name is accepted")
	}
}
