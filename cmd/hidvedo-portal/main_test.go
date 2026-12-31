// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"hidvedo/internal/tlscert"
)

func TestServe(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := tlscert.Generated(dir, []string{"localhost"}); err != nil {
		t.Fatal(err)
	}
	for from, to := range map[string]string{"page.crt": "tls.crt", "page.key": "tls.key"} {
		if err := os.Rename(filepath.Join(dir, from), filepath.Join(dir, to)); err != nil {
			t.Fatal(err)
		}
	}
	env := map[string]string{"HIDVEDO_PORTAL_SOCKET": filepath.Join(dir, "s"), "HIDVEDO_PORTAL_TLS_DIR": dir}
	get := func(k string) string { return env[k] }
	listen := func() net.Listener {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	l := listen()
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, get, l) }()
	c := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := c.Post("https://"+l.Addr().String()+"/api/v1/share/info", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 503 || resp.Header.Get("Strict-Transport-Security") == "" {
		t.Error(resp.Status)
	}
	c.CloseIdleConnections()
	stop()
	if err := <-done; err != nil {
		t.Error(err)
	}
	for k, v := range map[string]string{"HIDVEDO_PORTAL_SOCKET": "", "HIDVEDO_PORTAL_TLS_DIR": dir + "/none", "HIDVEDO_PORTAL_TRUSTED_PROXIES": "x"} {
		old := env[k]
		env[k] = v
		if serve(t.Context(), get, listen()) == nil {
			t.Error(k, "wasn't checked")
		}
		env[k] = old
	}
	if run(get) == nil {
		t.Error("started without a port from systemd")
	}
}

func TestListener(t *testing.T) {
	first, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	f, err := first.(*net.TCPListener).File()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fd, err := syscall.Dup(int(f.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"LISTEN_FDS": "1", "LISTEN_PID": "1"}
	get := func(k string) string { return env[k] }
	if _, err := listener(get, fd); err == nil {
		t.Error("took a port meant for another program")
	}
	env["LISTEN_PID"] = strconv.Itoa(os.Getpid())
	l, err := listener(get, fd)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if l.Addr().String() != first.Addr().String() {
		t.Error(l.Addr())
	}
}
