// SPDX-License-Identifier: MPL-2.0

// hidvedo-portal is the guest portal: it only serves one-time links. systemd opens
// its port, and it asks the server through a local socket.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"crypto/tls"

	"hidvedo/internal/portal"
	"hidvedo/internal/sdnotify"
	"hidvedo/internal/tlscert"
	"hidvedo/internal/visitor"
)

func main() {
	if err := run(os.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, "hidvedo-portal:", err)
		os.Exit(1)
	}
}

func run(env func(string) string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	l, err := listener(env, 3) // systemd's first one
	if err != nil {
		return err
	}
	return serve(ctx, env, l)
}

// serve answers visitors until ctx ends.
func serve(ctx context.Context, env func(string) string, l net.Listener) error {
	defer l.Close()
	socket, dir := env("HIDVEDO_PORTAL_SOCKET"), env("HIDVEDO_PORTAL_TLS_DIR")
	if socket == "" || dir == "" {
		return errors.New("HIDVEDO_PORTAL_SOCKET and HIDVEDO_PORTAL_TLS_DIR are needed")
	}
	proxies, err := visitor.Proxies(env("HIDVEDO_PORTAL_TRUSTED_PROXIES"))
	if err != nil {
		return fmt.Errorf("HIDVEDO_PORTAL_TRUSTED_PROXIES: %w", err)
	}
	// Profiles go through here, so there is no way without encryption.
	src, err := tlscert.Files(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: portal.Handler(socket, proxies, true), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 8 << 10,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: src.Get, NextProtos: []string{"h2", "http/1.1"}}}
	failed := make(chan error, 1)
	go func() { failed <- srv.ServeTLS(l, "", "") }()
	slog.Info("ready")
	sdnotify.Send("READY=1")
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	sdnotify.Send("STOPPING=1")
	end, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return srv.Shutdown(end)
}

// listener takes over the port from systemd. The portal can't open one itself.
func listener(env func(string) string, fd int) (net.Listener, error) {
	if n := env("LISTEN_PID"); n != "" && n != strconv.Itoa(os.Getpid()) || env("LISTEN_FDS") != "1" {
		return nil, errors.New("no port from systemd: start hidvedo-portal.socket")
	}
	syscall.CloseOnExec(fd)
	f := os.NewFile(uintptr(fd), "port")
	defer f.Close()
	return net.FileListener(f)
}
