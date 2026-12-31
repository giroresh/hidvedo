// SPDX-License-Identifier: MPL-2.0

// Package portal is the guest portal: a page for one-time links, and nothing else.
// It has no secrets, no database and no network of its own.
package portal

import (
	"bytes"
	"context"
	"embed"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"time"

	"hidvedo/internal/page"
	"hidvedo/internal/visitor"
)

//go:embed all:page
var built embed.FS

// VisitorHeader tells the server who is asking.
const VisitorHeader = "X-Hidvedo-Visitor"

// Page serves the page for one-time links under /share.
func Page() http.Handler {
	d, _ := fs.Sub(built, "page") // the name is valid
	return http.StripPrefix("/share", page.Handler(d, "share.html", nil))
}

const (
	largestRequest = 4 << 10
	largestAnswer  = 256 << 10
	atOnce         = 32 // more visitors have to wait
)

// Handler answers visitors. What has to be decided is passed on through the socket.
func Handler(socket string, proxies []netip.Prefix, secure bool) http.Handler {
	client := &http.Client{Timeout: 50 * time.Second, Transport: &http.Transport{MaxIdleConns: 4, IdleConnTimeout: 30 * time.Second,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			return d.DialContext(ctx, "unix", socket)
		}}}
	busy := make(chan struct{}, atOnce)
	pass := func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, largestRequest))
		if err != nil {
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
			return
		}
		// Only now: whoever sends slowly must not take a place from others.
		select {
		case busy <- struct{}{}:
			defer func() { <-busy }()
		case <-r.Context().Done():
			return
		}
		// Built anew: nothing the visitor sends gets through except this.
		out, err := http.NewRequestWithContext(r.Context(), http.MethodPost, "http://server"+r.URL.Path, bytes.NewReader(body))
		if err != nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		out.Header.Set("X-Hidvedo-Request", r.Header.Get("X-Hidvedo-Request"))
		out.Header.Set(VisitorHeader, visitor.Addr(r, proxies))
		resp, err := client.Do(out)
		var answer []byte
		if err == nil {
			defer resp.Body.Close()
			answer, err = io.ReadAll(io.LimitReader(resp.Body, largestAnswer))
		}
		if err != nil {
			if r.Context().Err() == nil {
				slog.Error("the server doesn't answer", "error", err)
			}
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusServiceUnavailable)
			io.WriteString(w, `{"type":"about:blank","title":"Service Unavailable","status":503,"code":"offline"}`)
			return
		}
		for _, h := range []string{"Content-Type", "Retry-After"} {
			if v := resp.Header.Get(h); v != "" {
				w.Header().Set(h, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		w.Write(answer)
	}
	mux := http.NewServeMux()
	for _, p := range []string{"info", "open", "connection"} {
		mux.HandleFunc("POST /api/v1/share/"+p, pass)
	}
	mux.Handle("GET /share", Page())
	mux.Handle("GET /share/", Page())
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Robots-Tag", "noindex")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("Cache-Control", "no-store")
		if secure {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		mux.ServeHTTP(w, r)
	})
}
