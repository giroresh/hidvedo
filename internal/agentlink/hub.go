// SPDX-License-Identifier: MPL-2.0

package agentlink

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"hidvedo/internal/agentapi"
)

const (
	maxWaiting = 64 // connections that didn't say yet who they are
	maxPerAddr = 4  // of them from one address, or from one network with IPv6
)

// Visitor is an agent that proved to have its key.
type Visitor struct {
	Key    string // of the agent
	Secret string // of the code, if it wants to join
	Addr   string
}

// Hub is the side of HídVédő. It keeps the connections of all agents.
type Hub struct {
	identity Identity
	// admit says which host this is. A Refused is told to the agent, other errors aren't.
	admit func(context.Context, Visitor) (host, name string, err error)
	// arrived is called after each new connection.
	arrived func(host string)

	mu      sync.Mutex
	links   map[string]*link
	waiting map[string]int
	total   int
	noted   time.Time // when a refusal was written into the log last
}

type link struct {
	conn   net.Conn
	client *agentapi.Client
}

// NewHub makes a hub.
func NewHub(i Identity, admit func(context.Context, Visitor) (host, name string, err error), arrived func(host string)) *Hub {
	return &Hub{identity: i, admit: admit, arrived: arrived, links: map[string]*link{}, waiting: map[string]int{}}
}

// Agent returns the agent of a host, or nil if it isn't connected.
func (h *Hub) Agent(host string) *agentapi.Client {
	h.mu.Lock()
	defer h.mu.Unlock()
	if l := h.links[host]; l != nil {
		return l.client
	}
	return nil
}

// Drop ends the connection of a host. The agent then calls again.
func (h *Hub) Drop(host string) {
	h.mu.Lock()
	l := h.links[host]
	delete(h.links, host)
	h.mu.Unlock()
	if l != nil {
		l.conn.Close()
	}
}

// Serve takes calls until the listener or the context ends.
func (h *Hub) Serve(ctx context.Context, l net.Listener) error {
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	defer h.closeAll()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var n net.Error
			if errors.Is(err, net.ErrClosed) || !errors.As(err, &n) {
				return err
			}
			slog.Warn("a call of an agent can't be taken", "error", err) // for example too many open files
			time.Sleep(time.Second)
			continue
		}
		from := addrOf(c)
		if !h.enter(place(from)) {
			c.Close()
			continue
		}
		go func() {
			defer h.leave(place(from))
			h.greet(ctx, c, from)
		}()
	}
}

// place is what counts as one caller. Whoever has one IPv6 address has very many.
func place(addr string) string {
	if a, err := netip.ParseAddr(addr); err == nil && a.Is6() {
		p, _ := a.Prefix(48)
		return p.String()
	}
	return addr
}

func addrOf(c net.Conn) string {
	if a, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
		return a.Addr().Unmap().WithZone("").String()
	}
	return c.RemoteAddr().String()
}

func (h *Hub) enter(addr string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.total >= maxWaiting || h.waiting[addr] >= maxPerAddr {
		return false
	}
	h.total++
	h.waiting[addr]++
	return true
}

func (h *Hub) leave(addr string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.total--
	if h.waiting[addr]--; h.waiting[addr] == 0 {
		delete(h.waiting, addr)
	}
}

// worthNoting keeps strangers from filling the log.
func (h *Hub) worthNoting() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if time.Since(h.noted) < 10*time.Second {
		return false
	}
	h.noted = time.Now()
	return true
}

func (h *Hub) closeAll() {
	h.mu.Lock()
	links := h.links
	h.links = map[string]*link{}
	h.mu.Unlock()
	for _, l := range links {
		l.conn.Close()
	}
}

// greet finds out who is calling.
func (h *Hub) greet(ctx context.Context, raw net.Conn, from string) {
	ctx, cancel := context.WithTimeout(ctx, greetTime)
	defer cancel()
	cfg := h.identity.config()
	cfg.ClientAuth = tls.RequireAnyClientCert // its key is compared below
	c := tls.Server(raw, cfg)
	stop := context.AfterFunc(ctx, func() { raw.Close() }) // also while something is read
	keep := false
	defer func() {
		if !keep {
			c.Close()
		}
	}()
	if err := c.HandshakeContext(ctx); err != nil {
		return // scanners come all the time, that isn't worth a line in the log
	}
	state := c.ConnectionState()
	if state.NegotiatedProtocol != protocol {
		return
	}
	var hi hello
	if err := readLine(c, &hi); err != nil {
		return
	}
	host, name, err := h.admit(ctx, Visitor{Key: keyOf(state.PeerCertificates[0]), Secret: hi.Join, Addr: from})
	var no Refused
	if errors.As(err, &no) {
		if h.worthNoting() {
			slog.Warn("an agent was refused", "address", from, "reason", string(no))
		}
		if writeLine(c, answer{Refused: string(no)}) == nil {
			c.CloseWrite()
		}
		return
	}
	if err != nil {
		slog.Error("an agent called, but it can't be checked", "address", from, "error", err)
		return
	}
	if err := writeLine(c, answer{Name: name}); err != nil {
		return
	}
	if hi.Join != "" {
		// It only wanted to join, and calls again to stay. Whoever was the agent of
		// this server before isn't any more.
		h.Drop(host)
		slog.Info("agent joined", "server", name, "address", from)
		return
	}
	if !stop() {
		return // too late, it is closed already
	}
	keep = true
	h.add(host, c)
	slog.Info("agent connected", "server", name, "address", from)
	h.arrived(host)
}

// add makes a client of the connection. A newer one of the same host wins.
func (h *Hub) add(host string, c net.Conn) {
	l := &link{conn: c}
	once := make(chan net.Conn, 1)
	once <- &watched{Conn: c, closed: func() { h.gone(host, l) }}
	l.client = agentapi.Over(&http.Transport{
		Protocols: onlyHTTP2(), HTTP2: &liveness, DisableCompression: true,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			select {
			case c := <-once:
				return c, nil
			default:
				return nil, errors.New("the connection of the agent is gone")
			}
		},
	})
	h.mu.Lock()
	old := h.links[host]
	h.links[host] = l
	h.mu.Unlock()
	if old != nil {
		old.conn.Close()
	}
}

func (h *Hub) gone(host string, l *link) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.links[host] == l {
		delete(h.links, host)
		slog.Warn("agent disconnected", "host", host)
	}
}

// watched tells when a connection ends. It also hides that this is TLS: net/http
// would otherwise expect to do the handshake.
type watched struct {
	net.Conn
	once   sync.Once
	closed func()
}

func (w *watched) Close() error {
	w.once.Do(w.closed)
	return w.Conn.Close()
}
