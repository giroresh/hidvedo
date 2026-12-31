// SPDX-License-Identifier: MPL-2.0

package agentlink

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Membership is what the agent keeps after joining.
type Membership struct {
	Address   string `json:"address"`    // of HídVédő
	ServerKey string `json:"server_key"` // recognises HídVédő
	Seed      []byte `json:"seed"`       // secret: the own key
}

func (m Membership) identity() (Identity, error) { return NewIdentity(m.Seed) }

// ValidAddress says whether agents can call this address: a name or IP, with a port.
func ValidAddress(a string) bool {
	host, port, err := net.SplitHostPort(a)
	n, e := strconv.Atoi(port)
	return err == nil && e == nil && n > 0 && n < 65536 && host != "" && !strings.ContainsAny(host, " /@\\\"'")
}

// Join uses up a code. The answer has to be saved.
func Join(ctx context.Context, address, code string) (m Membership, name string, err error) {
	if !ValidAddress(address) {
		return m, "", errors.New("the address must look like vpn.example.com:8734")
	}
	key, secret, err := readCode(code)
	if err != nil {
		return m, "", err
	}
	m = Membership{Address: address, ServerKey: key, Seed: make([]byte, 32)}
	rand.Read(m.Seed)
	c, server, name, err := dial(ctx, m, secret)
	if err != nil {
		return m, "", err
	}
	m.ServerKey = server
	return m, name, c.Close()
}

// ErrWrongServer means that something else answered, or somebody in between.
var ErrWrongServer = errors.New("this isn't the HídVédő that made the code: its key is another one. Check the address, and that no proxy is in between that decrypts the connection")

// dial calls HídVédő and introduces itself.
func dial(ctx context.Context, m Membership, secret string) (c net.Conn, serverKey, name string, err error) {
	id, err := m.identity()
	if err != nil {
		return nil, "", "", err
	}
	ctx, cancel := context.WithTimeout(ctx, greetTime)
	defer cancel()
	cfg := id.config()
	cfg.InsecureSkipVerify = true // no authority knows it; its key is compared instead
	cfg.VerifyConnection = func(s tls.ConnectionState) error {
		if len(m.ServerKey) < 2*codeHalf || len(s.PeerCertificates) == 0 || !strings.HasPrefix(keyOf(s.PeerCertificates[0]), m.ServerKey) {
			return ErrWrongServer
		}
		return nil
	}
	d := net.Dialer{KeepAlive: 30 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", m.Address)
	if err != nil {
		return nil, "", "", err
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	t := tls.Client(raw, cfg)
	defer func() {
		if err != nil {
			t.Close()
		}
	}()
	if err := t.HandshakeContext(ctx); err != nil {
		return nil, "", "", wrongServer(err)
	}
	if t.ConnectionState().NegotiatedProtocol != protocol {
		return nil, "", "", ErrWrongServer
	}
	if err := writeLine(t, hello{Join: secret}); err != nil {
		return nil, "", "", err
	}
	var a answer
	if err := readLine(t, &a); err != nil {
		return nil, "", "", fmt.Errorf("HídVédő closed the connection: %w", err)
	}
	if a.Refused != "" {
		return nil, "", "", Refused(a.Refused)
	}
	if !stop() {
		return nil, "", "", context.DeadlineExceeded
	}
	return t, keyOf(t.ConnectionState().PeerCertificates[0]), a.Name, nil
}

// wrongServer also explains when no HídVédő is there but something else with TLS.
func wrongServer(err error) error {
	var alert *net.OpError
	var h tls.RecordHeaderError
	if errors.As(err, &alert) && alert.Op == "remote error" || errors.As(err, &h) {
		return fmt.Errorf("%w (%v)", ErrWrongServer, err)
	}
	return err
}

// Save writes the membership so that only the owner of the folder can read it.
func (m Membership) Save(file string) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	dir, err := os.Stat(filepath.Dir(file))
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(file), ".link-*") // 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(append(b, '\n'))
	err = errors.Join(err, giveTo(f, dir), f.Sync(), f.Close())
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), file)
}

// Load reads it again.
func Load(file string) (m Membership, err error) {
	b, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return m, errors.New(`this agent didn't join yet. Make a code in the page and run "hidvedo-agent join"`)
	}
	if err != nil {
		return m, err
	}
	if json.Unmarshal(b, &m) != nil || !ValidAddress(m.Address) || len(m.ServerKey) != 64 || len(m.Seed) != 32 {
		return m, fmt.Errorf("%s is damaged. Make a new code in the page and join again", file)
	}
	return m, nil
}

// Proxy passes requests on to the agent on this computer. This way the program
// with the connection to the outside doesn't need the rights of the agent.
func Proxy(socket string) http.Handler {
	p := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL.Scheme, r.Out.URL.Host, r.Out.Host = "http", "agent", "agent"
		},
		Transport: &http.Transport{MaxIdleConns: 4, IdleConnTimeout: 30 * time.Second, ResponseHeaderTimeout: time.Minute,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: 3 * time.Second}
				return d.DialContext(ctx, "unix", socket)
			}},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() == nil {
				slog.Error("the agent on this computer doesn't answer", "error", err)
			}
			w.WriteHeader(http.StatusBadGateway)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
		p.ServeHTTP(w, r)
	})
}

const (
	shortestWait = time.Second
	longestWait  = time.Minute
	refusedWait  = 5 * time.Minute
)

// Stay keeps the connection and answers with h until the context ends.
func Stay(ctx context.Context, m Membership, h http.Handler) {
	wait, last := shortestWait, ""
	for ctx.Err() == nil {
		began := time.Now()
		c, _, name, err := dial(ctx, m, "")
		if err == nil {
			slog.Info("connected with HídVédő", "address", m.Address, "name_there", name)
			last = ""
			answerOn(ctx, c, h)
			if ctx.Err() != nil {
				return
			}
			slog.Warn("the connection with HídVédő ended, tunnels keep running")
		} else if ctx.Err() == nil && err.Error() != last { // the same trouble only once
			last = err.Error()
			slog.Warn("no connection with HídVédő, trying again until it works", "address", m.Address, "error", err)
		}
		if time.Since(began) > longestWait {
			wait = shortestWait
		}
		pause := wait
		var no Refused
		if errors.As(err, &no) {
			pause = refusedWait
		}
		// Not all agents at the same moment, after HídVédő was restarted.
		pause += time.Duration(mathrand.Int64N(int64(pause)/2 + 1))
		select {
		case <-ctx.Done():
		case <-time.After(pause):
		}
		wait = min(2*wait, longestWait)
	}
}

// answerOn serves one connection until it ends.
func answerOn(ctx context.Context, c net.Conn, h http.Handler) {
	ended := make(chan struct{})
	l := &single{conns: make(chan net.Conn, 1), ended: ended}
	l.conns <- &watched{Conn: c, closed: func() { close(ended) }}
	srv := &http.Server{Handler: h, Protocols: onlyHTTP2(), HTTP2: &liveness, ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug)}
	stop := context.AfterFunc(ctx, func() {
		end, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if srv.Shutdown(end) != nil { // what is running may finish
			srv.Close()
		}
		c.Close()
	})
	defer stop()
	srv.Serve(l)
	<-ended
}

// single is a listener with only one connection.
type single struct {
	conns chan net.Conn
	ended chan struct{}
}

func (l *single) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.ended:
		return nil, io.EOF
	}
}

func (l *single) Close() error   { return nil }
func (l *single) Addr() net.Addr { return &net.TCPAddr{} }
