// SPDX-License-Identifier: MPL-2.0

// hidvedo is the server: web page, API and database. It needs no root.
//
//	hidvedo serve         start the server
//	hidvedo setup-code    show the code for creating the first admin
//	hidvedo health        say whether the server on this computer answers
//	hidvedo backup  > f   write all data to a file, also while the server runs
//	hidvedo restore < f   check a backup; the server takes it at its next start
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"hidvedo/internal/agentapi"
	"hidvedo/internal/agentlink"
	"hidvedo/internal/crypt"
	"hidvedo/internal/directory"
	"hidvedo/internal/ids"
	"hidvedo/internal/masterkey"
	"hidvedo/internal/sdnotify"
	"hidvedo/internal/server"
	"hidvedo/internal/store"
	"hidvedo/internal/tlscert"
	"hidvedo/internal/visitor"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "hidvedo:", err)
		os.Exit(1)
	}
}

const usage = "usage: hidvedo serve | setup-code | health | backup > file | restore < file"

func run(args []string, out io.Writer) error {
	if len(args) != 1 {
		return errors.New(usage)
	}
	c, err := settings(os.Getenv)
	if err != nil {
		return err
	}
	switch args[0] {
	case "serve":
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		l, err := net.Listen("tcp", c.listen)
		if err != nil {
			return err
		}
		return serve(ctx, c, l, out)
	case "setup-code":
		b, err := os.ReadFile(c.setupFile())
		if errors.Is(err, os.ErrNotExist) {
			return errors.New("there is no setup code: the first admin already exists, or the server was never started")
		}
		if err == nil {
			fmt.Fprint(out, string(b))
		}
		return err
	case "health":
		return health(c)
	case "backup":
		return backup(context.Background(), c, out)
	case "restore":
		return restore(context.Background(), c, os.Stdin, out)
	}
	return errors.New(usage)
}

type config struct {
	listen, dataDir, keyDir string
	tlsMode, cert, key      string
	names                   []string
	proxies                 []netip.Prefix
	publicURL, agentSocket  string
	portalSocket, portalURL string
	agentsListen            string // for agents on other computers; empty: not possible
	agentsAddress           string // where they call
	oidc                    *server.OIDC
	ldap                    *directory.Config
	postgres                store.Postgres // empty: SQLite in dataDir
}

func (c config) setupFile() string { return filepath.Join(c.dataDir, "setup-code") }

func settings(env func(string) string) (config, error) {
	or := func(name, def string) string {
		if v := env(name); v != "" {
			return v
		}
		return def
	}
	c := config{
		listen:  or("HIDVEDO_LISTEN", "127.0.0.1:8733"),
		dataDir: or("HIDVEDO_DATA_DIR", "/var/lib/hidvedo"),
		keyDir:  or("HIDVEDO_KEY_DIR", "/var/lib/hidvedo-keys"),
		tlsMode: or("HIDVEDO_TLS", "generated"),
		cert:    env("HIDVEDO_TLS_CERT"), key: env("HIDVEDO_TLS_KEY"),
		publicURL:   env("HIDVEDO_PUBLIC_URL"),
		agentSocket: or("HIDVEDO_AGENT_SOCKET", "/run/hidvedo-agent/agent.sock"),
		names:       append([]string{"localhost", "127.0.0.1", "::1"}, strings.Fields(env("HIDVEDO_NAMES"))...),
	}
	switch c.tlsMode {
	case "generated", "none":
	case "files":
		if c.cert == "" || c.key == "" {
			return c, errors.New("HIDVEDO_TLS=files also needs HIDVEDO_TLS_CERT and HIDVEDO_TLS_KEY")
		}
	default:
		return c, errors.New("HIDVEDO_TLS must be generated, files or none")
	}
	if c.publicURL != "" {
		u, err := url.Parse(c.publicURL)
		if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" {
			return c, errors.New("HIDVEDO_PUBLIC_URL must look like https://vpn.example.com:8733")
		}
		c.names = append(c.names, u.Hostname())
	}
	if issuer := env("HIDVEDO_OIDC_ISSUER"); issuer != "" {
		o := &server.OIDC{Issuer: issuer, Name: or("HIDVEDO_OIDC_NAME", "Single sign-on"), ClientID: env("HIDVEDO_OIDC_CLIENT_ID"),
			GroupsClaim: or("HIDVEDO_OIDC_GROUPS_CLAIM", "groups"), AdminGroup: env("HIDVEDO_OIDC_ADMIN_GROUP"), UserGroup: env("HIDVEDO_OIDC_USER_GROUP")}
		u, err := url.Parse(issuer)
		if err != nil || u.Scheme != "https" || c.publicURL == "" || o.ClientID == "" || env("HIDVEDO_OIDC_CLIENT_SECRET_FILE") == "" {
			return c, errors.New("HIDVEDO_OIDC_ISSUER needs an https address, and also HIDVEDO_OIDC_CLIENT_ID, HIDVEDO_OIDC_CLIENT_SECRET_FILE and HIDVEDO_PUBLIC_URL")
		}
		// Only from a file: every program of the same user could see the environment.
		b, err := os.ReadFile(env("HIDVEDO_OIDC_CLIENT_SECRET_FILE"))
		if err != nil {
			return c, err
		}
		o.ClientSecret = strings.TrimSpace(string(b))
		c.oidc = o
	}
	if address := env("HIDVEDO_LDAP_ADDRESS"); address != "" {
		l := &directory.Config{Address: address, StartTLS: env("HIDVEDO_LDAP_START_TLS") == "yes", BindDN: env("HIDVEDO_LDAP_BIND_DN"), BaseDN: env("HIDVEDO_LDAP_BASE_DN"),
			LoginField: or("HIDVEDO_LDAP_LOGIN_ATTRIBUTE", "uid"), GroupBaseDN: env("HIDVEDO_LDAP_GROUP_BASE_DN"), AdminGroup: env("HIDVEDO_LDAP_ADMIN_GROUP"), UserGroup: env("HIDVEDO_LDAP_USER_GROUP"), CAFile: env("HIDVEDO_LDAP_CA_FILE")}
		if _, err := l.Valid(); err != nil {
			return c, fmt.Errorf("HIDVEDO_LDAP_ADDRESS, HIDVEDO_LDAP_BIND_DN and HIDVEDO_LDAP_BASE_DN: %w", err)
		}
		b, err := os.ReadFile(env("HIDVEDO_LDAP_PASSWORD_FILE"))
		if err != nil {
			return c, fmt.Errorf("HIDVEDO_LDAP_PASSWORD_FILE: %w", err)
		}
		if l.Password = strings.TrimSpace(string(b)); l.Password == "" {
			return c, errors.New("HIDVEDO_LDAP_PASSWORD_FILE is empty")
		}
		c.ldap = l
	}
	if c.postgres.URL = env("HIDVEDO_DATABASE_URL"); c.postgres.URL != "" {
		if f := env("HIDVEDO_DATABASE_PASSWORD_FILE"); f != "" {
			b, err := os.ReadFile(f)
			if err != nil {
				return c, err
			}
			c.postgres.Password = strings.TrimSpace(string(b))
		}
		if err := c.postgres.Check(); err != nil {
			return c, fmt.Errorf("HIDVEDO_DATABASE_URL: %w", err)
		}
	}
	if filepath.Clean(c.dataDir) == filepath.Clean(c.keyDir) {
		return c, errors.New("HIDVEDO_KEY_DIR must be another folder than HIDVEDO_DATA_DIR: the master key must not end up in a backup of the data")
	}
	var err error
	if c.proxies, err = visitor.Proxies(env("HIDVEDO_TRUSTED_PROXIES")); err != nil {
		return c, fmt.Errorf("HIDVEDO_TRUSTED_PROXIES: %w", err)
	}
	if c.portalSocket, c.portalURL = env("HIDVEDO_PORTAL_SOCKET"), env("HIDVEDO_PORTAL_URL"); c.portalURL != "" {
		if u, err := url.Parse(c.portalURL); err != nil || u.Scheme != "https" || u.Host == "" || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" {
			return c, errors.New("HIDVEDO_PORTAL_URL must look like https://share.example.com:8443")
		}
	}
	if c.agentsListen, c.agentsAddress = env("HIDVEDO_AGENTS_LISTEN"), env("HIDVEDO_AGENTS_ADDRESS"); c.agentsListen != "" || c.agentsAddress != "" {
		if _, _, err := net.SplitHostPort(c.agentsListen); err != nil || !agentlink.ValidAddress(c.agentsAddress) {
			return c, errors.New("HIDVEDO_AGENTS_LISTEN and HIDVEDO_AGENTS_ADDRESS belong together, for example 0.0.0.0:8734 and vpn.example.com:8734")
		}
	}
	return c, nil
}

// hub gives the server the agents of other computers.
type hub struct {
	*agentlink.Hub
	identity agentlink.Identity
}

func (h hub) Agent(host string) server.Agent {
	if a := h.Hub.Agent(host); a != nil {
		return a
	}
	return nil // and not a nil *Client, which wouldn't be nil any more
}

func (h hub) NewCode() (code, secret string) { return agentlink.NewCode(h.identity) }

// openTenant loads the keys, or makes everything at the first start.
func openTenant(ctx context.Context, st *store.Store, keyDir string) (t store.Tenant, k crypt.Key, err error) {
	t, err = st.OnlyTenant(ctx)
	if errors.Is(err, store.ErrNotFound) {
		k = crypt.NewKey()
		t = store.Tenant{ID: ids.New(), Name: "HídVédő"}
		var isNew bool
		if t.WrappedKey, isNew, err = masterkey.ToFile(keyDir, t.ID, k); err != nil {
			return t, k, err
		}
		if isNew {
			slog.Warn("a new master key was made. Back it up separately from the data", "folder", keyDir)
		}
		return t, k, st.CreateTenant(ctx, t)
	}
	if err != nil {
		return t, k, err
	}
	if k, err = masterkey.Open(ctx, keyDir, t.ID, t.WrappedKey); err == nil {
		masterkey.Tidy(keyDir, t.WrappedKey) // if we were stopped in the middle of a change
	}
	return t, k, err
}

// setupCode returns the code for the first admin, or nothing if there is one.
func setupCode(ctx context.Context, st *store.Store, t store.Tenant, file string) (string, error) {
	yes, err := st.HasUsers(ctx, t.ID)
	if err != nil {
		return "", err
	}
	if yes {
		if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		return "", nil
	}
	if b, err := os.ReadFile(file); err == nil && len(strings.TrimSpace(string(b))) == 14 {
		return strings.TrimSpace(string(b)), nil
	}
	code := ids.Code(3)
	return code, os.WriteFile(file, []byte(code+"\n"), 0o600)
}

func serve(ctx context.Context, c config, l net.Listener, out io.Writer) error {
	defer l.Close()
	st, err := prepareStore(ctx, c)
	if err != nil {
		return err
	}
	defer st.Close()
	tenant, key, err := openTenant(ctx, st, c.keyDir)
	if err != nil {
		return err
	}
	code, err := setupCode(ctx, st, tenant, c.setupFile())
	if err != nil {
		return err
	}
	var src *tlscert.Source
	if c.tlsMode != "none" {
		if src, err = certificate(c, out); err != nil {
			return err
		}
	}
	tick := make(chan struct{}, 1)
	s := server.New(server.Config{
		PublicURL: c.publicURL, PortalURL: c.portalURL, OIDC: c.oidc, LDAP: c.ldap, Agent: agentapi.New(c.agentSocket), TickNow: tick,
		Store: st, Tenant: tenant, TenantKey: key, KeyDir: c.keyDir, SetupCode: code, PlainHTTP: c.tlsMode == "none", TrustedProxies: c.proxies,
		SetupDone: func() {
			if err := os.Remove(c.setupFile()); err != nil {
				slog.Warn("the used setup code can't be deleted", "error", err)
			}
		},
	})
	if src != nil {
		s.Cert = src.Leaf
		if c.tlsMode == "files" {
			s.CertFile = c.cert
		}
	}
	if err := s.Load(ctx); err != nil {
		return err
	}
	failed := make(chan error, 3)
	if c.agentsListen != "" {
		// The key comes from the one of the tenant. So a restored backup is still
		// recognised by all agents.
		id, err := agentlink.NewIdentity(crypt.Derive(key, "agents"))
		if err != nil {
			return err
		}
		al, err := net.Listen("tcp", c.agentsListen)
		if err != nil {
			return err
		}
		h := agentlink.NewHub(id, s.AdmitAgent, s.AgentArrived)
		s.Agents, s.AgentsAddress = hub{h, id}, c.agentsAddress
		calls, hangUp := context.WithCancel(ctx)
		over := make(chan struct{})
		go func() {
			defer close(over)
			if err := h.Serve(calls, al); err != nil {
				failed <- err
			}
		}()
		defer func() { hangUp(); <-over }()
		slog.Info("agents of other servers can call", "listen", al.Addr().String(), "address", c.agentsAddress)
	}
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 32 << 10}

	scheme := "https"
	switch c.tlsMode {
	case "none":
		scheme = "http"
		if strings.HasPrefix(c.publicURL, "https://") {
			slog.Info("a proxy has to do the encryption", "address", c.publicURL)
		} else {
			slog.Warn("no encryption: anyone on the way can read passwords and profiles")
		}
	default:
		srv.TLSConfig = server.TLSConfig(src.Get)
		l = tls.NewListener(l, srv.TLSConfig)
	}
	if code != "" {
		fmt.Fprintf(out, "Setup code for the first admin: %s\n", code)
	}
	go func() { failed <- srv.Serve(l) }()
	if c.portalSocket != "" {
		dl, err := portalListener(c.portalSocket)
		if err != nil {
			return err
		}
		portal := &http.Server{Handler: s.PortalHandler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 8 << 10}
		defer portal.Close()
		go func() { failed <- portal.Serve(dl) }()
	}
	slog.Info("ready", "address", scheme+"://"+l.Addr().String())
	sdnotify.Send("READY=1")
	ticking, stopTicking := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); keepTicking(ticking, s, tick) }()
	defer func() { stopTicking(); <-done }() // before the database closes
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	sdnotify.Send("STOPPING=1")
	end, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(end)
}

// portalListener is where the guest portal asks. Its folder belongs to the group of
// the portal (setgid), so the socket gets that group too.
func portalListener(path string) (net.Listener, error) {
	if _, err := os.Stat(filepath.Dir(path)); errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("HIDVEDO_PORTAL_SOCKET: %w", err)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	return l, os.Chmod(path, 0o660)
}

// keepTicking lets the server look at devices, dates and leftovers.
func keepTicking(ctx context.Context, s *server.Server, now <-chan struct{}) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	last := ""
	for {
		text := ""
		if err := s.Tick(ctx); err != nil && ctx.Err() == nil {
			text = err.Error()
		}
		// The same trouble every 30 seconds would only fill the log.
		if text != last && text != "" {
			slog.Warn("the regular check had problems", "error", text)
		} else if text != last {
			slog.Info("the regular check works again")
		}
		last = text
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-now:
		}
	}
}

func certificate(c config, out io.Writer) (*tlscert.Source, error) {
	if c.tlsMode == "files" {
		return tlscert.Files(c.cert, c.key)
	}
	src, isNew, err := tlscert.Generated(c.dataDir, c.names)
	if err != nil {
		return nil, err
	}
	leaf := src.Leaf()
	if isNew {
		slog.Info("a new certificate was made")
	}
	fmt.Fprintf(out, "Certificate made here, valid until %s. Compare this SHA-256 fingerprint in your browser:\n%s\n", leaf.NotAfter.Format(time.DateOnly), tlscert.Fingerprint(leaf))
	return src, nil
}

func health(c config) error {
	_, port, err := net.SplitHostPort(c.listen)
	if err != nil {
		return err
	}
	scheme := "https"
	if c.tlsMode == "none" {
		scheme = "http"
	}
	// Only asks this computer whether it is alive, so the certificate doesn't matter.
	cl := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := cl.Get(scheme + "://" + net.JoinHostPort("127.0.0.1", port) + "/api/v1/health")
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the server answers %s", resp.Status)
	}
	return nil
}
