// SPDX-License-Identifier: MPL-2.0

// Package server is the HTTP part of HídVédő: it follows api/openapi.yaml.
package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"hidvedo/api"
	"hidvedo/internal/agent"
	"hidvedo/internal/crypt"
	"hidvedo/internal/directory"
	"hidvedo/internal/limit"
	"hidvedo/internal/portal"
	"hidvedo/internal/store"
	"hidvedo/internal/visitor"
	"hidvedo/web"
)

// Config is what the server needs to work.
type Config struct {
	Store          *store.Store
	Tenant         store.Tenant
	TenantKey      crypt.Key
	KeyDir         string                   // for the master key, or for the login to it
	SetupCode      string                   // empty: the first admin already exists
	SetupDone      func()                   // called once the setup code was used
	PlainHTTP      bool                     // no certificate, the admin accepted the risk
	TrustedProxies []netip.Prefix           // only these may name the address of a visitor
	PublicURL      string                   // how browsers reach the page, for passkeys and OIDC
	PortalURL      string                   // how people outside reach one-time links; empty: only through PublicURL
	OIDC           *OIDC                    // nil: only local users
	LDAP           *directory.Config        // nil: as set in the page
	Agent          Agent                    // the one on this computer
	Agents         Agents                   // the ones on other computers; nil: not possible
	AgentsAddress  string                   // where those call, for example vpn.example.com:8734
	Cert           func() *x509.Certificate // the certificate of the page; nil: none
	CertFile       string                   // where it is; empty: made here
	TickNow        chan struct{}            // asks for a call of Tick before its usual time
}

// Server answers requests.
type Server struct {
	Config
	now        func() time.Time
	perAddr    *limit.Limiter
	perName    *limit.Limiter // name at one address
	perNameAll *limit.Limiter // name from anywhere
	setupLock  chan struct{}
	webAuthn   *webauthn.WebAuthn // nil: not possible at this address

	service    atomic.Pointer[loginService]     // nil: none
	ldap       atomic.Pointer[directory.Config] // nil: none
	brand      atomic.Pointer[Brand]
	secrets    atomic.Pointer[secretStore]
	changeLock chan struct{}

	liveLock sync.Mutex
	lives    map[string]*lastState // by host
	localID  atomic.Pointer[string]

	searchLock sync.Mutex
	searching  *diagnosis // nil: none
}

// Agent is the connection to the agent.
type Agent interface {
	State(context.Context) (*agent.State, error)
	Change(context.Context, string, agent.Change) error
	Guests(context.Context, string, []agent.Guest) error
	ChangeInterface(context.Context, string, agent.InterfaceChange) (publicKey string, err error)
	CreateInterface(context.Context, string, agent.NewInterface) (publicKey string, err error)
	PrivateKey(context.Context, string) (string, error)
	StartSearch(context.Context, string, time.Duration) (agent.SearchState, error)
	StopSearch(context.Context, string) error
	Messages(context.Context, string, time.Time) (agent.SearchState, error)
}

// Agents are the connections of the agents that called.
type Agents interface {
	Agent(host string) Agent // nil: not connected
	Drop(host string)
	NewCode() (code, secret string)
}

// New makes a server.
func New(c Config) *Server {
	s := &Server{Config: c, now: time.Now, perAddr: limit.New(20), perName: limit.New(6), perNameAll: limit.NewWide(50), setupLock: make(chan struct{}, 1), changeLock: make(chan struct{}, 1), webAuthn: newWebAuthn(c.PublicURL), lives: map[string]*lastState{}}
	s.brand.Store(&Brand{})
	s.secrets.Store(&secretStore{storeSettings: storeSettings{Mode: modeDatabase}})
	if s.TickNow == nil {
		s.TickNow = make(chan struct{}, 1)
	}
	if c.OIDC != nil {
		s.service.Store(newLoginService(*c.OIDC))
	}
	s.ldap.Store(c.LDAP)
	return s
}

// access says who may use a request.
type access int

const (
	public access = iota
	halfLogin
	needsFactor // password was right, second factor missing
	mayEnrol    // logged in, or must add a second factor first
	loggedIn
	adminOnly
)

type handler func(w http.ResponseWriter, r *http.Request, q *request) error

// request is what is known about the visitor.
type request struct {
	session store.Session
	user    store.User // only with a complete login
	token   string
	addr    string
	program bool     // an API token; user is then only a name with the rights of an admin
	scopes  []string // of the token
}

type route struct {
	pattern string // as in openapi.yaml, without /api/v1
	access  access
	handle  handler
}

func (s *Server) routes() []route {
	return []route{
		{"GET /health", public, s.health},
		{"GET /setup", public, s.getSetup},
		{"POST /setup/admin", public, s.createFirstAdmin},
		{"GET /auth/methods", public, s.loginMethods},
		{"POST /auth/login", public, s.login},
		{"POST /auth/second-factor", needsFactor, s.loginSecondFactor},
		{"GET /auth/oidc/{provider}/start", public, s.oidcStart},
		{"GET /auth/oidc/{provider}/callback", public, s.oidcCallback},
		{"POST /auth/start", public, s.start},
		{"POST /auth/logout", halfLogin, s.logout},
		{"GET /me", loggedIn, s.getMe},
		{"PATCH /me", loggedIn, s.updateMe},
		{"PUT /me/password", loggedIn, s.changePassword},
		{"GET /me/second-factors", loggedIn, s.listFactors},
		{"POST /me/second-factors", mayEnrol, s.addFactor},
		{"POST /me/second-factors/{factor_id}", mayEnrol, s.confirmFactor},
		{"DELETE /me/second-factors/{factor_id}", loggedIn, s.deleteFactor},
		{"GET /hosts", adminOnly, s.listHosts},
		{"POST /hosts", adminOnly, s.addHost},
		{"PATCH /hosts/{host_id}", adminOnly, s.renameHost},
		{"DELETE /hosts/{host_id}", adminOnly, s.deleteHost},
		{"POST /hosts/{host_id}/join-code", adminOnly, s.newJoinCode},
		{"GET /interfaces", adminOnly, s.listInterfaces},
		{"POST /interfaces", adminOnly, s.createInterface},
		{"POST /interfaces/import", adminOnly, s.importInterface},
		{"GET /interfaces/{interface_id}", adminOnly, s.getInterface},
		{"PATCH /interfaces/{interface_id}", adminOnly, s.updateInterface},
		{"DELETE /interfaces/{interface_id}", adminOnly, s.releaseInterface},
		{"GET /interfaces/{interface_id}/key-copy", adminOnly, s.getKeyCopy},
		{"POST /interfaces/{interface_id}/key-copy", adminOnly, s.makeKeyCopy},
		{"DELETE /interfaces/{interface_id}/key-copy", adminOnly, s.deleteKeyCopy},
		{"GET /interfaces/{interface_id}/firewall-suggestion", adminOnly, s.firewall},
		{"GET /interfaces/{interface_id}/drift", adminOnly, s.getDrift},
		{"POST /interfaces/{interface_id}/drift", adminOnly, s.resolveDrift},
		{"GET /peers", loggedIn, s.listPeers},
		{"POST /peers", adminOnly, s.createPeer},
		{"GET /peers-by-external-id/{external_id}", adminOnly, s.byExternalID(s.getPeer)},
		{"PUT /peers-by-external-id/{external_id}", adminOnly, s.putPeer},
		{"DELETE /peers-by-external-id/{external_id}", adminOnly, s.byExternalID(s.deletePeer)},
		{"GET /peers/{peer_id}", loggedIn, s.getPeer},
		{"PATCH /peers/{peer_id}", adminOnly, s.updatePeer},
		{"DELETE /peers/{peer_id}", adminOnly, s.deletePeer},
		{"POST /peers/{peer_id}/pause", loggedIn, s.pausePeer},
		{"POST /peers/{peer_id}/resume", loggedIn, s.resumePeer},
		{"POST /peers/{peer_id}/replace-key", adminOnly, s.replaceKey},
		{"GET /peers/{peer_id}/profile", loggedIn, s.getProfile},
		{"POST /peers/{peer_id}/profile/confirm", loggedIn, s.confirmProfile},
		{"GET /peers/{peer_id}/connection", loggedIn, s.getConnection},
		{"GET /peers/{peer_id}/share-links", adminOnly, s.listLinks},
		{"POST /peers/{peer_id}/share-links", adminOnly, s.createLink},
		{"DELETE /share-links/{link_id}", adminOnly, s.withdrawLink},
		{"POST /share/info", public, s.linkInfo},
		{"POST /share/open", public, s.openLink},
		{"POST /share/connection", public, s.linkConnection},
		{"POST /peers/{peer_id}/diagnoses", adminOnly, s.startDiagnosis},
		{"GET /diagnoses/{diagnosis_id}", adminOnly, s.getDiagnosis},
		{"DELETE /diagnoses/{diagnosis_id}", adminOnly, s.stopDiagnosis},
		{"GET /networks", adminOnly, s.listNetworks},
		{"POST /networks", adminOnly, s.putNetwork},
		{"PUT /networks/{network_id}", adminOnly, s.putNetwork},
		{"DELETE /networks/{network_id}", adminOnly, s.deleteNetwork},
		{"GET /services", adminOnly, s.listServices},
		{"POST /services", adminOnly, s.putService},
		{"PUT /services/{service_id}", adminOnly, s.putService},
		{"DELETE /services/{service_id}", adminOnly, s.deleteService},
		{"GET /users", adminOnly, s.listUsers},
		{"POST /users", adminOnly, s.createUser},
		{"GET /users/{user_id}", adminOnly, s.getUser},
		{"PATCH /users/{user_id}", adminOnly, s.updateUser},
		{"DELETE /users/{user_id}", adminOnly, s.deleteUser},
		{"POST /users/{user_id}/start-code", adminOnly, s.newStartCode},
		{"DELETE /users/{user_id}/second-factors", adminOnly, s.resetFactors},
		{"GET /groups", adminOnly, s.listGroups},
		{"POST /groups", adminOnly, s.putGroup},
		{"PUT /groups/{group_id}", adminOnly, s.putGroup},
		{"DELETE /groups/{group_id}", adminOnly, s.deleteGroup},
		{"GET /tokens", adminOnly, s.listTokens},
		{"POST /tokens", adminOnly, s.createToken},
		{"DELETE /tokens/{token_id}", adminOnly, s.deleteToken},
		{"GET /settings/secret-store", adminOnly, s.getSecretStore},
		{"PUT /settings/secret-store", adminOnly, s.setSecretStore},
		{"GET /settings/login-service", adminOnly, s.getLoginService},
		{"GET /brand", public, s.getBrand},
		{"PUT /brand", adminOnly, s.setBrand},
		{"PUT /settings/login-service", adminOnly, s.setLoginService},
		{"DELETE /settings/login-service", adminOnly, s.deleteLoginService},
		{"GET /settings/ldap", adminOnly, s.getLDAP},
		{"PUT /settings/ldap", adminOnly, s.setLDAP},
		{"DELETE /settings/ldap", adminOnly, s.deleteLDAP},
		{"GET /changes", loggedIn, s.listChanges},
		{"GET /status", adminOnly, s.getStatus},
	}
}

// Handler returns everything the server can answer.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	for _, rt := range s.routes() {
		method, path, _ := strings.Cut(rt.pattern, " ")
		mux.Handle(method+" /api/v1"+path, s.wrap(rt))
	}
	mux.HandleFunc("GET /api/v1/openapi.yaml", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		w.Write(api.Spec)
	})
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		// Also for a known path with another method; clients see both in the description.
		s.fail(w, r, problem{Status: http.StatusNotFound, Code: "not_found"})
	})
	page := web.Handler()
	mux.Handle("GET /api/docs", page)
	mux.Handle("GET /share", portal.Page())
	mux.Handle("GET /share/", portal.Page())
	mux.Handle("/", page)
	return s.common(mux)
}

func (s *Server) common(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("Cache-Control", "no-store")
		if s.secure() {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		defer func() {
			if e := recover(); e != nil {
				slog.Error("request failed", "method", r.Method, "path", r.URL.Path, "error", e)
				s.fail(w, r, problem{Status: http.StatusInternalServerError, Code: "internal_error"})
			}
		}()
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		next.ServeHTTP(w, r)
	})
}

const (
	cookieName = "hidvedo_session"
	// Browsers only let our own page set this header. A form on another page can't.
	ownPageHeader = "X-Hidvedo-Request"

	fullFor  = 12 * time.Hour   // at most, then a new login is needed
	idleFor  = 2 * time.Hour    // without any request
	halfFor  = 10 * time.Minute // time to enter the second factor
	freshFor = 15 * time.Minute // for changes to the login itself
)

func (s *Server) wrap(rt route) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := &request{addr: s.clientAddr(r)}
		var err error
		if h := r.Header.Get("Authorization"); h != "" && rt.access != public {
			err = s.admitToken(r.Context(), q, h, rt)
		} else {
			err = s.admit(r, q, rt.access)
		}
		if err == nil {
			err = rt.handle(w, r, q)
		}
		if err == nil {
			return
		}
		var p problem
		if !errors.As(err, &p) {
			if errors.Is(err, context.Canceled) {
				return // the visitor is gone
			}
			slog.Error("request failed", "method", r.Method, "path", r.URL.Path, "error", err)
			p = problem{Status: http.StatusInternalServerError, Code: "internal_error"}
		} else if err.Error() != p.Error() {
			// People get the code, the log gets the reason.
			slog.Warn("request refused", "method", r.Method, "path", r.URL.Path, "code", p.Code, "error", err)
		}
		s.fail(w, r, p)
	})
}

var notLoggedIn = problem{Status: http.StatusUnauthorized, Code: "not_logged_in"}

func (s *Server) admit(r *http.Request, q *request, need access) error {
	if r.Method != http.MethodGet && r.Header.Get(ownPageHeader) != "1" {
		return problem{Status: http.StatusForbidden, Code: "own_page_header_missing", Params: map[string]any{"header": ownPageHeader}}
	}
	if need == public {
		return nil
	}
	c, err := r.Cookie(cookieName)
	if err != nil || c.Value == "" {
		return notLoggedIn
	}
	q.token = c.Value
	q.session, err = s.Store.Session(r.Context(), q.token)
	if errors.Is(err, store.ErrNotFound) {
		return notLoggedIn
	}
	if err != nil {
		return err
	}
	now := s.now()
	if now.Sub(q.session.LastSeenAt) > idleFor {
		return errors.Join(notLoggedIn, s.Store.DeleteSession(r.Context(), q.token))
	}
	switch level := q.session.Level; {
	case need == halfLogin, level == store.LevelFull && need != needsFactor:
	case need == needsFactor && level == store.LevelSecondFactor:
	case need == mayEnrol && level == store.LevelEnrol:
	case level == store.LevelFull:
		return problem{Status: http.StatusConflict, Code: "already_logged_in"}
	default:
		return problem{Status: http.StatusUnauthorized, Code: "second_factor_needed"}
	}
	if need == loggedIn || need == adminOnly {
		if q.user, err = s.Store.User(r.Context(), s.Tenant.ID, q.session.UserID); err != nil {
			return err
		}
		if need == adminOnly && q.user.Role != "admin" {
			return problem{Status: http.StatusForbidden, Code: "not_allowed"}
		}
	}
	if now.Sub(q.session.LastSeenAt) > time.Minute {
		return s.Store.TouchSession(r.Context(), q.token, now)
	}
	return nil
}

// secure says whether browsers reach us with HTTPS, also if a proxy in front of
// us does the encryption. The cookie then never travels without it.
func (s *Server) secure() bool { return !s.PlainHTTP || strings.HasPrefix(s.PublicURL, "https://") }

func (s *Server) setCookie(w http.ResponseWriter, token string, until time.Time) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: token, Path: "/", Expires: until, HttpOnly: true, Secure: s.secure(), SameSite: http.SameSiteLaxMode})
}

func (s *Server) clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.secure(), SameSite: http.SameSiteLaxMode})
}

func (s *Server) clientAddr(r *http.Request) string { return visitor.Addr(r, s.TrustedProxies) }

// addrKey groups IPv6 addresses: one visitor usually has a whole /64.
func addrKey(addr string) string {
	if a, err := netip.ParseAddr(addr); err == nil && a.Is6() {
		p, _ := a.WithZone("").Prefix(64)
		return p.String()
	}
	return addr
}

// problem is an error as in RFC 9457. Code never changes its meaning.
type problem struct {
	Status int            `json:"status"`
	Code   string         `json:"code"`
	Params map[string]any `json:"params,omitempty"`
	Fields []fieldProblem `json:"fields,omitempty"`
}

type fieldProblem struct {
	Field  string `json:"field"`
	Code   string `json:"code"`
	Detail string `json:"detail,omitempty"`
}

func (p problem) Error() string { return p.Code }

// details are for developers. The page has its own translations of the codes.
var details = map[string]string{
	"not_found":                      "This doesn't exist, or you may not see it.",
	"internal_error":                 "Something went wrong here. The log of the server says more.",
	"not_logged_in":                  "Log in first.",
	"second_factor_needed":           "The login isn't complete, the second factor is missing.",
	"already_logged_in":              "This session is already logged in.",
	"own_page_header_missing":        "Requests that change something need the header X-Hidvedo-Request: 1.",
	"invalid_json":                   "The text isn't valid JSON, or it has unknown fields.",
	"invalid_input":                  "At least one value has to be corrected.",
	"login_failed":                   "Name or password is wrong.",
	"code_wrong":                     "This code isn't right, or it was already used.",
	"too_many_attempts":              "Too many attempts. Wait a moment.",
	"setup_code_wrong":               "This setup code isn't right. The command 'hidvedo setup-code' on the server shows it.",
	"already_set_up":                 "The first admin already exists. Log in.",
	"login_again_needed":             "Sign in once more to confirm this. It counts for 15 minutes; the age of the account doesn't matter.",
	"owner_locked":                   "The account of the owner is locked. Unlock it, or give the device to someone else.",
	"password_wrong":                 "This isn't your current password.",
	"password_elsewhere":             "Your password isn't kept here. Change it in the login service or in LDAP.",
	"last_second_factor":             "You must keep at least one second factor.",
	"second_factor_type_unavailable": "Passkeys and hardware keys need HTTPS and a DNS name. The setting HIDVEDO_PUBLIC_URL names it.",
	"token_invalid":                  "This API token doesn't exist, was withdrawn or has expired.",
	"scope_missing":                  "This API token isn't allowed to do that.",
	"not_with_token":                 "Only a person who is logged in may do this, not an API token.",
	"at_most_a_year":                 "At most one year ahead.",
	"cannot_change":                  "This can't be changed later. Remove the device and add it again.",
	"not_allowed":                    "Only admins may do this.",
	"not_available":                  "This version doesn't support this.",
	"setup_first":                    "Create the first admin before anyone logs in with the login service.",
	"start_code_wrong":               "This code isn't right, or it was already used.",
	"last_admin":                     "At least one local admin must be able to log in.",
	"not_yourself":                   "You can't remove yourself.",
	"locked_but_connected":           "The account is locked, but a device couldn't be paused. Check the agent and pause it.",
	"agent_offline":                  "The agent on the WireGuard host doesn't answer. Existing tunnels keep running.",
	"agent_not_joined":               "The agent of this server didn't join yet.",
	"agents_not_enabled":             "Further servers can't be connected yet. The settings HIDVEDO_AGENTS_LISTEN and HIDVEDO_AGENTS_ADDRESS switch it on.",
	"host_is_local":                  "This is the server with HídVédő itself. It needs no code and can't be removed.",
	"host_has_interfaces":            "HídVédő still looks after an interface of this server. Release it first.",
	"host_fixed":                     "This belongs to another server, and that can't be changed. Remove it and add it again.",
	"guests_not_permitted":           "The agent may not hold anyone back with the firewall. It needs the permission guests.conf.",
	"network_not_private":            "Only private networks can be behind a device, such as 192.168.50.0/24.",
	"network_not_permitted":          "The agent doesn't allow this network. Only root on the host can add it to HIDVEDO_AGENT_NETWORKS.",
	"network_overlaps":               "This range, or a part of it, is already in use. WireGuard can't tell the two apart.",
	"route_exists":                   "The host already has another route to this network. Nothing was changed.",
	"routes_elsewhere":               "The file of this interface has a Table line, so something else looks after the routes.",
	"own_device":                     "You are using this device right now. With this choice it could lose this page. Do it from another device, or choose everything.",
	"only_for_network":               "This is only possible for the kind network.",
	"guests_open":                    "At least one guest isn't held back by the firewall. The log of the server says more.",
	"port_invalid":                   "This port isn't possible.",
	"too_many":                       "These are too many.",
	"change_not_permitted":           "The agent may not change WireGuard here. An admin of the host can allow it.",
	"interface_change_not_permitted": "The agent may not change port, range or key of an interface. An admin of the host can allow it.",
	"key_copy_not_permitted":         "The agent may not hand over the server key. An admin of the host can allow it.",
	"key_copy_outdated":              "The interface has a new key, but the copy still has the old one. Make a new copy.",
	"range_overlaps":                 "This range overlaps with another one, or with another network of the host.",
	"range_in_use":                   "At least one device has an address in the old range. It would be left outside.",
	"private_key_elsewhere":          "The private key isn't in the file: a command loads it at the start. Change it there.",
	"private_key_missing":            "The interface has no private key.",
	"firewall_port":                  "Open the new UDP port in the firewall and in the router, and close the old one. HídVédő doesn't do that.",
	"commands_name_port":             "A command in the file names the old port. Correct it on the host.",
	"commands_name_range":            "A command in the file names the old range. Correct it on the host.",
	"range_not_in_networks":          "This range isn't in your list of networks. Devices only reach each other in it if you add it there.",
	"link_unknown":                   "This link doesn't exist. Maybe a part of it is missing.",
	"link_used":                      "This link was already used.",
	"link_expired":                   "This link has expired.",
	"link_withdrawn":                 "This link was withdrawn.",
	"link_blocked":                   "This link no longer works: a wrong code was entered too often.",
	"link_open":                      "This link wasn't used yet.",
	"link_code_wrong":                "This code isn't right.",
	"link_device_off":                "The device of this link is paused.",
	"logs_not_permitted":             "The agent may not read the messages of WireGuard. An admin of the host can allow it.",
	"debug_not_permitted":            "The agent may not switch on detailed messages. An admin of the host can allow it.",
	"debug_not_possible":             "This system doesn't allow detailed messages of WireGuard.",
	"limited_on_host":                "The settings of the agent don't allow touching this device or address. Only an admin of the host can change that.",
	"change_undone":                  "WireGuard didn't take the change. The old state is back.",
	"undo_failed":                    "WireGuard didn't take the change, and going back didn't work completely either. Look at the interface on the server.",
	"range_not_private":              "Only private ranges are possible here, such as 10.0.0.0/24 or fd00::/64. The host can allow others with HIDVEDO_AGENT_RANGE.",
	"peer_twice":                     "This device is in the configuration file more than once. Remove the extra entry on the server first.",
	"change_failed":                  "The agent couldn't do the change. Its log says more.",
	"file_changed":                   "Someone changed the file in the meantime. Try again.",
	"file_is_link":                   "The file is only a link. Another tool looks after it, so we don't change it.",
	"file_unreadable":                "The agent can't read the WireGuard file.",
	"save_config_on":                 "SaveConfig = true is on: WireGuard would overwrite our changes. Remove that line first.",
	"interface_down":                 "The interface isn't running.",
	"interface_not_managed":          "The agent doesn't look after this interface. Its settings name them.",
	"peer_unknown":                   "WireGuard doesn't know this device.",
	"public_key_in_use":              "This key already belongs to another device.",
	"public_key_invalid":             "This isn't a usable public key.",
	"preshared_key_invalid":          "This isn't a preshared key.",
	"address_in_use":                 "This address already belongs to another device, or it is still blocked.",
	"address_invalid":                "This isn't an IP address.",
	"address_missing":                "The device has no address.",
	"address_not_in_range":           "This address isn't in the range of the interface.",
	"range_full":                     "No free address is left in the range of the interface.",
	"range_invalid":                  "This isn't a range, or it is so large that internet traffic would go through the tunnel.",
	"outside_networks":               "This address isn't in any of your networks. Add the network first.",
	"only_local":                     "This address is only reachable on the server itself.",
	"endpoint_invalid":               "Enter a DNS name or an IP address with a port, for example vpn.example.com:51820.",
	"dns_invalid":                    "Enter the IP address of a DNS server, for example 10.0.0.1. Several with commas.",
	"endpoint_missing":               "The address of the server is missing.",
	"server_key_missing":             "The public key of the server is missing.",
	"networks_missing":               "There is nothing yet that this device could reach. Add a network or a service.",
	"nothing_chosen":                 "Choose at least one service, or everything.",
	"not_a_key":                      "This isn't a WireGuard key. It has 44 characters and ends with =.",
	"keys_do_not_match":              "This private key doesn't belong to the public key.",
	"key_storage_disabled":           "Storing keys is switched off.",
	"private_key_unknown":            "Only the device knows its private key, so there is no QR code.",
	"profile_not_stored":             "This profile isn't stored. The device needs a new key.",
	"profile_unknown":                "This device was imported. We don't know its profile until it gets a new key.",
	"changed_meanwhile":              "Someone else changed it in the meantime. Load it again.",
	"already_exists":                 "This already exists.",
	"still_used":                     "This is still used by a device.",
	"in_the_past":                    "This time is in the past.",
	"invalid_characters":             "Only letters, digits and . _ : @ - are possible.",
	"mail_invalid":                   "This isn't a mail address.",
	"paused_by_admin":                "An admin paused this device. Only an admin can resume it.",
	"expired":                        "This device has expired. Set a new date first.",
	"resume_first":                   "Resume the device first.",
	"paused_left_out":                "Paused devices in the file are left out.",
	"secret_store_unavailable":       "The secret management tool can't be used at the moment. Existing tunnels keep running.",
	"store_unreachable":              "The secret management tool doesn't answer at this address.",
	"store_sealed":                   "The secret management tool is sealed. Unseal it, then try again.",
	"store_login_failed":             "The secret management tool doesn't accept this login.",
	"store_no_permission":            "The login works, but it may not write, read and delete in this path.",
	"store_entry_missing":            "The secret management tool doesn't know this path.",
	"store_answer_unexpected":        "This address doesn't answer like OpenBao or Vault.",
	"store_address_invalid":          "Enter an address such as https://bao.example.com:8200. Without HTTPS only on this computer.",
	"store_path_invalid":             "Enter the KV store and a path in it, for example secret/hidvedo.",
	"store_key_unusable":             "The login works, but it may not encrypt and decrypt with this key.",
	"master_key_new":                 "A new file master.key was just made on the server. Back it up now, then save again.",
	"store_ca_unreadable":            "There is no readable certificate at this path.",
	"store_too_many_rights":          "This login can reach more than its own path. It works, but we recommend limiting it.",
	"store_rights_unknown":           "We couldn't check whether this login can reach more than its own path.",
	"store_in_use":                   "There are still profiles in the old place. Give these devices a new key first, or keep the address and path.",
	"set_on_host":                    "This is set in the settings file of the host. Change it there.",
	"public_url_missing":             "The server doesn't know its own address. Set HIDVEDO_PUBLIC_URL on the host first.",
	"issuer_invalid":                 "Enter the address of the login service, for example https://auth.example.com.",
	"issuer_unreachable":             "There is no login service (OIDC) at this address, or this server can't reach it. The log of the server says more.",
	"client_secret_refused":          "The login service doesn't accept this client ID with this client secret. Enter the secret itself, not its hash.",
	"login_for_everyone":             "Everyone of the login service may log in. Name a group if you don't want that.",
	"store_not_chosen":               "Nobody has decided yet where profiles are stored. Until then they are encrypted in the database.",
	"https_by_proxy":                 "The proxy in front of this page does the encryption.",
	"plain_http":                     "No encryption: anyone on the way can read passwords and profiles.",
	"certificate_ends_soon":          "The certificate of this page ends soon.",
	"not_in_group":                   "You aren't in the group that may use this tool.",
	"locked":                         "This account is locked.",
	"ldap_unavailable":               "The LDAP server doesn't answer. Local users can still log in.",
	"ldap_address_invalid":           "The address must look like ldaps://ldap.example.com, or ldap:// with StartTLS.",
	"ldap_unreachable":               "There is no LDAP server at this address, or its certificate isn't trusted. The log of the server says more.",
	"ldap_bind_refused":              "The LDAP server refuses this account or its password.",
	"ldap_base_missing":              "There is nothing at this place, or the account may not read it.",
	"dn_invalid":                     "This isn't a DN such as ou=people,dc=example,dc=com.",
	"attribute_invalid":              "This isn't the name of an attribute.",
	"login_service_unavailable":      "The login service doesn't answer. Local users can still log in.",
	"required":                       "This value is missing.",
	"too_short":                      "This is too short.",
	"too_long":                       "This is too long.",
	"not_one_of":                     "This value isn't possible.",
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, p problem) {
	for i := range p.Fields {
		p.Fields[i].Detail = details[p.Fields[i].Code]
	}
	if sec, ok := p.Params["seconds"].(int); ok {
		w.Header().Set("Retry-After", json.Number(jsonInt(sec)).String())
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(p.Status)
	write(w, r, struct {
		Type   string `json:"type"`
		Title  string `json:"title"`
		Detail string `json:"detail,omitempty"`
		problem
	}{"about:blank", http.StatusText(p.Status), details[p.Code], p})
}

func jsonInt(n int) string { b, _ := json.Marshal(n); return string(b) }

func reply(w http.ResponseWriter, r *http.Request, status int, v any) error {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	write(w, r, v)
	return nil
}

func write(w http.ResponseWriter, r *http.Request, v any) {
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Debug("answer not sent", "path", r.URL.Path, "error", err)
	}
}

func read(r *http.Request, v any) error {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil || d.More() {
		return problem{Status: http.StatusBadRequest, Code: "invalid_json"}
	}
	return nil
}

func invalid(field, code string) problem {
	return problem{Status: http.StatusUnprocessableEntity, Code: "invalid_input", Fields: []fieldProblem{{Field: field, Code: code}}}
}

func (s *Server) health(w http.ResponseWriter, r *http.Request, _ *request) error {
	if err := s.Store.Ping(r.Context()); err != nil {
		slog.Error("the database doesn't answer", "error", err)
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	return nil
}

// TLSConfig for the page.
func TLSConfig(get func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: get, NextProtos: []string{"h2", "http/1.1"}}
}
