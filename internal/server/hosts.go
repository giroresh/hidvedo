// SPDX-License-Identifier: MPL-2.0

package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"hidvedo/internal/agent"
	"hidvedo/internal/agentapi"
	"hidvedo/internal/agentlink"
	"hidvedo/internal/ids"
	"hidvedo/internal/store"
)

// joinFor is how long a code for joining works.
const joinFor = time.Hour

// maxHosts keeps the list and the regular check short.
const maxHosts = 50

// ---- the agent of each host

// lastState is what an agent said last.
type lastState struct {
	lock  sync.Mutex
	state *agent.State
	err   error
	at    time.Time
}

// noAgent answers for agents that aren't there.
var noAgent = agentapi.Over(offline{})

type offline struct{}

func (offline) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("not connected")
}

// host is the entry of this computer.
func (s *Server) host(ctx context.Context) (store.Host, error) {
	h, err := s.Store.LocalHost(ctx, s.Tenant.ID, store.Host{ID: ids.New(), Name: "This server"})
	if err == nil {
		s.localID.Store(&h.ID)
	}
	return h, err
}

func (s *Server) isLocal(ctx context.Context, host string) bool {
	id := s.localID.Load()
	if id == nil {
		h, err := s.host(ctx)
		return err == nil && h.ID == host
	}
	return *id == host
}

// agent returns the way to the agent of a host. If there is none, every question
// to it ends with ErrOffline.
func (s *Server) agent(ctx context.Context, host string) Agent {
	var a Agent
	if s.isLocal(ctx, host) {
		a = s.Agent
	} else if s.Agents != nil {
		a = s.Agents.Agent(host)
	}
	if a == nil {
		return noAgent
	}
	return a
}

func (s *Server) last(host string) *lastState {
	s.liveLock.Lock()
	defer s.liveLock.Unlock()
	l := s.lives[host]
	if l == nil {
		l = &lastState{}
		s.lives[host] = l
	}
	return l
}

// stale makes the next one ask again.
func (s *Server) stale(host string) {
	l := s.last(host)
	l.lock.Lock()
	l.at = time.Time{}
	l.lock.Unlock()
}

// live asks the agent of a host, but not more than once a second.
func (s *Server) live(ctx context.Context, host string, fresh bool) (*agent.State, error) {
	l := s.last(host)
	l.lock.Lock()
	defer l.lock.Unlock()
	if !fresh && time.Since(l.at) < time.Second {
		return l.state, l.err
	}
	// Others wait for this answer too, so it doesn't end with this visitor.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	l.state, l.err = s.agent(ctx, host).State(ctx)
	l.at = time.Now()
	// Without this, everybody would wait again for a connection that hangs.
	if errors.Is(l.err, context.DeadlineExceeded) && s.Agents != nil && !s.isLocal(ctx, host) {
		s.Agents.Drop(host)
	}
	return l.state, l.err
}

// liveOf asks the agent that looks after a device.
func (s *Server) liveOf(ctx context.Context, p store.Peer) (*agent.State, error) {
	i, err := s.Store.Interface(ctx, s.Tenant.ID, p.InterfaceID)
	if err != nil {
		return nil, err
	}
	return s.live(ctx, i.HostID, false)
}

func (s *Server) anyLive(ctx context.Context) bool {
	hs, err := s.hosts(ctx)
	return err == nil && slices.ContainsFunc(hs, func(h store.Host) bool { _, err := s.live(ctx, h.ID, false); return err == nil })
}

// hosts lists the servers to show. This computer only counts if it has an agent, or
// as long as there is no other one.
func (s *Server) hosts(ctx context.Context) ([]store.Host, error) {
	if _, err := s.host(ctx); err != nil {
		return nil, err
	}
	hs, err := s.Store.Hosts(ctx, s.Tenant.ID)
	if err != nil || len(hs) < 2 {
		return hs, err
	}
	is, err := s.Store.Interfaces(ctx, s.Tenant.ID)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(hs, func(h store.Host) bool {
		if h.Remote || slices.ContainsFunc(is, func(i store.Interface) bool { return i.HostID == h.ID }) {
			return false
		}
		_, err := s.live(ctx, h.ID, false)
		return err != nil
	}), nil
}

// pickHost finds the server that somebody chose. With only one, nobody has to.
func (s *Server) pickHost(ctx context.Context, id string) (store.Host, error) {
	hs, err := s.hosts(ctx)
	if err != nil {
		return store.Host{}, err
	}
	if id == "" {
		if len(hs) == 1 {
			return hs[0], nil
		}
		return store.Host{}, invalid("host_id", "required")
	}
	n := slices.IndexFunc(hs, func(h store.Host) bool { return h.ID == id })
	if n < 0 {
		return store.Host{}, invalid("host_id", "not_one_of")
	}
	return hs[n], nil
}

// ---- agents that call

// AdmitAgent says which server an agent belongs to that proved its key.
func (s *Server) AdmitAgent(ctx context.Context, v agentlink.Visitor) (host, name string, err error) {
	if v.Secret == "" {
		h, err := s.Store.HostByAgent(ctx, s.Tenant.ID, v.Key)
		if errors.Is(err, store.ErrNotFound) {
			return "", "", agentlink.Unknown
		}
		return h.ID, h.Name, err
	}
	h, err := s.Store.JoinHost(ctx, s.Tenant.ID, ids.Hash(v.Secret), v.Key, s.now(), store.Change{ActorType: "system", ActorName: "agent", Address: v.Addr, Action: "host.joined"})
	if errors.Is(err, store.ErrNotFound) {
		return "", "", agentlink.CodeInvalid
	}
	return h.ID, h.Name, err
}

// AgentArrived is called for each new connection.
func (s *Server) AgentArrived(host string) {
	if _, err := s.live(context.Background(), host, true); err != nil {
		slog.Warn("a server is connected, but its agent doesn't answer", "host", host, "error", err)
	}
	s.seen(context.Background())
	s.soon() // what had to wait while it was away
}

// seen notes the last contact, but not every few seconds.
func (s *Server) seen(ctx context.Context) {
	hs, err := s.Store.Hosts(ctx, s.Tenant.ID)
	for _, h := range hs {
		if !h.Remote || h.LastSeen != nil && s.now().Sub(*h.LastSeen) < 5*time.Minute {
			continue
		}
		if _, e := s.live(ctx, h.ID, false); e == nil {
			err = errors.Join(err, s.Store.HostSeen(ctx, s.Tenant.ID, h.ID, s.now()))
		}
	}
	if err != nil {
		slog.Warn("the last contact with a server can't be stored", "error", err)
	}
}

// ---- requests

type hostOut struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Remote      bool            `json:"remote"`
	Joined      bool            `json:"joined"`
	JoinEnd     *time.Time      `json:"join_code_until"`
	LastSeen    *time.Time      `json:"last_seen"`
	Online      bool            `json:"online"`
	Permissions map[string]bool `json:"permissions"`
	Limits      agent.Limits    `json:"limits"`
	Names       []string        `json:"interface_names"`
	Creatable   []string        `json:"creatable_interfaces"`
}

func (s *Server) showHost(ctx context.Context, h store.Host) hostOut {
	o := hostOut{ID: h.ID, Name: h.Name, Remote: h.Remote, Joined: !h.Remote || h.AgentKey != "", LastSeen: h.LastSeen, Names: []string{}, Creatable: []string{},
		Permissions: map[string]bool{"change": false, "logs": false, "debug": false, "ports": false, "guests": false, "interface": false, "key_copy": false, "create": false},
		Limits:      agent.Limits{Ranges: []string{}, Protected: []string{}, Networks: []string{}}}
	if h.JoinEnd != nil && h.JoinEnd.After(s.now()) {
		o.JoinEnd = h.JoinEnd
	}
	st, err := s.live(ctx, h.ID, false)
	if err != nil {
		return o
	}
	o.Online = true
	for k := range o.Permissions {
		o.Permissions[k] = st.Permissions[k]
	}
	o.Limits.Ranges, o.Limits.Protected = append(o.Limits.Ranges, st.Limits.Ranges...), append(o.Limits.Protected, st.Limits.Protected...)
	o.Limits.Networks = append(o.Limits.Networks, st.Limits.Networks...)
	o.Creatable = append(o.Creatable, st.Creatable...)
	for _, i := range st.Interfaces {
		o.Names = append(o.Names, i.Name)
	}
	return o
}

func (s *Server) listHosts(w http.ResponseWriter, r *http.Request, _ *request) error {
	hs, err := s.hosts(r.Context())
	if err != nil {
		return err
	}
	out := []hostOut{}
	for _, h := range hs {
		out = append(out, s.showHost(r.Context(), h))
	}
	return reply(w, r, http.StatusOK, out)
}

// mayAdd: whoever can add a server decides which computers we trust.
func (s *Server) mayAdd(q *request) error {
	if err := s.fresh(q); err != nil {
		return err
	}
	if s.Agents == nil || s.AgentsAddress == "" {
		return problem{Status: http.StatusConflict, Code: "agents_not_enabled"}
	}
	return nil
}

func (s *Server) replyCode(w http.ResponseWriter, r *http.Request, h store.Host, code string) error {
	return reply(w, r, http.StatusCreated, map[string]any{"host": s.showHost(r.Context(), h), "address": s.AgentsAddress, "join_code": code, "expires_at": h.JoinEnd})
}

func (s *Server) addHost(w http.ResponseWriter, r *http.Request, q *request) error {
	var in struct {
		Name string `json:"name"`
	}
	if err := read(r, &in); err != nil {
		return err
	}
	if err := checkName("name", in.Name); err != nil {
		return err
	}
	if err := s.mayAdd(q); err != nil {
		return err
	}
	unlock := s.oneAtATime()
	defer unlock()
	hs, err := s.hosts(r.Context())
	if err != nil {
		return err
	}
	if len(hs) >= maxHosts {
		return problem{Status: http.StatusConflict, Code: "too_many"}
	}
	end := s.now().Add(joinFor).UTC()
	h := store.Host{ID: ids.New(), Name: strings.TrimSpace(in.Name), Remote: true, JoinEnd: &end}
	if err := freeName(hs, h); err != nil {
		return err
	}
	code, secret := s.Agents.NewCode()
	c := by(q.user, q, "host.added", h.ID)
	c.Detail = map[string]any{"name": h.Name}
	if err := s.Store.CreateHost(r.Context(), s.Tenant.ID, h, ids.Hash(secret), end, c); err != nil {
		return err
	}
	return s.replyCode(w, r, h, code)
}

// freeName: two servers with the same name would be mixed up sooner or later.
func freeName(hs []store.Host, h store.Host) error {
	if slices.ContainsFunc(hs, func(o store.Host) bool { return o.ID != h.ID && strings.EqualFold(o.Name, h.Name) }) {
		return invalid("name", "already_exists")
	}
	return nil
}

func (s *Server) hostOf(r *http.Request) (store.Host, error) {
	h, err := s.Store.Host(r.Context(), s.Tenant.ID, r.PathValue("host_id"))
	return h, orNotFound(err)
}

func (s *Server) newJoinCode(w http.ResponseWriter, r *http.Request, q *request) error {
	h, err := s.hostOf(r)
	if err != nil {
		return err
	}
	if err := s.mayAdd(q); err != nil {
		return err
	}
	if !h.Remote {
		return problem{Status: http.StatusConflict, Code: "host_is_local"}
	}
	end := s.now().Add(joinFor).UTC()
	h.JoinEnd = &end
	code, secret := s.Agents.NewCode()
	c := by(q.user, q, "host.new_code", h.ID)
	c.Detail = map[string]any{"name": h.Name}
	if err := s.Store.NewJoinCode(r.Context(), s.Tenant.ID, h.ID, ids.Hash(secret), end, c); err != nil {
		return orNotFound(err)
	}
	return s.replyCode(w, r, h, code)
}

func (s *Server) renameHost(w http.ResponseWriter, r *http.Request, q *request) error {
	var in struct {
		Name string `json:"name"`
	}
	if err := read(r, &in); err != nil {
		return err
	}
	if err := checkName("name", in.Name); err != nil {
		return err
	}
	h, err := s.hostOf(r)
	if err != nil {
		return err
	}
	hs, err := s.hosts(r.Context())
	if err != nil {
		return err
	}
	h.Name = strings.TrimSpace(in.Name)
	if err := freeName(hs, h); err != nil {
		return err
	}
	c := by(q.user, q, "host.renamed", h.ID)
	c.Detail = map[string]any{"name": h.Name}
	if err := s.Store.RenameHost(r.Context(), s.Tenant.ID, h.ID, h.Name, c); err != nil {
		return orNotFound(err)
	}
	return reply(w, r, http.StatusOK, s.showHost(r.Context(), h))
}

// deleteHost only forgets the server. Its tunnels aren't touched.
func (s *Server) deleteHost(w http.ResponseWriter, r *http.Request, q *request) error {
	h, err := s.hostOf(r)
	if err != nil {
		return err
	}
	if err := s.fresh(q); err != nil {
		return err
	}
	if !h.Remote {
		return problem{Status: http.StatusConflict, Code: "host_is_local"}
	}
	unlock := s.oneAtATime()
	defer unlock()
	c := by(q.user, q, "host.removed", h.ID)
	c.Detail = map[string]any{"name": h.Name}
	if err := s.Store.DeleteHost(r.Context(), s.Tenant.ID, h.ID, c); errors.Is(err, store.ErrConflict) {
		return problem{Status: http.StatusConflict, Code: "host_has_interfaces"}
	} else if err != nil {
		return orNotFound(err)
	}
	if s.Agents != nil {
		s.Agents.Drop(h.ID)
	}
	s.liveLock.Lock()
	delete(s.lives, h.ID)
	s.liveLock.Unlock()
	w.WriteHeader(http.StatusNoContent)
	return nil
}
