// SPDX-License-Identifier: MPL-2.0

package server

import (
	"context"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"hidvedo/internal/agent"
	"hidvedo/internal/ids"
	"hidvedo/internal/store"
)

// A search for the reason why a device doesn't connect. It lives only in memory;
// the messages stay in the log of the host. Only one at a time: the detailed
// messages concern the whole host.

const nobodyLooks = time.Minute // the page was closed

type diagnosis struct {
	id        string
	peer      store.Peer
	iface     store.Interface
	started   time.Time
	ends      time.Time
	asked     time.Time // last time somebody looked
	debug     bool      // we switched something on
	alreadyOn bool
	state     string // running, finished, stopped
}

type finding struct {
	Code  string   `json:"code"`
	From  string   `json:"from,omitempty"`
	Lines []string `json:"log_lines"`
}

var searchCommands = []string{
	"echo 'module wireguard +p' > /proc/dynamic_debug/control",
	"journalctl -k --since=-10min | grep wireguard",
	"echo 'module wireguard -p' > /proc/dynamic_debug/control",
}

func (d *diagnosis) out(found []finding) map[string]any {
	commands := []string{}
	if d.debug || d.alreadyOn {
		commands = searchCommands
	}
	return map[string]any{"id": d.id, "state": d.state, "ends_at": d.ends.UTC(), "commands": commands, "findings": found, "already_on": d.alreadyOn}
}

func (s *Server) startDiagnosis(w http.ResponseWriter, r *http.Request, q *request) error {
	var in struct {
		Debug   *bool `json:"debug_logging"`
		Seconds *int  `json:"duration_seconds"`
	}
	if err := read(r, &in); err != nil {
		return err
	}
	if in.Debug == nil {
		return invalid("debug_logging", "required")
	}
	length := 2 * time.Minute
	if in.Seconds != nil {
		if length = time.Duration(*in.Seconds) * time.Second; length < 30*time.Second || length > agent.LongestSearch {
			return invalid("duration_seconds", "not_one_of")
		}
	}
	p, i, err := s.peer(r, q)
	if err != nil {
		return err
	}
	if p.State == "paused" || p.State == "expired" {
		return problem{Status: http.StatusConflict, Code: "resume_first"}
	}
	s.searchLock.Lock()
	defer s.searchLock.Unlock()
	s.endSearch(r.Context(), "stopped")
	now := s.now()
	d := &diagnosis{id: ids.New(), peer: p, iface: i, started: now, ends: now.Add(length), asked: now, state: "running"}
	if *in.Debug {
		// First the log: it says who switched it on, also if the answer gets lost.
		c := by(q.user, q, "diagnosis.started", p.ID)
		c.Detail = map[string]any{"name": p.Name, "until": d.ends.UTC()}
		if err := s.Store.Log(r.Context(), s.Tenant.ID, c); err != nil {
			return err
		}
		st, err := s.agent(r.Context(), i.HostID).StartSearch(r.Context(), i.Name, length)
		if err != nil {
			return agentProblem(err)
		}
		d.alreadyOn, d.debug = st.AlreadyOn, !st.AlreadyOn
	}
	s.searching = d
	return reply(w, r, http.StatusAccepted, d.out([]finding{}))
}

// endSearch stops the running search. searchLock must be held.
func (s *Server) endSearch(ctx context.Context, state string) {
	d := s.searching
	if d == nil || d.state != "running" {
		return
	}
	d.state = state
	if d.debug {
		// The agent also does it by itself when the time is over.
		if err := s.agent(ctx, d.iface.HostID).StopSearch(context.WithoutCancel(ctx), d.iface.Name); err != nil {
			slog.Warn("the agent couldn't be told to stop, it stops by itself", "error", err)
		}
	}
}

// endForgotten stops a search if its page was closed.
func (s *Server) endForgotten(ctx context.Context) {
	s.searchLock.Lock()
	defer s.searchLock.Unlock()
	if d := s.searching; d != nil && s.now().Sub(d.asked) > nobodyLooks {
		s.endSearch(ctx, "stopped")
	}
}

func (s *Server) getDiagnosis(w http.ResponseWriter, r *http.Request, _ *request) error {
	s.searchLock.Lock()
	defer s.searchLock.Unlock()
	d := s.searching
	if d == nil || d.id != r.PathValue("diagnosis_id") {
		return notFound
	}
	ctx := r.Context()
	d.asked = s.now()
	st, err := s.live(ctx, d.iface.HostID, false)
	if err != nil {
		return agentProblem(err)
	}
	lines := []string{}
	if st.Permissions["logs"] {
		m, err := s.agent(ctx, d.iface.HostID).Messages(ctx, d.iface.Name, d.started)
		if err != nil {
			return agentProblem(err)
		}
		lines = m.Lines
	}
	found := explainMessages(report(st, d.iface.Name), d, lines)
	if !d.ends.After(s.now()) || found[0].Code == "connected" {
		s.endSearch(ctx, "finished")
	}
	return reply(w, r, http.StatusOK, d.out(found))
}

func (s *Server) stopDiagnosis(w http.ResponseWriter, r *http.Request, _ *request) error {
	s.searchLock.Lock()
	defer s.searchLock.Unlock()
	if s.searching == nil || s.searching.id != r.PathValue("diagnosis_id") {
		return notFound
	}
	s.endSearch(r.Context(), "stopped")
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// from finds the address and port at the end of a message of WireGuard.
var from = regexp.MustCompile(`\(?(\[[0-9a-fA-F:.%]+\]:\d+|\d+\.\d+\.\d+\.\d+:\d+)\)?`)

// explainMessages turns the messages of WireGuard into likely reasons. It never
// returns an empty list. "unknown" means that we don't guess.
func explainMessages(r *agent.Report, d *diagnosis, lines []string) []finding {
	own := ""
	others := map[string]bool{}
	connected := false
	if r != nil && r.Running != nil {
		for _, p := range r.Running.Peers {
			switch {
			case p.PublicKey == d.peer.PublicKey:
				own = p.Endpoint
				connected = p.LastHandshake != nil && !p.LastHandshake.Before(d.started.Truncate(time.Second))
			case p.Endpoint != "":
				others[p.Endpoint] = true
			}
		}
	}
	kinds := []struct{ text, code string }{
		{"Packet has unallowed src IP", "wrong_device_address"},
		{"Invalid MAC of handshake", "wrong_server_key"},
		{"Invalid handshake initiation", "handshake_refused"},
		{"Receiving handshake initiation", "answer_gets_lost"},
	}
	by := map[string]*finding{}
	seen := []string{}
	for _, l := range lines {
		a := ""
		if m := from.FindAllStringSubmatch(l, -1); m != nil {
			a = m[len(m)-1][1]
		}
		if a == "" || others[a] {
			continue // about another device, or about nobody
		}
		seen = append(seen, l)
		for _, k := range kinds {
			// Messages with the number of a peer are only about us if the address is ours.
			if !strings.HasPrefix(l, k.text) || strings.Contains(l, "from peer") && a != own {
				continue
			}
			if by[k.code] == nil {
				by[k.code] = &finding{Code: k.code}
			}
			f := by[k.code]
			f.From = a
			if ap, err := netip.ParseAddrPort(a); err == nil {
				f.From = ap.Addr().String()
			}
			f.Lines = append(f.Lines, l)
		}
	}
	out := []finding{}
	if f := by["wrong_device_address"]; f != nil { // the handshake works, but no data
		out = append(out, *f)
	} else if connected {
		return []finding{{Code: "connected", Lines: []string{}}}
	}
	for _, k := range kinds[1:] {
		if f := by[k.code]; f != nil {
			out = append(out, *f)
		}
	}
	for i := range out {
		out[i].Lines = last(out[i].Lines, 5)
	}
	switch {
	case len(out) > 0:
	case len(seen) > 0:
		out = append(out, finding{Code: "unknown", Lines: last(seen, 20)})
	case d.debug || d.alreadyOn:
		out = append(out, finding{Code: "nothing_arrives", Lines: []string{}})
	default: // without the messages we only know that there is no contact
		out = append(out, finding{Code: "unknown", Lines: []string{}})
	}
	return out
}

func last(l []string, n int) []string { return slices.Clone(l[max(0, len(l)-n):]) }
