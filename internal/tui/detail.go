// SPDX-License-Identifier: MPL-2.0

package tui

import (
	"context"
	"net/http"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"hidvedo/internal/client"
)

// detail shows one device.
type detail struct {
	a       *App
	p       client.Peer
	owner   string
	names   map[string]string // of services and networks
	iface   client.Interface
	elapsed int
}

func (d *detail) title() string { return d.p.Name }

func (d *detail) start() tea.Cmd {
	a := d.a
	cmds := []tea.Cmd{d.load()}
	if a.admin() && d.names == nil {
		cmds = append(cmds, ask(a, d, func(ctx context.Context) (facts, error) { return getFacts(ctx, a.Client), nil }, func(f facts, _ error) tea.Cmd {
			d.names = map[string]string{}
			for _, s := range f.services {
				d.names[s.ID] = s.Name
			}
			for _, n := range f.networks {
				d.names[n.ID] = n.Name
			}
			d.iface = f.iface(d.p.InterfaceID)
			return nil
		}))
	}
	return tea.Batch(cmds...)
}

func (d *detail) load() tea.Cmd {
	return ask(d.a, d, func(ctx context.Context) (client.Peer, error) {
		return client.Get[client.Peer](ctx, d.a.Client, "/peers/"+d.p.ID)
	}, func(p client.Peer, err error) tea.Cmd {
		if err == nil {
			d.p = p
		}
		return d.a.news(err)
	})
}

func (d *detail) tick() tea.Cmd {
	if d.elapsed++; d.elapsed%2 != 0 {
		return nil
	}
	return d.load()
}

func (d *detail) off() bool { return d.p.State == "paused" || d.p.State == "expired" }

func (d *detail) keys() []string {
	a, k := d.a, []string{}
	if d.p.Profile.Stored {
		k = append(k, "s", a.T("tu_h_profile"))
	}
	if d.off() {
		k = append(k, "r", a.T("resume"))
	} else {
		k = append(k, "p", a.T("pause"))
	}
	if d.imported() {
		k = append(k, "i", a.T("imported_it"))
	}
	if a.admin() {
		if d.p.Profile.Stored && !d.off() {
			k = append(k, "l", a.T("tu_h_link"))
		}
		if !d.off() {
			k = append(k, "k", a.T("new_key"))
		}
		k = append(k, "d", a.T("remove"))
	}
	return append(k, "esc", a.T("tu_h_back"))
}

// imported says whether somebody can tell us that the new profile is on the device.
func (d *detail) imported() bool { return d.p.Profile.NeedsImport && d.p.Profile.Version > 0 }

func (d *detail) update(m tea.Msg) tea.Cmd {
	a, path := d.a, "/peers/"+d.p.ID
	k, _ := m.(tea.KeyPressMsg)
	changed := func(note string) func(client.Peer) tea.Cmd {
		return func(p client.Peer) tea.Cmd {
			d.p, a.note = p, note
			return nil
		}
	}
	switch key := k.String(); {
	case key == "esc" || key == "q":
		return a.back()
	case key == "s" && d.p.Profile.Stored:
		return a.open(&handover{a: a, p: d.p, iface: d.iface})
	case key == "p" && !d.off():
		return a.open(&sure{a: a, what: a.T("pause"), of: d.p.Name, why: a.T("pause_h"), do: func() tea.Cmd {
			return act(a, d, http.MethodPost, path+"/pause", nil, changed(""))
		}})
	case key == "r" && d.off():
		return act(a, d, http.MethodPost, path+"/resume", nil, changed(a.T("resume_h")))
	case key == "i" && d.imported():
		return act(a, d, http.MethodPost, path+"/profile/confirm", map[string]int{"version": d.p.Profile.Version}, func(any) tea.Cmd { return d.load() })
	case !a.admin():
	case key == "l" && d.p.Profile.Stored && !d.off():
		return a.open(newLink(a, d.p))
	case key == "k" && !d.off():
		return a.open(newRekey(a, d.p))
	case key == "d":
		return a.open(&sure{a: a, what: a.T("remove"), of: d.p.Name, why: a.T("remove_h"), do: func() tea.Cmd {
			return act(a, d, http.MethodDelete, path, nil, func(any) tea.Cmd { return a.back() })
		}})
	}
	return nil
}

func (d *detail) view(w int) (out []string, _ int) {
	a, p := d.a, d.p
	s, style, on := a.state(p)
	out = append(out, dot(style, on)+" "+style.Render(s), "")
	if p.Profile.NeedsImport {
		r := []string{}
		for _, x := range p.Profile.Reasons {
			r = append(r, a.T("r_"+x))
		}
		out = append(out, styled(yellow, wrap(a.T("need_new", "reasons", strings.Join(r, ", ")), w))...)
		if p.Profile.Version == 0 && d.iface.PublicKey != "" {
			out = append(out, wrap(a.T("need_old"), w)...)
			out = append(out, "PublicKey = "+d.iface.PublicKey, "Endpoint = "+d.iface.Endpoint)
		}
		out = append(out, "")
	}
	rows := [][2]string{{"kind", a.T(p.Kind)}}
	if d.owner != "" {
		rows = append(rows, [2]string{"owner", d.owner})
	}
	if a.admin() {
		rows = append(rows, [2]string{"reach", d.reach()})
	}
	rows = append(rows, [2]string{"address", short(p.Addresses)})
	if len(p.Behind) > 0 {
		rows = append(rows, [2]string{"behind", strings.Join(p.Behind, ", ")})
	}
	at := a.T("at_db")
	switch {
	case !p.Profile.Stored || p.KeyOrigin == "device":
		at = a.T("at_device")
	case p.Profile.SecretPath != nil:
		at = a.T("at_manager", "path", *p.Profile.SecretPath)
	}
	end := a.T("never")
	if p.ExpiresAt != nil {
		end = date(*p.ExpiresAt)
	}
	rows = append(rows, [2]string{"key_at", at}, [2]string{"pubkey", p.PublicKey}, [2]string{"expires", end})
	out = append(out, a.table(rows, w)...)
	if p.Profile.Version == 0 {
		out = append(out, "")
		out = append(out, styled(soft, wrap(a.T("prof_imported"), w))...)
	}
	return out, -1
}

func (d *detail) reach() string {
	a, p := d.a, d.p
	if p.Access == nil {
		return a.T("unknown_reach")
	}
	s := a.T("all")
	if p.Access.Mode != "everything" {
		n := []string{}
		for _, id := range append(append([]string{}, p.Access.ServiceIDs...), p.Access.NetworkIDs...) {
			if d.names[id] == "" {
				n = append(n, "…")
			} else {
				n = append(n, d.names[id])
			}
		}
		s = strings.Join(n, ", ")
	}
	if p.HeldBack != nil {
		key := map[bool]string{true: "held", false: "not_held"}[*p.HeldBack] + map[string]string{"guest": "", "network": "_net"}[p.Kind]
		if p.Kind != "guest" && p.Kind != "network" {
			key += "_dev"
		}
		s += "\n" + a.T(key)
	}
	return s
}

// table shows names (keys of texts) and values.
func (a *App) table(rows [][2]string, w int) (out []string) {
	wide := 0
	for _, r := range rows {
		wide = max(wide, ansi.StringWidth(a.T(r[0])))
	}
	for _, r := range rows {
		label := a.T(r[0])
		for i, l := range wrap(r[1], w-wide-2) {
			if i > 0 {
				label = ""
			}
			out = append(out, soft.Render(label+strings.Repeat(" ", wide-ansi.StringWidth(label)))+"  "+l)
		}
	}
	return out
}

// facts are what the forms choose from. What an API token may not see is missing.
type facts struct {
	interfaces []client.Interface
	hosts      []client.Host
	services   []client.Service
	networks   []client.Network
	owners     map[client.Owner]string
	store      string // where keys are stored, "none" for nowhere
}

func getFacts(ctx context.Context, c *client.Client) (f facts) {
	f.interfaces, _ = client.Get[[]client.Interface](ctx, c, "/interfaces")
	f.hosts, _ = client.Get[[]client.Host](ctx, c, "/hosts")
	f.services, _ = client.Get[[]client.Service](ctx, c, "/services")
	f.networks, _ = client.Get[[]client.Network](ctx, c, "/networks")
	return f
}

func (f facts) iface(id string) client.Interface {
	for _, i := range f.interfaces {
		if i.ID == id {
			return i
		}
	}
	return client.Interface{}
}

// status shows whether each part works.
type status struct {
	a       *App
	s       client.Status
	elapsed int
}

func (s *status) title() string  { return s.a.T("nav_status") }
func (s *status) keys() []string { return []string{"esc", s.a.T("tu_h_back")} }

func (s *status) start() tea.Cmd {
	return ask(s.a, s, func(ctx context.Context) (client.Status, error) {
		return client.Get[client.Status](ctx, s.a.Client, "/status")
	}, func(x client.Status, err error) tea.Cmd {
		if err == nil {
			s.s = x
		}
		return s.a.news(err)
	})
}

func (s *status) tick() tea.Cmd {
	if s.elapsed++; s.elapsed%7 != 0 {
		return nil
	}
	return s.start()
}

func (s *status) update(m tea.Msg) tea.Cmd {
	if k, _ := m.(tea.KeyPressMsg); k.String() == "esc" || k.String() == "q" {
		return s.a.back()
	}
	return nil
}

func (s *status) view(w int) (out []string, _ int) {
	a := s.a
	if s.s.Version == "" {
		return []string{a.T("load")}, -1
	}
	for _, p := range s.s.Parts {
		style := soft
		switch p.State {
		case "ok":
			style = green
		case "warning":
			style = yellow
		case "error":
			style = red
		}
		name := a.T("p_" + p.Name)
		if p.Server != "" {
			name += " · " + oneLine(p.Server)
		}
		out = append(out, dot(style, p.State == "ok")+" "+bold.Render(name)+"  "+style.Render(a.T(p.State)))
		if p.Notice != nil {
			t := a.reason(p.Notice.Code, p.Notice.Detail, p.Notice.Params)
			if p.Notice.Code == "change_not_permitted" { // the full text names a command
				t, _, _ = strings.Cut(a.T("by_hand_t"), ".")
				t += "."
			}
			for _, l := range wrap(t, w-2) {
				out = append(out, "  "+l)
			}
		}
		out = append(out, "")
	}
	return append(out, soft.Render("HídVédő "+s.s.Version)), -1
}
