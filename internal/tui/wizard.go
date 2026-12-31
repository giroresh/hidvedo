// SPDX-License-Identifier: MPL-2.0

package tui

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"hidvedo/internal/client"
	"hidvedo/internal/profile"
)

// wizard connects a new device, with the same steps as the web page.
type wizard struct {
	a     *App
	f     facts
	steps []*form
	step  int
	ready bool
}

func newWizard(a *App) *wizard { return &wizard{a: a} }

func (z *wizard) title() string {
	n := min(z.step, 2) + 1
	return fmt.Sprintf("%s · %d/4 %s", z.a.T("connect_new"), n, z.a.T(fmt.Sprint("s", n)))
}
func (z *wizard) tick() tea.Cmd { return nil }

func formKeys(a *App) []string {
	return []string{"↑↓", a.T("tu_h_move"), "enter", a.T("tu_h_pick"), "esc", a.T("tu_h_back")}
}
func (z *wizard) keys() []string { return formKeys(z.a) }

func (z *wizard) start() tea.Cmd {
	if z.ready {
		return nil
	}
	a := z.a
	return ask(a, z, func(ctx context.Context) (f facts, err error) {
		f = getFacts(ctx, a.Client)
		if f.interfaces == nil { // here it is needed
			_, err = client.Get[[]client.Interface](ctx, a.Client, "/interfaces")
			return f, err
		}
		f.store = storage(ctx, a.Client)
		f.owners, _ = owners(ctx, a.Client)
		return f, nil
	}, func(f facts, err error) tea.Cmd {
		if err != nil {
			return a.fail(err)
		}
		if len(f.interfaces) == 0 {
			a.wrong = a.T("open_interface")
			return nil
		}
		z.f, z.ready = f, true
		z.build()
		return nil
	})
}

func storage(ctx context.Context, c *client.Client) string {
	s, _ := client.Get[struct{ Mode string }](ctx, c, "/settings/secret-store") // not with an API token
	return s.Mode
}

func (z *wizard) build() {
	a := z.a
	kinds := &group{id: "kind", label: a.T("q1"), hint: a.T("tu_web_net"), kind: radio}
	for _, k := range []string{"phone", "computer", "server", "guest"} {
		kinds.options = append(kinds.options, option{k, a.T(k), a.T(k + "_d")})
	}
	owner := &group{id: "owner.id", label: a.T("owner"), kind: pick}
	me := client.Owner{Type: "user", ID: a.me.ID}
	names := z.f.owners
	if len(names) == 0 && a.me.ID != "" {
		names = map[client.Owner]string{me: a.me.Name}
	}
	for o, n := range names {
		if o.Type == "group" {
			n = a.T("group_of", "name", n)
		}
		owner.options = append(owner.options, option{o.Type + ":" + o.ID, n, ""})
		if o == me {
			owner.chosen = o.Type + ":" + o.ID
		}
	}
	byName(a, owner.options, func(o option) string { return o.title })
	iface := &group{id: "interface_id", label: a.T("iface"), kind: pick, hidden: func() bool { return len(z.f.interfaces) < 2 }}
	for _, i := range z.f.interfaces {
		n := i.Name
		if len(z.f.hosts) > 1 {
			for _, h := range z.f.hosts {
				if h.ID == i.HostID {
					n += " · " + h.Name
				}
			}
		}
		iface.options = append(iface.options, option{i.ID, n, ""})
	}
	iface.chosen = iface.options[0].id
	until := field("expires_at", a.T("expires"), a.T("tu_date"), "")
	what := &form{groups: []*group{kinds, field("name", a.T("name"), a.T("name_h"), ""), owner, iface, until}, button: a.T("next")}

	reach := &form{groups: reachGroups(a, z.f.services, func() string { return z.f.iface(iface.chosen).HostID }), button: a.T("next")}
	reach.groups = append(reach.groups, &group{id: "enforce", kind: ticks, ticked: map[string]bool{}, options: []option{{"enforce", a.T("enforce"), a.T("enforce_d")}}, hidden: func() bool { return kinds.chosen == "guest" }})
	z.steps = []*form{what, reach, {groups: keyGroups(a, z.f.store == "none"), button: a.T("next")}}
}

// reachGroups ask what a device may reach.
func reachGroups(a *App, all []client.Service, host func() string) []*group {
	mode := &group{id: "access", label: a.T("q2"), kind: radio, chosen: "selected", options: []option{{"selected", a.T("selected"), a.T("selected_d")}, {"everything", a.T("all"), a.T("all_d")}}}
	out := []*group{mode}
	// Services belong to a server, so each server has its own list.
	hosts := map[string]*group{}
	for _, s := range byName(a, all, func(s client.Service) string { return s.Name }) {
		g := hosts[s.HostID]
		if g == nil {
			g = &group{id: "services", label: a.T("services"), kind: ticks, ticked: map[string]bool{}, hidden: func() bool { return mode.chosen != "selected" || host() != s.HostID }}
			hosts[s.HostID] = g
			out = append(out, g)
		}
		g.options = append(g.options, option{s.ID, s.Name, fmt.Sprintf("%s, %s %d", s.Address, strings.ToUpper(s.Protocol), s.Port)})
	}
	return out
}

// access reads the answer. ok is false if nothing is chosen.
func (f *form) access() (x client.Access, ok bool) {
	x.Mode = f.get("access").chosen
	for _, g := range f.groups {
		if g.id == "services" && !g.hidden() {
			x.ServiceIDs = append(x.ServiceIDs, g.all()...)
		}
	}
	return x, x.Mode == "everything" || len(x.ServiceIDs) > 0
}

// keyGroups ask who makes the key. none: keys are never stored.
func keyGroups(a *App, none bool) []*group {
	k := &group{id: "key.origin", label: a.T("q3"), kind: radio, chosen: "server", options: []option{{"server", a.T("k_server"), a.T("k_server_d")}, {"device", a.T("k_device"), a.T("k_device_d")}}}
	if none {
		k.chosen, k.options[0] = "browser", option{"browser", a.T("tu_here"), a.T("k_browser_d")}
	}
	pub := field("key.public_key", a.T("pubkey"), a.T("pubkey_h"), "")
	pub.hidden = func() bool { return k.chosen != "device" }
	return []*group{k, pub}
}

var aKey = regexp.MustCompile(`^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$`)

// key turns the answer into what the server needs. private stays here.
func (f *form) key(a *App) (in map[string]any, private string, ok bool) {
	in = map[string]any{"origin": f.get("key.origin").chosen}
	switch in["origin"] {
	case "browser":
		p, public, err := profile.NewKeys()
		if err != nil {
			a.wrong = err.Error()
			return nil, "", false
		}
		in["public_key"], private = public, p
	case "device":
		g := f.get("key.public_key")
		if !aKey.MatchString(g.value()) {
			g.wrong = a.T("e_not_a_key")
			f.jump(g.id)
			return nil, "", false
		}
		in["public_key"] = g.value()
	}
	return in, private, true
}

// noStorage changes the question if the server says that it stores no keys. With an
// API token, that isn't known before.
func (f *form) noStorage(a *App, err error) {
	e, ok := err.(*client.Error)
	if ok && slices.ContainsFunc(e.Fields, func(x client.Field) bool { return x.Code == "key_storage_disabled" }) {
		f.groups = append(slices.DeleteFunc(f.groups, func(g *group) bool { return strings.HasPrefix(g.id, "key.") }), keyGroups(a, true)...)
		f.jump("key.origin")
	}
}

func (z *wizard) view(w int) ([]string, int) {
	if !z.ready {
		return []string{z.a.T("load")}, -1
	}
	out, focus := z.steps[z.step].view(w)
	if z.step == 1 && len(z.f.services) == 0 {
		out = append(append(out, ""), styled(soft, wrap(z.a.T("no_services"), w))...)
	}
	return out, focus
}

func (z *wizard) update(m tea.Msg) tea.Cmd {
	a := z.a
	if k, _ := m.(tea.KeyPressMsg); k.String() == "esc" {
		if z.step == 0 {
			return a.back()
		}
		z.step--
		a.wrong = ""
		return nil
	}
	if !z.ready {
		return nil
	}
	f := z.steps[z.step]
	send, cmd := f.update(m)
	if !send {
		return cmd
	}
	a.wrong = ""
	bad := func(id, text string) tea.Cmd {
		f.get(id).wrong = a.T(text)
		f.jump(id)
		return nil
	}
	what := z.steps[0]
	switch z.step {
	case 0:
		if what.get("kind").chosen == "" {
			return bad("kind", "e_required")
		}
		if what.get("name").value() == "" {
			return bad("name", "e_required")
		}
		until := what.get("expires_at")
		if until.value() == "" && what.get("kind").chosen == "guest" {
			until.input.SetValue(a.now().AddDate(0, 0, 7).Format(time.DateOnly))
			f.jump("expires_at") // seen before it counts
			return nil
		}
		if _, ok := end(until.value()); !ok {
			return bad("expires_at", "tu_date")
		}
		z.step++
		return nil
	case 1:
		if _, ok := f.access(); !ok {
			return bad("access", "e_nothing_chosen")
		}
		z.step++
		return nil
	}
	key, private, ok := f.key(a)
	if !ok {
		return nil
	}
	access, _ := z.steps[1].access()
	until, _ := end(what.get("expires_at").value())
	in := map[string]any{"interface_id": what.get("interface_id").chosen, "kind": what.get("kind").chosen, "name": what.get("name").value(), "access": access, "key": key, "expires_at": until}
	if t, id, ok := strings.Cut(what.get("owner.id").chosen, ":"); ok {
		in["owner"] = client.Owner{Type: t, ID: id}
	} else if o := what.get("owner.id").options; len(o) > 0 {
		t, id, _ := strings.Cut(o[0].id, ":")
		in["owner"] = client.Owner{Type: t, ID: id}
	}
	if e := z.steps[1].get("enforce"); !e.hidden() && e.ticked["enforce"] {
		in["enforce"] = true
	}
	iface := z.f.iface(what.get("interface_id").chosen)
	return once(a, z, func(ctx context.Context) (r client.NewPeer, err error) {
		err = a.Client.Do(ctx, http.MethodPost, "/peers", in, &r)
		return r, err
	}, func(r client.NewPeer, err error) tea.Cmd {
		if err != nil {
			f.noStorage(a, err)
			for n, s := range z.steps {
				if s.place(a, err) {
					z.step = n
					return nil
				}
			}
			return a.fail(err)
		}
		return a.replace(newHandover(a, r, private, iface))
	})
}

// end is the last moment of a day, or nil for never.
func end(day string) (*time.Time, bool) {
	if day == "" {
		return nil, true
	}
	t, err := time.ParseInLocation(time.DateOnly, day, time.Local)
	t = time.Date(t.Year(), t.Month(), t.Day(), 23, 59, 59, 0, time.Local)
	return &t, err == nil
}

// rekey gives a device a new key.
type rekey struct {
	a *App
	p client.Peer
	f *form
	i client.Interface
}

func newRekey(a *App, p client.Peer) *rekey { return &rekey{a: a, p: p} }

func (r *rekey) title() string  { return r.a.T("new_key") + ": " + r.p.Name }
func (r *rekey) keys() []string { return formKeys(r.a) }
func (r *rekey) tick() tea.Cmd  { return nil }
func (r *rekey) start() tea.Cmd {
	a := r.a
	if r.f != nil {
		return nil
	}
	return ask(a, r, func(ctx context.Context) (facts, error) {
		f := getFacts(ctx, a.Client)
		f.store = storage(ctx, a.Client)
		return f, nil
	}, func(f facts, _ error) tea.Cmd {
		r.i = f.iface(r.p.InterfaceID)
		r.f = &form{button: a.T("new_key")}
		if r.p.Access == nil { // imported, so nobody has said it yet
			r.f.groups = reachGroups(a, f.services, func() string { return r.i.HostID })
		}
		r.f.groups = append(r.f.groups, keyGroups(a, f.store == "none")...)
		return nil
	})
}

func (r *rekey) view(w int) ([]string, int) {
	if r.f == nil {
		return []string{r.a.T("load")}, -1
	}
	out := append(wrap(r.a.T("new_key_h"), w), "")
	l, focus := r.f.view(w)
	return append(out, l...), len(out) + focus
}

func (r *rekey) update(m tea.Msg) tea.Cmd {
	a := r.a
	if k, _ := m.(tea.KeyPressMsg); k.String() == "esc" {
		return a.back()
	}
	if r.f == nil {
		return nil
	}
	send, cmd := r.f.update(m)
	if !send {
		return cmd
	}
	in, private, ok := r.f.key(a)
	if !ok {
		return nil
	}
	if r.p.Access == nil {
		access, ok := r.f.access()
		if !ok {
			r.f.get("access").wrong = a.T("e_nothing_chosen")
			r.f.jump("access")
			return nil
		}
		in["access"] = access
	}
	return once(a, r, func(ctx context.Context) (k client.NewKey, err error) {
		err = a.Client.Do(ctx, http.MethodPost, "/peers/"+r.p.ID+"/replace-key", in, &k)
		return k, err
	}, func(k client.NewKey, err error) tea.Cmd {
		if err != nil {
			r.f.noStorage(a, err)
			if r.f.place(a, err) {
				return nil
			}
			return a.fail(err)
		}
		return a.replace(newHandover(a, client.NewPeer{Peer: k.Peer, ProfileOnce: k.ProfileOnce}, private, r.i))
	})
}

// link hands a profile over to somebody without an account.
type link struct {
	quiet
	a    *App
	p    client.Peer
	f    *form
	made *client.NewLink
}

func newLink(a *App, p client.Peer) *link {
	g := &group{id: "days", label: a.T("ln_valid"), kind: radio, chosen: "1", options: []option{{"1", a.T("ln_day"), ""}, {"3", a.T("ln_days", "n", 3), ""}, {"7", a.T("ln_days", "n", 7), ""}}}
	return &link{a: a, p: p, f: &form{groups: []*group{g}, button: a.T("ln_make")}}
}

func (l *link) title() string { return l.a.T("tu_h_link") + ": " + l.p.Name }
func (l *link) keys() []string {
	if l.made != nil {
		return []string{"c", l.a.T("tu_h_copy"), "esc", l.a.T("tu_h_back")}
	}
	return formKeys(l.a)
}

func (l *link) view(w int) (out []string, focus int) {
	a := l.a
	if l.made == nil {
		out = append(wrap(a.T("ln_intro"), w), "")
		x, focus := l.f.view(w)
		return append(out, x...), len(out) + focus
	}
	out = append(wrap(a.T("ln_made", "at", date(l.made.Link.ExpiresAt)), w), "")
	out = append(out, hard(l.made.URL, w)...)
	out = append(append(out, ""), wrap(a.T("ln_code"), w)...)
	out = append(out, "", bold.Render(l.made.Code))
	if !l.made.Outside {
		out = append(append(out, ""), styled(soft, wrap(a.T("ln_inside"), w))...)
	}
	return out, -1
}

func (l *link) update(m tea.Msg) tea.Cmd {
	a := l.a
	k, _ := m.(tea.KeyPressMsg)
	if k.String() == "esc" {
		return a.back()
	}
	if l.made != nil {
		if k.String() == "c" {
			a.note = a.T("tu_copied")
			return tea.SetClipboard(l.made.URL)
		}
		return nil
	}
	send, cmd := l.f.update(m)
	if !send {
		return cmd
	}
	days := map[string]int{"1": 1, "3": 3, "7": 7}[l.f.get("days").chosen]
	return act(a, l, http.MethodPost, "/peers/"+l.p.ID+"/share-links", map[string]int{"valid_for_seconds": days * 86_400}, func(n client.NewLink) tea.Cmd {
		l.made = &n
		return nil
	})
}
