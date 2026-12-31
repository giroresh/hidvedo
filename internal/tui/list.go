// SPDX-License-Identifier: MPL-2.0

package tui

import (
	"context"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"hidvedo/internal/client"
)

// list shows all devices that the person may see.
type list struct {
	a       *App
	peers   []client.Peer
	owners  map[client.Owner]string
	drift   []string // interfaces that were changed by hand
	loaded  bool
	at      string // id of the chosen one
	search  *group // while somebody types
	find    string
	elapsed int
}

type overview struct {
	peers  []client.Peer
	owners map[client.Owner]string
	drift  []string
}

func (l *list) title() string {
	if l.a.admin() {
		return l.a.T("nav_devices")
	}
	return l.a.T("mine")
}

func (l *list) start() tea.Cmd {
	l.elapsed = 0
	a := l.a
	return ask(a, l, func(ctx context.Context) (o overview, err error) {
		if o.peers, err = client.All[client.Peer](ctx, a.Client, "/peers"); err != nil || !a.admin() {
			return o, err
		}
		// The rest is an extra: an API token may not be allowed to see it.
		o.owners, _ = owners(ctx, a.Client)
		is, _ := client.Get[[]client.Interface](ctx, a.Client, "/interfaces")
		for _, i := range is {
			if !i.InSync {
				o.drift = append(o.drift, i.Name)
			}
		}
		return o, nil
	}, func(o overview, err error) tea.Cmd {
		cmd := a.news(err)
		if err != nil {
			return cmd
		}
		l.loaded, l.owners, l.drift = true, o.owners, o.drift
		l.peers = byName(a, o.peers, func(p client.Peer) string { return p.Name })
		return nil
	})
}

func owners(ctx context.Context, c *client.Client) (map[client.Owner]string, error) {
	us, err := client.All[client.User](ctx, c, "/users")
	if err != nil {
		return nil, err
	}
	gs, err := client.Get[[]client.Group](ctx, c, "/groups")
	out := map[client.Owner]string{}
	for _, u := range us {
		out[client.Owner{Type: "user", ID: u.ID}] = u.Name
	}
	for _, g := range gs {
		out[client.Owner{Type: "group", ID: g.ID}] = g.Name
	}
	return out, err
}

func (l *list) tick() tea.Cmd {
	if l.elapsed++; l.elapsed%5 != 0 {
		return nil
	}
	return l.start()
}

func (l *list) owner(p client.Peer) string {
	if p.Owner == nil {
		return ""
	}
	return l.owners[*p.Owner]
}

// shown are the devices that fit to the search.
func (l *list) shown() (out []client.Peer) {
	f := strings.ToLower(l.find)
	for _, p := range l.peers {
		if strings.Contains(strings.ToLower(p.Name+"\n"+l.owner(p)+"\n"+strings.Join(p.Addresses, "\n")), f) {
			out = append(out, p)
		}
	}
	return out
}

func (l *list) index(ps []client.Peer) int {
	return max(0, slices.IndexFunc(ps, func(p client.Peer) bool { return p.ID == l.at }))
}

func (l *list) keys() []string {
	a := l.a
	if l.search != nil {
		return []string{"enter", a.T("tu_h_find"), "esc", a.T("cancel")}
	}
	k := []string{"↑↓", a.T("tu_h_move"), "enter", a.T("tu_h_open")}
	if a.admin() {
		k = append(k, "n", a.T("tu_h_new"))
	}
	k = append(k, "/", a.T("tu_h_find"))
	if a.admin() {
		k = append(k, "s", a.T("nav_status"))
	}
	return append(k, "q", a.T("tu_h_quit"))
}

func (l *list) update(m tea.Msg) tea.Cmd {
	k, _ := m.(tea.KeyPressMsg)
	if l.search != nil {
		switch k.String() {
		case "esc":
			l.search, l.find = nil, ""
		case "enter", "down", "up":
			l.search = nil
		default:
			var cmd tea.Cmd
			l.search.input, cmd = l.search.input.Update(m)
			l.find = l.search.value()
			return cmd
		}
		return nil
	}
	ps := l.shown()
	i := l.index(ps)
	switch k.String() {
	case "up", "k":
		i--
	case "down", "j":
		i++
	case "pgup":
		i -= l.a.room()
	case "pgdown":
		i += l.a.room()
	case "home":
		i = 0
	case "end":
		i = len(ps)
	case "esc":
		l.find = ""
	case "/":
		l.search = field("search", "", "", l.find)
		l.search.input.Focus()
	case "q":
		return l.a.quit()
	case "enter":
		if len(ps) > 0 {
			return l.a.open(&detail{a: l.a, p: ps[i], owner: l.owner(ps[i])})
		}
	case "n":
		if l.a.admin() {
			return l.a.open(newWizard(l.a))
		}
	case "s":
		if l.a.admin() {
			return l.a.open(&status{a: l.a})
		}
	}
	if len(ps) > 0 {
		l.at = ps[max(0, min(i, len(ps)-1))].ID
	}
	return nil
}

func (l *list) view(w int) (out []string, focus int) {
	a := l.a
	if !l.loaded {
		return []string{a.T("load")}, 0
	}
	for _, n := range l.drift {
		out = append(out, styled(yellow, wrap(a.T("drift_note", "name", n), w))...)
	}
	if l.search != nil {
		l.search.input.SetWidth(max(1, w-20))
		out = append(out, a.T("search")+": "+l.search.input.View(), "")
	} else if l.find != "" {
		out = append(out, a.T("search")+": "+oneLine(l.find), "")
	}
	ps := l.shown()
	if len(ps) == 0 {
		return append(out, a.T("none_yet")), 0
	}
	// Each column is as wide as its longest text, the name gets what is left.
	rows, wide := [][]string{}, make([]int, 4)
	for _, p := range ps {
		s, _, _ := a.state(p)
		r := []string{oneLine(p.Name), s, short(p.Addresses), oneLine(l.owner(p))}
		for i := range r {
			wide[i] = max(wide[i], min(40, ansi.StringWidth(r[i])))
		}
		rows = append(rows, r)
	}
	columns := 4
	for columns > 2 && 2+sum(wide[:columns])+2*columns > w {
		columns--
	}
	wide[0] = max(8, min(wide[0], w-2-sum(wide[1:columns])-2*columns))
	here := l.index(ps)
	for i, r := range rows {
		_, style, on := a.state(ps[i])
		cells := []string{}
		for c := range columns {
			x := ansi.Truncate(r[c], wide[c], "…")
			x += strings.Repeat(" ", wide[c]-ansi.StringWidth(x))
			switch {
			case i == here && c == 0:
				x = marked.Render(x)
			case c == 1:
				x = style.Render(x)
			}
			cells = append(cells, x)
		}
		if i == here {
			focus = len(out)
		}
		out = append(out, dot(style, on)+" "+strings.Join(cells, "  "))
	}
	return out, focus
}

func sum(n []int) (s int) {
	for _, x := range n {
		s += x
	}
	return s
}
