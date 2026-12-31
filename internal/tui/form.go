// SPDX-License-Identifier: MPL-2.0

package tui

import (
	"slices"
	"strings"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"

	"hidvedo/internal/client"
)

type kind int

const (
	text  kind = iota
	radio      // one of a few, all visible
	ticks      // any number
	pick       // one of many, only the chosen one is visible
)

type option struct{ id, title, more string }

// A group is one question of a form.
type group struct {
	id, label, hint string
	kind            kind
	input           textinput.Model
	options         []option
	chosen          string
	ticked          map[string]bool
	wrong           string
	hidden          func() bool
}

func field(id, label, hint, value string) *group {
	in := textinput.New()
	in.Prompt = ""
	in.CharLimit = 2000
	s := in.Styles()
	s.Cursor.Blink = false
	in.SetStyles(s)
	in.SetValue(value)
	return &group{id: id, label: label, hint: hint, input: in}
}

func secret(id, label, hint string) *group {
	g := field(id, label, hint, "")
	g.input.EchoMode = textinput.EchoPassword
	return g
}

func (g *group) value() string {
	if g.kind == text {
		return strings.TrimSpace(g.input.Value())
	}
	return g.chosen
}

func (g *group) all() (out []string) {
	for _, o := range g.options {
		if g.ticked[o.id] {
			out = append(out, o.id)
		}
	}
	return out
}

func (g *group) at() int {
	return max(0, slices.IndexFunc(g.options, func(o option) bool { return o.id == g.chosen }))
}

type form struct {
	groups []*group
	button string
	cur    int
}

// spot is a line that can be chosen. Without a group it is the button.
type spot struct {
	g *group
	n int
}

func (f *form) spots() (out []spot) {
	for _, g := range f.groups {
		if g.hidden != nil && g.hidden() {
			continue
		}
		if g.kind == text || g.kind == pick {
			out = append(out, spot{g, 0})
			continue
		}
		for n := range g.options {
			out = append(out, spot{g, n})
		}
	}
	return append(out, spot{})
}

func (f *form) get(id string) *group {
	for _, g := range f.groups {
		if g.id == id {
			return g
		}
	}
	return &group{}
}

// move goes to another line and gives it the keyboard.
func (f *form) move(to int) {
	s := f.spots()
	f.cur = max(0, min(to, len(s)-1))
	for i, x := range s {
		if x.g == nil || x.g.kind != text {
			continue
		}
		if i == f.cur {
			x.g.input.Focus()
		} else {
			x.g.input.Blur()
		}
	}
}

// jump goes to a question, for example to a wrong one.
func (f *form) jump(id string) {
	f.move(slices.IndexFunc(f.spots(), func(s spot) bool { return s.g != nil && s.g.id == id }))
}

func (f *form) next() {
	s := f.spots()
	n := f.cur + 1
	for n < len(s) && s[n].g != nil && s[n].g == s[f.cur].g {
		n++
	}
	f.move(n)
}

// update says whether the button was pressed.
func (f *form) update(m tea.Msg) (send bool, cmd tea.Cmd) {
	s := f.spots()
	f.cur = min(f.cur, len(s)-1)
	x := s[f.cur]
	k := ""
	if p, ok := m.(tea.KeyPressMsg); ok {
		k = p.String()
	}
	switch k {
	case "up", "shift+tab":
		f.move(f.cur - 1)
		return
	case "down", "tab":
		f.move(f.cur + 1)
		return
	}
	if x.g == nil {
		return k == "enter" || k == "space", nil
	}
	x.g.wrong = ""
	switch x.g.kind {
	case text:
		if k == "enter" {
			f.next()
			return
		}
		x.g.input, cmd = x.g.input.Update(m)
	case radio:
		if k == "enter" || k == "space" {
			x.g.chosen = x.g.options[x.n].id
			f.next()
		}
	case ticks:
		if k == "enter" || k == "space" {
			id := x.g.options[x.n].id
			x.g.ticked[id] = !x.g.ticked[id]
		}
	case pick:
		n, at := len(x.g.options), x.g.at()
		switch {
		case k == "enter":
			f.next()
		case n == 0:
		case k == "left":
			x.g.chosen = x.g.options[(at+n-1)%n].id
		case k == "right" || k == "space":
			x.g.chosen = x.g.options[(at+1)%n].id
		default: // a letter leads to the next name with it
			for i := 1; i <= n; i++ {
				if o := x.g.options[(at+i)%n]; k != "" && strings.HasPrefix(strings.ToLower(o.title), strings.ToLower(k)) {
					x.g.chosen = o.id
					break
				}
			}
		}
	}
	return
}

// place shows the errors of the server at the questions. It says whether each one
// has a place here.
func (f *form) place(a *App, err error) bool {
	e, ok := err.(*client.Error)
	if !ok || len(e.Fields) == 0 {
		return false
	}
	all := true
	for _, x := range e.Fields {
		found := false
		for _, g := range f.groups {
			if (g.id == x.Field || strings.HasPrefix(g.id, x.Field+".")) && (g.hidden == nil || !g.hidden()) {
				g.wrong, found = a.reason(x.Code, x.Detail, nil), true
				f.jump(g.id)
			}
		}
		all = all && found
	}
	return all
}

func (f *form) view(w int) (lines []string, focus int) {
	s := f.spots()
	f.cur = min(f.cur, len(s)-1)
	add := func(i int, l string) {
		mark := "  "
		if i == f.cur {
			mark, focus = green.Render("▸ "), len(lines)
		}
		lines = append(lines, mark+l)
	}
	var last *group
	for i, x := range s {
		if x.g != last && last != nil {
			lines = append(lines, below(last, w)...)
		}
		first := x.g != last
		last = x.g
		if x.g == nil {
			b := " " + f.button + " "
			if i == f.cur {
				b = marked.Render(b)
			} else {
				b = "[" + strings.TrimSpace(b) + "]"
			}
			add(i, b)
			break
		}
		if first && x.g.label != "" {
			lines = append(lines, styled(bold, wrap(x.g.label, w))...)
		}
		switch x.g.kind {
		case text:
			x.g.input.SetWidth(max(1, w-4))
			add(i, x.g.input.View())
		case pick:
			t := "–"
			if len(x.g.options) > 0 {
				t = oneLine(x.g.options[x.g.at()].title)
			}
			add(i, "‹ "+t+" ›")
		default:
			o := x.g.options[x.n]
			box := "( ) "
			if x.g.kind == ticks {
				box = "[ ] "
			}
			if x.g.kind == radio && x.g.chosen == o.id || x.g.ticked[o.id] {
				box = strings.Replace(box, " ", "x", 1)
			}
			add(i, box+oneLine(o.title))
			if o.more != "" {
				for _, l := range wrap(o.more, w-6) {
					lines = append(lines, "      "+soft.Render(l))
				}
			}
		}
	}
	return lines, focus
}

// below is what stands under a question.
func below(g *group, w int) (out []string) {
	if g.wrong != "" {
		out = styled(red, wrap(g.wrong, w-2))
	} else if g.hint != "" {
		out = styled(soft, wrap(g.hint, w-2))
	}
	for i := range out {
		out[i] = "  " + out[i]
	}
	return append(out, "")
}
