// SPDX-License-Identifier: MPL-2.0

// Package tui is HídVédő in the terminal. It only uses the API, like the web page.
package tui

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"hidvedo/internal/client"
	"hidvedo/web/locales"
)

var (
	bold   = lipgloss.NewStyle().Bold(true)
	soft   = lipgloss.NewStyle().Faint(true)
	green  = lipgloss.NewStyle().Foreground(lipgloss.Green)
	yellow = lipgloss.NewStyle().Foreground(lipgloss.Yellow)
	red    = lipgloss.NewStyle().Foreground(lipgloss.Red)
	marked = lipgloss.NewStyle().Reverse(true)
)

const every = 2 * time.Second // how often a screen may look for news

// A screen is what fills the window. Screens lie on top of each other.
type screen interface {
	title() string
	start() tea.Cmd         // it is shown, for the first time or again
	tick() tea.Cmd          // some time has passed
	update(tea.Msg) tea.Cmd // keys and pasted text
	view(width int) (lines []string, focus int)
	keys() []string // key and meaning in turn
}

type entry struct {
	screen
	offset int // first line that is visible
}

// Options say how the program was started.
type Options struct {
	Client   *client.Client
	Language string // empty: the one of the person or of the system
	System   string // language of the system
	Remember func(fingerprint string) error
	Folder   string // for saved profiles
}

// App is the whole program.
type App struct {
	Options
	locales.Texts
	me          client.User
	stack       []*entry
	w, h        int
	note, wrong string
	lost        string // the error of the last look for news
	acting      bool   // a request that changes something is on its way
	now         func() time.Time
}

// New makes the program. If the client has a token, there is no login.
func New(o Options) *App {
	a := &App{Options: o, Texts: locales.Pick(o.Language, o.System), w: 80, h: 24, now: time.Now}
	if o.Client.ByToken() {
		a.enter(client.User{Role: "admin"})
	} else {
		a.stack = []*entry{{screen: newLogin(a)}}
	}
	return a
}

// enter is called after a login. The same person comes back to where they were.
func (a *App) enter(me client.User) {
	if len(a.stack) > 1 && a.me == me {
		a.stack = a.stack[:len(a.stack)-1]
		return
	}
	a.me = me
	if a.Options.Language == "" && me.Language != "" {
		a.Texts = locales.Pick(me.Language)
	}
	a.stack = []*entry{{screen: &list{a: a}}}
}

func (a *App) admin() bool { return a.me.Role == "admin" }
func (a *App) top() *entry { return a.stack[len(a.stack)-1] }

func (a *App) open(s screen) tea.Cmd {
	a.note, a.wrong = "", ""
	a.stack = append(a.stack, &entry{screen: s})
	return s.start()
}

// back closes the uppermost screen.
func (a *App) back() tea.Cmd {
	a.note, a.wrong = "", ""
	if len(a.stack) > 1 {
		a.stack = a.stack[:len(a.stack)-1]
	}
	return a.top().start()
}

// replace opens a screen instead of the uppermost one.
func (a *App) replace(s screen) tea.Cmd {
	a.stack = a.stack[:len(a.stack)-1]
	return a.open(s)
}

type (
	tickMsg  struct{}
	replyMsg struct {
		to     screen
		done   func() tea.Cmd
		acting bool
	}
)

// ask does something that takes time. done runs later, and only if the screen is
// still there.
func ask[T any](a *App, to screen, work func(context.Context) (T, error), done func(T, error) tea.Cmd) tea.Cmd {
	return func() tea.Msg {
		ctx, stop := context.WithTimeout(context.Background(), time.Minute)
		defer stop()
		v, err := work(ctx)
		return replyMsg{to: to, done: func() tea.Cmd { return done(v, err) }}
	}
}

// once is ask for what a key starts. While it runs, no other key starts anything.
func once[T any](a *App, to screen, work func(context.Context) (T, error), done func(T, error) tea.Cmd) tea.Cmd {
	if a.acting {
		return nil
	}
	a.acting, a.note, a.wrong = true, "", ""
	cmd := ask(a, to, work, done)
	return func() tea.Msg {
		m := cmd().(replyMsg)
		m.acting = true
		return m
	}
}

// act sends a request that changes something.
func act[T any](a *App, to screen, method, path string, in any, done func(T) tea.Cmd) tea.Cmd {
	return once(a, to, func(ctx context.Context) (out T, err error) {
		if method == http.MethodDelete {
			return out, a.Client.Do(ctx, method, path, in, nil)
		}
		err = a.Client.Do(ctx, method, path, in, &out)
		return out, err
	}, func(v T, err error) tea.Cmd {
		if err != nil {
			return a.fail(err)
		}
		return done(v)
	})
}

// fail shows an error, or asks for what is missing.
func (a *App) fail(err error) tea.Cmd {
	if u, ok := err.(*client.UnknownCertificate); ok {
		if _, already := a.top().screen.(*certificate); already {
			return nil
		}
		return a.open(&certificate{a: a, u: u})
	}
	code := client.Code(err)
	if _, already := a.top().screen.(*login); !already && (code == "not_logged_in" || code == "login_again_needed" || code == "token_invalid") {
		cmd := a.open(newLogin(a))
		a.wrong = a.explain(err)
		return cmd
	}
	a.wrong = a.explain(err)
	return nil
}

// news is for screens that look regularly. An error goes away when it works again.
func (a *App) news(err error) tea.Cmd {
	if err != nil {
		cmd := a.fail(err)
		a.lost = a.wrong
		return cmd
	}
	if a.wrong == a.lost {
		a.wrong = ""
	}
	a.lost = ""
	return nil
}

// Init starts the first screen.
func (a *App) Init() tea.Cmd { return tea.Batch(a.top().start(), again()) }

func again() tea.Cmd { return tea.Tick(every, func(time.Time) tea.Msg { return tickMsg{} }) }

// Update gets every event.
func (a *App) Update(m tea.Msg) (tea.Model, tea.Cmd) {
	switch m := m.(type) {
	case tea.WindowSizeMsg:
		a.w, a.h = m.Width, m.Height
	case tickMsg:
		return a, tea.Batch(a.top().tick(), again())
	case replyMsg:
		a.acting = a.acting && !m.acting
		if slices.ContainsFunc(a.stack, func(e *entry) bool { return e.screen == m.to }) {
			return a, m.done()
		}
	case tea.KeyPressMsg:
		if m.String() == "ctrl+c" {
			if h, yes := a.top().screen.(*handover); yes && h.unsaved() {
				return a, a.open(&sure{a: a, what: a.T("done"), of: h.p.Name, why: a.T("once"), do: a.quit})
			}
			return a, a.quit()
		}
		if a.acting {
			return a, nil // the answer could be a profile that is shown only once
		}
		if _, focus := a.top().view(a.w); focus < 0 && a.scroll(m.String()) {
			return a, nil
		}
		return a, a.top().update(m)
	case tea.PasteMsg:
		return a, a.top().update(m)
	}
	return a, nil
}

// quit ends the session on the server too.
func (a *App) quit() tea.Cmd {
	if a.Client.ByToken() || a.me.ID == "" {
		return tea.Quit
	}
	return func() tea.Msg {
		ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		a.Client.Do(ctx, http.MethodPost, "/auth/logout", nil, nil) // it also ends by itself
		return tea.Quit()
	}
}

// scroll moves a text that has nothing to choose from.
func (a *App) scroll(key string) bool {
	d := map[string]int{"up": -1, "down": 1, "pgup": -a.room(), "pgdown": a.room(), "home": -1 << 20, "end": 1 << 20}[key]
	if d == 0 {
		return false
	}
	a.top().offset += d // View corrects it
	return true
}

func (a *App) messages() (out []string) {
	if a.note != "" {
		out = append(out, styled(green, wrap(a.note, a.w))...)
	}
	if a.wrong != "" {
		out = append(out, styled(red, wrap(a.wrong, a.w))...)
	}
	return out
}

// room is the number of lines for the screen itself.
func (a *App) room() int { return max(1, a.h-4-len(a.messages())) }

// View draws everything.
func (a *App) View() tea.View {
	e := a.top()
	lines, focus := e.view(a.w)
	room := a.room()
	if focus >= 0 {
		e.offset = min(e.offset, focus)
		e.offset = max(e.offset, focus-room+1)
	}
	e.offset = max(0, min(e.offset, len(lines)-room))
	shown := lines[e.offset:min(len(lines), e.offset+room)]

	who := a.me.Name
	if len(a.stack) == 1 && a.me.Role == "" || a.Client.ByToken() {
		who = a.Client.Host()
	}
	left := "HídVédő · " + oneLine(e.title())
	if a.acting {
		who = "… " + who
	}
	out := []string{bold.Render(ends(left, who, a.w)), ""}
	out = append(out, shown...)
	for len(out) < room+2 {
		out = append(out, "")
	}
	out = append(out, a.messages()...)
	help := []string{}
	for k := e.keys(); len(k) > 1; k = k[2:] {
		help = append(help, bold.Render(k[0])+" "+k[1])
	}
	more := ""
	if e.offset > 0 {
		more += "↑"
	}
	if e.offset+room < len(lines) {
		more += "↓"
	}
	out = append(out, "", ends(strings.Join(help, soft.Render(" · ")), more, a.w))
	for i := range out {
		out[i] = ansi.Truncate(out[i], a.w, "…")
	}
	v := tea.NewView(strings.Join(out, "\n"))
	v.AltScreen, v.WindowTitle = true, "HídVédő"
	return v
}

// ends puts one text at the left end and one at the right.
func ends(left, right string, w int) string {
	left = ansi.Truncate(left, max(0, w-ansi.StringWidth(right)-1), "…")
	return left + strings.Repeat(" ", max(1, w-ansi.StringWidth(left)-ansi.StringWidth(right))) + right
}

func wrap(s string, w int) []string { return strings.Split(ansi.Wrap(s, max(1, w), ""), "\n") }

func styled(s lipgloss.Style, lines []string) []string {
	for i := range lines {
		lines[i] = s.Render(lines[i])
	}
	return lines
}
