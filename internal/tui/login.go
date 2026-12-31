// SPDX-License-Identifier: MPL-2.0

package tui

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"hidvedo/internal/client"
)

// quiet is for screens that don't look for news and need nothing at the start.
type quiet struct{}

func (quiet) start() tea.Cmd { return nil }
func (quiet) tick() tea.Cmd  { return nil }

type login struct {
	quiet
	a *App
	form
	code *form // second step
}

func newLogin(a *App) *login {
	l := &login{a: a}
	how := &group{id: "how", label: a.T("tu_how"), kind: radio, chosen: "person", options: []option{{"person", a.T("tu_person"), a.T("tu_person_d")}, {"token", a.T("tu_token"), a.T("tu_token_d")}}}
	person := func() bool { return how.chosen != "person" }
	name, pw, token := field("name", a.T("name"), "", a.me.Name), secret("password", a.T("password"), ""), secret("token", a.T("tu_token_f"), "")
	name.hidden, pw.hidden, token.hidden = person, person, func() bool { return !person() }
	l.form = form{groups: []*group{how, name, pw, token}, button: a.T("login")}
	return l
}

func (l *login) title() string { return l.a.T("login") }

func (l *login) keys() []string {
	return []string{"↑↓", l.a.T("tu_h_move"), "enter", l.a.T("tu_h_pick"), "ctrl+c", l.a.T("tu_h_quit")}
}

func (l *login) view(w int) ([]string, int) {
	f := &l.form
	if l.code != nil {
		f = l.code
	}
	return f.view(w)
}

func (l *login) update(m tea.Msg) tea.Cmd {
	a := l.a
	if l.code != nil {
		if k, ok := m.(tea.KeyPressMsg); ok && k.String() == "esc" {
			l.code = nil
			return nil
		}
		// Enter after the code is enough.
		k, _ := m.(tea.KeyPressMsg)
		send, cmd := l.code.update(m)
		if !send && k.String() != "enter" {
			return cmd
		}
		return l.try(func(ctx context.Context) (client.LoginStep, error) {
			s := client.LoginStep{}
			err := a.Client.Do(ctx, http.MethodPost, "/auth/second-factor", map[string]string{"totp_code": strings.ReplaceAll(l.code.get("code").value(), " ", "")}, &s)
			return s, err
		})
	}
	send, cmd := l.form.update(m)
	if !send {
		return cmd
	}
	if l.get("how").chosen == "token" {
		return l.token(l.get("token").value())
	}
	name, pw := l.get("name").value(), l.get("password").input.Value()
	return l.try(func(ctx context.Context) (s client.LoginStep, err error) {
		if a.Client.ByToken() {
			a.Client.UseToken("")
		} else if a.me.ID != "" {
			a.Client.Do(ctx, http.MethodPost, "/auth/logout", nil, nil) // the old session is of no use any more
		}
		a.Client.Forget()
		err = a.Client.Do(ctx, http.MethodPost, "/auth/login", map[string]string{"name": name, "password": pw}, &s)
		if err == nil && !s.Complete && !slices.Contains(s.SecondFactor, "totp") {
			a.Client.Do(ctx, http.MethodPost, "/auth/logout", nil, nil)
			if s.MustEnrol {
				return s, errors.New(a.T("tu_enrol"))
			}
			return s, errors.New(a.T("tu_passkey"))
		}
		return s, err
	})
}

// try does one step of the login.
func (l *login) try(step func(context.Context) (client.LoginStep, error)) tea.Cmd {
	a := l.a
	type result struct {
		step client.LoginStep
		me   client.User
	}
	return once(a, l, func(ctx context.Context) (r result, err error) {
		if r.step, err = step(ctx); err != nil || !r.step.Complete {
			return r, err
		}
		me, err := client.Get[struct{ User client.User }](ctx, a.Client, "/me")
		r.me = me.User
		return r, err
	}, func(r result, err error) tea.Cmd {
		switch {
		case err != nil:
			if c := client.Code(err); c == "not_logged_in" || c == "second_factor_needed" {
				l.code = nil // took too long
			} else if l.code != nil {
				l.code.get("code").input.SetValue("")
				l.code.move(0)
			}
			return a.fail(err)
		case !r.step.Complete:
			l.get("password").input.SetValue("")
			l.code = &form{groups: []*group{field("code", a.T("f2_code"), "", "")}, button: a.T("login")}
			l.code.move(0)
			return nil
		}
		return l.in(r.me)
	})
}

func (l *login) in(me client.User) tea.Cmd {
	l.a.wrong = ""
	l.a.enter(me)
	return l.a.top().start()
}

func (l *login) token(value string) tea.Cmd {
	a := l.a
	if a.acting || value == "" {
		return nil
	}
	a.Client.Forget()
	a.Client.UseToken(value)
	return once(a, l, func(ctx context.Context) (any, error) {
		return nil, a.Client.Do(ctx, http.MethodGet, "/peers?limit=1", nil, nil)
	}, func(_ any, err error) tea.Cmd {
		if err != nil {
			a.Client.UseToken("")
			return a.fail(err)
		}
		l.get("token").input.SetValue("")
		return l.in(client.User{Role: "admin"})
	})
}

// certificate asks whether the server is the right one.
type certificate struct {
	quiet
	a   *App
	u   *client.UnknownCertificate
	yes bool
}

func (c *certificate) title() string  { return c.a.T("tu_cert") }
func (c *certificate) keys() []string { return choiceKeys(c.a) }

func choiceKeys(a *App) []string {
	return []string{"←→", a.T("tu_h_move"), "enter", a.T("tu_h_pick"), "esc", a.T("tu_h_back")}
}

func (c *certificate) view(w int) ([]string, int) {
	a := c.a
	out := []string{}
	if c.u.Known != "" {
		out = append(styled(red, wrap(a.T("tu_cert_new"), w)), "")
	}
	out = append(out, wrap(a.T("tu_cert_d", "host", a.Client.Host()), w)...)
	out = append(out, "")
	out = append(out, styled(bold, wrap(strings.ReplaceAll(c.u.Fingerprint, ":", " "), min(w, 48)))...)
	out = append(out, "", soft.Render("journalctl -u hidvedo | grep -A1 fingerprint"), "", buttons(a.T("cancel"), a.T("tu_cert_yes"), c.yes))
	return out, len(out) - 1
}

func (c *certificate) update(m tea.Msg) tea.Cmd {
	return choose(m, &c.yes, c.a.back, func() tea.Cmd {
		c.a.Client.Trust(c.u.Fingerprint)
		err := c.a.Remember(c.u.Fingerprint)
		cmd := c.a.back()
		if err != nil {
			c.a.wrong = c.a.T("tu_not_saved", "why", err)
		}
		return cmd
	})
}

func buttons(no, yes string, second bool) string {
	if second {
		return "  [" + no + "]  " + marked.Render(" "+yes+" ")
	}
	return "  " + marked.Render(" "+no+" ") + "  [" + yes + "]"
}

// choose is for two buttons. The harmless one comes first.
func choose(m tea.Msg, yes *bool, no, do func() tea.Cmd) tea.Cmd {
	k, _ := m.(tea.KeyPressMsg)
	switch k.String() {
	case "left", "right", "tab", "shift+tab", "up", "down":
		*yes = !*yes
	case "esc":
		return no()
	case "enter":
		if *yes {
			return do()
		}
		return no()
	}
	return nil
}

// sure asks before something that others notice.
type sure struct {
	quiet
	a        *App
	what, of string
	why      string
	do       func() tea.Cmd
	yes      bool
}

func (s *sure) title() string  { return s.what + ": " + s.of }
func (s *sure) keys() []string { return choiceKeys(s.a) }
func (s *sure) view(w int) ([]string, int) {
	out := append(wrap(s.why, w), "", buttons(s.a.T("cancel"), s.what, s.yes))
	return out, len(out) - 1
}
func (s *sure) update(m tea.Msg) tea.Cmd {
	return choose(m, &s.yes, s.a.back, func() tea.Cmd {
		s.a.back()
		return s.do()
	})
}
