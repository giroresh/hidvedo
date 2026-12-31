// SPDX-License-Identifier: MPL-2.0

package tui

import (
	"cmp"
	"errors"
	"math"
	"slices"
	"strings"
	"time"

	"charm.land/lipgloss/v2"
	"golang.org/x/text/collate"
	"golang.org/x/text/language"

	"hidvedo/internal/client"
)

// oneLine is for names in lists.
func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// explain turns an error into a text, as the web page does.
func (a *App) explain(err error) string {
	e, ok := errors.AsType[*client.Error](err)
	if !ok {
		return err.Error()
	}
	if e.Code == "offline" {
		s := a.T("offline")
		if e.Cause != nil {
			s += "\n" + oneLine(client.Clean(e.Cause.Error()))
		}
		return s
	}
	if len(e.Fields) > 0 {
		out := []string{}
		for _, f := range e.Fields {
			out = append(out, a.reason(f.Code, f.Detail, nil))
		}
		return strings.Join(slices.Compact(out), " ")
	}
	return a.reason(e.Code, e.Detail, e.Params)
}

func (a *App) reason(code, detail string, params map[string]any) string {
	if sub, ok := params["reason"].(string); ok && a.Has("e_"+sub) {
		return a.With("e_"+sub, params)
	}
	if a.Has("e_" + code) {
		return a.With("e_"+code, params)
	}
	return cmp.Or(detail, code)
}

func (a *App) when(at time.Time) string {
	d := a.now().Sub(at)
	in := func(key string, unit time.Duration) string {
		return a.T(key, "n", int(math.Round(float64(d)/float64(unit))))
	}
	switch {
	case d < 90*time.Second:
		return a.T("tu_now")
	case d < 90*time.Minute:
		return in("tu_min", time.Minute)
	case d < 36*time.Hour:
		return in("tu_hours", time.Hour)
	}
	return in("tu_days", 24*time.Hour)
}

func date(at time.Time) string { return at.Local().Format("2006-01-02 15:04") }

// state says how a device is, in words and with a dot.
func (a *App) state(p client.Peer) (string, lipgloss.Style, bool) {
	switch p.State {
	case "paused", "expired":
		return a.T("st_" + p.State), soft, false
	case "waiting":
		return a.T("st_waiting"), yellow, false
	}
	on := p.LastHandshake != nil && a.now().Sub(*p.LastHandshake) < 3*time.Minute
	switch {
	case p.Profile.NeedsImport:
		return a.T("st_import"), yellow, on
	case on:
		return a.T("st_on"), green, true
	case p.LastHandshake != nil:
		return a.T("st_seen", "when", a.when(*p.LastHandshake)), soft, false
	}
	return a.T("st_never"), soft, false
}

func dot(style lipgloss.Style, on bool) string {
	if on {
		return green.Render("●")
	}
	return style.Render("○")
}

// byName sorts as people of that language expect: É next to E, 10 after 9.
func byName[T any](a *App, list []T, name func(T) string) []T {
	c := collate.New(language.Make(a.Texts.Language), collate.Numeric, collate.IgnoreCase)
	slices.SortStableFunc(list, func(x, y T) int { return c.CompareString(name(x), name(y)) })
	return list
}

// short leaves out the end of an address of a single device.
func short(addresses []string) string {
	out := []string{}
	for _, x := range addresses {
		out = append(out, strings.TrimSuffix(strings.TrimSuffix(x, "/32"), "/128"))
	}
	return strings.Join(out, ", ")
}
