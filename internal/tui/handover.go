// SPDX-License-Identifier: MPL-2.0

package tui

import (
	"context"
	"errors"
	"image"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/boombuler/barcode/qr"
	"github.com/charmbracelet/x/ansi"
	"golang.org/x/text/unicode/norm"

	"hidvedo/internal/client"
)

// handover shows the profile of a device and waits until it is connected.
type handover struct {
	a      *App
	p      client.Peer
	iface  client.Interface
	byHand *client.ByHand
	once   bool // the profile can't be shown again
	saved  bool
	new    bool   // just made, so somebody waits for the connection
	text   string // the profile with its keys
	show   string // "", "qr" or "text"
	conn   client.Connection
	since  time.Time
}

func newHandover(a *App, r client.NewPeer, private string, i client.Interface) *handover {
	h := &handover{a: a, p: r.Peer, iface: i, byHand: r.ByHand, text: r.ProfileOnce, once: r.ProfileOnce != "", new: true, since: a.now()}
	if private != "" {
		h.text = strings.Replace(h.text, "[Interface]\n", "[Interface]\nPrivateKey = "+private+"\n", 1)
	}
	return h
}

func (h *handover) title() string {
	if h.new {
		return h.a.T("q4", "name", h.p.Name)
	}
	return h.a.T("tu_h_profile") + ": " + h.p.Name
}

func (h *handover) start() tea.Cmd {
	phone := h.p.Kind == "phone" || h.p.Kind == "guest"
	if h.new && phone && h.byHand == nil && h.p.KeyOrigin != "device" && h.show == "" {
		return h.open("qr")
	}
	return h.tick()
}

func (h *handover) tick() tea.Cmd {
	if !h.new {
		return nil
	}
	return ask(h.a, h, func(ctx context.Context) (client.Connection, error) {
		return client.Get[client.Connection](ctx, h.a.Client, "/peers/"+h.p.ID+"/connection")
	}, func(c client.Connection, err error) tea.Cmd {
		if err == nil {
			h.conn = c
		}
		return h.a.news(err)
	})
}

// with gets the profile, if it isn't here yet, and does something with it.
func (h *handover) with(do func()) tea.Cmd {
	if h.text != "" {
		h.a.note, h.a.wrong = "", ""
		do()
		return nil
	}
	return once(h.a, h, func(ctx context.Context) (string, error) {
		return h.a.Client.Text(ctx, "/peers/"+h.p.ID+"/profile")
	}, func(s string, err error) tea.Cmd {
		if err != nil {
			return h.a.fail(err)
		}
		h.text, h.a.note = s, h.a.T("logged")
		do()
		return nil
	})
}

func (h *handover) open(what string) tea.Cmd {
	return h.with(func() {
		if what == "qr" && !strings.Contains(h.text, "\nPrivateKey = ") {
			h.a.wrong = h.a.T("e_private_key_unknown")
			return
		}
		if h.show == what {
			what = ""
		}
		h.show = what
	})
}

// unsaved says whether the only copy of a profile would be lost.
func (h *handover) unsaved() bool { return h.once && !h.saved && !h.conn.Connected }

func (h *handover) keys() []string {
	a := h.a
	return []string{"c", a.T("show_qr"), "t", a.T("tu_h_text"), "f", a.T("tu_h_file"), "esc", a.T("tu_h_back")}
}

func (h *handover) update(m tea.Msg) tea.Cmd {
	k, _ := m.(tea.KeyPressMsg)
	switch k.String() {
	case "esc", "q":
		if h.show == "qr" && !h.new {
			h.show = ""
			return nil
		}
		if h.unsaved() {
			return h.a.open(&sure{a: h.a, what: h.a.T("done"), of: h.p.Name, why: h.a.T("once"), do: h.a.back})
		}
		return h.a.back()
	case "c":
		return h.open("qr")
	case "t":
		return h.open("text")
	case "f":
		return h.with(h.save)
	}
	return nil
}

var notInNames = regexp.MustCompile(`[^A-Za-z0-9_=+.-]+`)

// fileName is short enough for the WireGuard apps: they allow 15 characters.
func fileName(device string) string {
	s := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Mn, r) {
			return -1
		}
		return r
	}, norm.NFD.String(device))
	s = regexp.MustCompile(`-+`).ReplaceAllString(notInNames.ReplaceAllString(s, "-"), "-")
	s = strings.Trim(s[:min(15, len(s))], "-.")
	if s == "" {
		s = "wireguard"
	}
	return s + ".conf"
}

func (h *handover) save() {
	a := h.a
	name := filepath.Join(a.Folder, fileName(h.p.Name))
	// Only for this user, and never over another file.
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		_, err = f.WriteString(h.text)
		if err = errors.Join(err, f.Close()); err != nil {
			os.Remove(name) // half a profile would only be in the way of the next try
		}
	}
	switch {
	case errors.Is(err, fs.ErrExist):
		a.wrong = a.T("tu_exists", "file", name)
	case err != nil:
		a.wrong = a.T("tu_not_saved", "why", err)
	default:
		h.saved = true
		a.note = a.T("tu_saved", "file", name)
	}
}

func (h *handover) live() string {
	a := h.a
	if h.conn.Connected && h.conn.LastHandshake != nil {
		return dot(green, true) + " " + green.Render(a.T("connected_at", "time", h.conn.LastHandshake.Local().Format(time.TimeOnly)))
	}
	return dot(yellow, false) + " " + yellow.Render(a.T("wait"))
}

func (h *handover) view(w int) (out []string, _ int) {
	a := h.a
	if h.new {
		out = append(out, h.live(), "")
	}
	if h.show == "qr" {
		code, err := drawQR(h.text)
		if err != nil {
			return append(out, wrap(err.Error(), w)...), -1
		}
		if n := ansi.StringWidth(code[0]); n > w || len(out)+len(code) > a.room() {
			return append(out, wrap(a.T("tu_small", "w", n, "h", len(out)+len(code)+a.h-a.room(), "w0", w, "h0", a.h), w)...), -1
		}
		return append(out, code...), -1
	}
	if h.once {
		out = append(out, styled(yellow, wrap(a.T("once"), w))...)
	}
	if b := h.byHand; b != nil {
		out = append(out, styled(yellow, wrap(a.T("by_hand_t"), w))...)
		out = append(append(out, ""), wrap(a.T("by_hand_1", "file", b.File), w)...)
		out = append(append(out, hard(b.Section, w)...), "")
		out = append(append(out, wrap(a.T("by_hand_2"), w)...), hard(b.Command, w)...)
		out = append(out, "")
	}
	how := "how_file"
	switch {
	case h.p.KeyOrigin == "device":
		how = "how_own"
	case h.p.Kind == "network":
		how = "how_network"
	case h.p.Kind == "phone" || h.p.Kind == "guest":
		how = "how_phone"
	}
	out = append(out, wrap(a.T(how), w)...)
	if h.p.Kind == "server" && h.p.Profile.SecretPath != nil {
		out = append(append(out, ""), wrap(a.T("how_server", "field", "profile"), w)...)
		out = append(out, hard(*h.p.Profile.SecretPath, w)...)
	}
	if h.show == "text" {
		out = append(append(out, ""), hard(strings.TrimRight(h.text, "\n"), w)...)
	}
	if h.new && !h.conn.Connected && a.now().Sub(h.since) > time.Minute {
		out = append(append(out, ""), styled(bold, wrap(a.T("no_contact"), w))...)
		for _, c := range []string{"cause1", "cause5", "cause2", "cause3", "cause4"} {
			for i, l := range wrap(a.T(c, "port", h.iface.ListenPort, "endpoint", h.iface.Endpoint), w-2) {
				out = append(out, []string{"- ", "  "}[min(i, 1)]+l)
			}
		}
	}
	return out, -1
}

// hard breaks lines anywhere, for texts that must keep every character.
func hard(s string, w int) []string {
	return strings.Split(ansi.Hardwrap(s, max(1, w), true), "\n")
}

var onWhite = lipgloss.NewStyle().Foreground(lipgloss.Color("#ffffff")).Background(lipgloss.Color("#000000"))

const border = 2 // white modules around the code

// drawQR draws two modules in each character. White is drawn and black is left
// out, so that it also works without colours in a dark window.
func drawQR(text string) ([]string, error) {
	code, err := qr.Encode(text, qr.L, qr.Unicode)
	if err != nil {
		return nil, errors.New("this profile is too long for a QR code") // not err: it contains the text
	}
	n := code.Bounds().Dx()
	white := func(x, y int) bool {
		if !image.Pt(x, y).In(code.Bounds()) {
			return y < n+border
		}
		r, _, _, _ := code.At(x, y).RGBA()
		return r != 0
	}
	out := []string{}
	for y := -border; y < n+border; y += 2 {
		b := strings.Builder{}
		for x := -border; x < n+border; x++ {
			b.WriteString(map[[2]bool]string{{true, true}: "█", {true, false}: "▀", {false, true}: "▄", {false, false}: " "}[[2]bool{white(x, y), white(x, y+1)}])
		}
		out = append(out, onWhite.Render(b.String()))
	}
	return out, nil
}
