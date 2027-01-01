// SPDX-License-Identifier: MPL-2.0

package tui

import (
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/boombuler/barcode/qr"
	"github.com/charmbracelet/x/ansi"

	"hidvedo/internal/client"
	"hidvedo/internal/profile"
)

// fake is a server with fixed answers. It remembers what it was asked.
type fake struct {
	t *testing.T
	*App
	answers map[string]string // "GET /peers": an answer, or "422 {…}"
	log     []string
	quit    bool
}

const (
	eva = `{"id":"p1","interface_id":"i1","kind":"phone","name":"Éva \u001b[31mphone","owner":{"type":"user","id":"u1"},"access":{"mode":"selected","service_ids":["s1","s9"]},"public_key":"PUB","key_origin":"server","addresses":["10.0.0.5/32"],"state":"active","held_back":false,"last_handshake":"2027-01-01T11:59:00Z","profile":{"version":2,"stored":true,"secret_path":"secret/x","needs_import":true,"reasons":["endpoint"]}}`
	old = `{"id":"p2","interface_id":"i1","kind":"network","name":"Office","public_key":"OLD","key_origin":"imported","addresses":["10.0.0.2/32"],"routed_networks":["192.168.5.0/24"],"state":"active","expires_at":"2027-03-01T00:00:00Z","profile":{"version":0,"stored":false,"secret_path":null,"needs_import":true,"reasons":["server_key"]}}`
	off = `{"id":"p3","interface_id":"i1","kind":"guest","name":"Zoe","owner":{"type":"group","id":"g1"},"access":{"mode":"everything"},"held_back":true,"public_key":"Z","key_origin":"device","addresses":["10.0.0.9/32"],"state":"paused","profile":{"version":1,"stored":true,"secret_path":null,"needs_import":false,"reasons":[]}}`
)

func start(t *testing.T, token string) *fake {
	f := &fake{t: t, answers: map[string]string{
		"GET /peers":                 `{"items":[` + old + `,` + eva + `,` + off + `],"next_cursor":null}`,
		"GET /peers/p1":              eva,
		"GET /peers/p2":              old,
		"GET /peers/p3":              off,
		"GET /users":                 `{"items":[{"id":"u1","name":"anna"},{"id":"u2","name":"béla"}]}`,
		"GET /groups":                `[{"id":"g1","name":"Web team"}]`,
		"GET /interfaces":            `[{"id":"i1","host_id":"h1","name":"wg0","public_key":"SRV","listen_port":51820,"endpoint":"vpn.example.com:51820","in_sync":false},{"id":"i2","host_id":"h2","name":"wg1","in_sync":true}]`,
		"GET /hosts":                 `[{"id":"h1","name":"one"},{"id":"h2","name":"two"}]`,
		"GET /services":              `[{"id":"s1","host_id":"h1","name":"CRM","address":"10.0.0.1","protocol":"tcp","port":443},{"id":"s2","host_id":"h2","name":"Wiki","address":"10.1.0.1","protocol":"udp","port":53}]`,
		"GET /networks":              `[{"id":"n1","name":"LAN"}]`,
		"GET /settings/secret-store": `{"mode":"database"}`,
		"GET /me":                    `{"user":{"id":"u1","name":"anna","role":"admin","language":"en"}}`,
		"POST /auth/login":           `{"complete":false,"second_factor":["totp","webauthn"]}`,
		"POST /auth/second-factor":   `{"complete":true}`,
		"POST /auth/logout":          ``,
		"GET /peers/p1/profile":      "[Interface]\nPrivateKey = SECRET\nAddress = 10.0.0.5/32\n",
		"GET /peers/p1/connection":   `{"connected":false}`,
	}}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		k := r.Method + " " + strings.TrimPrefix(r.URL.Path, "/api/v1")
		f.log = append(f.log, strings.TrimSpace(k+" "+string(b)))
		a, ok := f.answers[k]
		if !ok {
			a = `404 {"code":"not_found"}`
		}
		code := 200
		if n, _ := fmt.Sscanf(a, "%d {", &code); n == 1 {
			a = a[4:]
			w.WriteHeader(code)
		}
		io.WriteString(w, a)
	}))
	t.Cleanup(s.Close)
	c, err := client.New(s.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	c.UseToken(token)
	f.App = New(Options{Client: c, System: "en_GB.UTF-8", Folder: t.TempDir(), Remember: func(string) error { return nil }})
	f.now = func() time.Time { return time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC) }
	f.App.w, f.App.h = 110, 60
	f.do(f.top().start())
	return f
}

// do runs commands until nothing is left.
func (f *fake) do(c tea.Cmd) {
	if c == nil {
		return
	}
	switch m := c().(type) {
	case tea.BatchMsg:
		for _, c := range m {
			f.do(c)
		}
	case tea.QuitMsg:
		f.quit = true
	default:
		_, c := f.Update(m)
		f.do(c)
	}
}

// press presses keys. Words in quotes are typed.
func (f *fake) press(keys ...string) {
	special := map[string]rune{"enter": tea.KeyEnter, "esc": tea.KeyEscape, "up": tea.KeyUp, "down": tea.KeyDown, "left": tea.KeyLeft, "right": tea.KeyRight, "tab": tea.KeyTab, "pgdown": tea.KeyPgDown, "pgup": tea.KeyPgUp, "home": tea.KeyHome, "end": tea.KeyEnd, "space": tea.KeySpace}
	for _, k := range keys {
		m := tea.KeyPressMsg{}
		switch r, ok := special[k]; {
		case ok:
			m.Code = r
		case k == "ctrl+c":
			m.Code, m.Mod = 'c', tea.ModCtrl
		case strings.HasPrefix(k, `"`):
			_, c := f.Update(tea.PasteMsg{Content: strings.Trim(k, `"`)})
			f.do(c)
			continue
		default:
			m.Code, m.Text = []rune(k)[0], k
		}
		_, c := f.Update(m)
		f.do(c)
	}
}

func (f *fake) screen() string { return ansi.Strip(f.View().Content) }

func (f *fake) sees(texts ...string) {
	f.t.Helper()
	flat := oneLine(f.screen())
	for _, s := range texts {
		if !strings.Contains(flat, oneLine(s)) {
			f.t.Fatalf("%q isn't in\n%s", s, f.screen())
		}
	}
}

func (f *fake) hides(texts ...string) {
	f.t.Helper()
	for _, s := range texts {
		if strings.Contains(f.screen(), s) {
			f.t.Fatalf("%q is in\n%s", s, f.screen())
		}
	}
}

// sent returns the body of the last request like this.
func (f *fake) sent(request string) map[string]any {
	f.t.Helper()
	for i := len(f.log) - 1; i >= 0; i-- {
		if b, ok := strings.CutPrefix(f.log[i], request); ok {
			m := map[string]any{}
			json.Unmarshal([]byte(b), &m)
			return m
		}
	}
	f.t.Fatalf("%s wasn't sent: %q", request, f.log)
	return nil
}

func TestLogin(t *testing.T) {
	f := start(t, "")
	f.sees("Log in", "With name and password", "Password")
	f.press("down", "down", `"anna"`, "down", `"correct horse"`)
	f.sees("anna", "*************")
	f.hides("correct")
	f.answers["POST /auth/login"] = `401 {"code":"login_failed"}`
	f.press("enter", "enter")
	f.sees(f.T("e_login_failed"))
	f.answers["POST /auth/login"] = `{"complete":false,"second_factor":["totp"]}`
	f.press("enter")
	if m := f.sent("POST /auth/login"); m["name"] != "anna" || m["password"] != "correct horse" {
		t.Error(m)
	}
	f.sees(f.T("f2_code"))
	f.answers["POST /auth/second-factor"] = `422 {"code":"code_wrong"}`
	f.press(`"000 000"`, "enter")
	f.sees(f.T("e_code_wrong"))
	f.answers["POST /auth/second-factor"] = `{"complete":true}`
	f.press(`"123 456"`, "enter")
	if m := f.sent("POST /auth/second-factor"); m["totp_code"] != "123456" {
		t.Error(m)
	}
	f.sees("Peers", "anna", "Office", "wg0 was changed outside HídVédő")

	// The session ends. After the login, everything is where it was.
	f.press("enter")
	f.sees("PUB")
	f.answers["POST /peers/p1/pause"] = `401 {"code":"not_logged_in"}`
	f.press("p", "right", "enter")
	f.sees(f.T("e_not_logged_in"), "anna")
	f.press("down", "down", "down", `"pw"`, "enter", "enter", `"1"`, "enter")
	f.sees("PUB", "Pause")
	f.press("ctrl+c")
	if !f.quit || !strings.HasPrefix(f.log[len(f.log)-1], "POST /auth/logout") {
		t.Error("the session isn't closed", f.log[len(f.log)-1])
	}
}

func TestLoginOther(t *testing.T) {
	f := start(t, "")
	for answer, text := range map[string]string{`{"must_enrol":true}`: "tu_enrol", `{"second_factor":["webauthn"]}`: "tu_passkey"} {
		f.answers["POST /auth/login"] = answer
		f.top().screen.(*login).move(5)
		f.press("enter")
		f.sees(f.T(text))
	}
	f.answers["POST /auth/login"] = `{"second_factor":["totp"]}`
	f.press("enter", "esc")
	f.sees("Password")
	f.press("enter")
	f.answers["POST /auth/second-factor"] = `401 {"code":"not_logged_in"}`
	f.press("1", "enter")
	f.sees("Password", f.T("e_not_logged_in"))

	f = start(t, "")
	f.press("down", "enter", "down", "enter")
	f.sees(f.T("tu_token_f")) // nothing entered, nothing happens
	f.press("up", `"hv_x"`, "enter")
	f.answers["GET /peers"] = `401 {"code":"token_invalid"}`
	f.press("enter")
	f.sees(f.T("e_token_invalid"))
	if f.Client.ByToken() {
		t.Error("a wrong token stays")
	}
	f.answers["GET /peers"] = `{"items":[]}`
	f.press("enter")
	f.sees(f.T("none_yet"))
	f.press("q")
	if !f.quit {
		t.Error("q doesn't quit")
	}
}

func TestList(t *testing.T) {
	f := start(t, "hv_x")
	f.hides("\x1b")
	lines := strings.Split(f.screen(), "\n")
	order := ""
	for _, l := range lines {
		for _, n := range []string{"Éva", "Office", "Zoe"} {
			if strings.Contains(l, n) {
				order += n
			}
		}
	}
	if order != "ÉvaOfficeZoe" {
		t.Error("order:", order)
	}
	f.sees("[31mphone", "Needs a new profile", "10.0.0.5", "anna", "Web team", "Paused")
	f.press("/", `"WEB"`)
	f.sees("Zoe")
	f.hides("Office", "Éva")
	f.press("enter", "esc", "/", "x", "esc")
	f.sees("Office")
	f.press("end", "enter")
	f.sees("Zoe", "Resume", "Everything", f.T("held"))
	f.press("esc", "up", "enter")
	f.sees("PublicKey = SRV", "192.168.5.0/24", f.T("prof_imported"), f.T("unknown_reach"), "2027-03-01")
	f.press("esc", "home", "pgdown", "pgup", "j", "k", "down", "?")
	if f.top().screen.(*list).at != "p2" {
		t.Error("another device is chosen")
	}
	// Narrow and low windows
	f.App.w, f.App.h = 40, 8
	for _, l := range strings.Split(f.screen(), "\n") {
		if ansi.StringWidth(l) > 40 {
			t.Errorf("too wide: %q", l)
		}
	}
	f.hides("anna")
	f.press("end")
	f.sees("Zoe", "↑")
	if n := strings.Count(f.screen(), "\n"); n != 7 {
		t.Error(n+1, "lines")
	}
	f.App.w, f.App.h = 1, 1
	f.screen()

	// The server is away for a moment.
	f.App.w, f.App.h = 110, 60
	good := f.answers["GET /peers"]
	f.answers["GET /peers"] = `502 <html>`
	for range 5 {
		f.do(f.top().tick())
	}
	f.sees(f.T("offline"), "502", "Office")
	f.answers["GET /peers"] = good
	f.do(f.top().start())
	f.hides(f.T("offline"))
}

func TestMember(t *testing.T) {
	f := start(t, "hv_x")
	f.me = client.User{ID: "u2", Role: "member"}
	f.sees("My devices")
	f.press("n", "s", "enter")
	f.hides("Remove", "New key")
	f.press("k", "d", "l")
	f.sees("PUB")
}

func TestActions(t *testing.T) {
	f := start(t, "hv_x")
	f.press("enter")
	f.sees("CRM, …", "In the secret management tool: secret/x", f.T("r_endpoint"), "firewall should hold")
	f.press("p")
	f.sees(f.T("pause_h"))
	f.press("enter") // the harmless button
	if strings.Contains(strings.Join(f.log, "\n"), "/pause") {
		t.Fatal("paused without asking")
	}
	paused := strings.Replace(eva, `"active"`, `"paused"`, 1)
	f.answers["POST /peers/p1/pause"], f.answers["GET /peers/p1"] = paused, paused
	f.press("p", "tab", "enter")
	f.sees("Paused", "Resume")
	f.answers["POST /peers/p1/resume"], f.answers["GET /peers/p1"] = eva, eva
	f.press("r")
	f.sees(f.T("resume_h"))
	f.answers["POST /peers/p1/profile/confirm"] = eva
	f.press("i")
	if m := f.sent("POST /peers/p1/profile/confirm"); m["version"] != 2.0 {
		t.Error(m)
	}
	f.do(f.top().tick())
	f.do(f.top().tick())

	// One-time link
	f.press("l", "down", "enter")
	f.answers["POST /peers/p1/share-links"] = `{"link":{"expires_at":"2027-01-04T12:00:00Z"},"url":"https://vpn.example.com/share#abc","code":"AAAA-BBBB","outside":false}`
	f.press("enter")
	f.sees("https://vpn.example.com/share#abc", "AAAA-BBBB", f.T("ln_inside"))
	if m := f.sent("POST /peers/p1/share-links"); m["valid_for_seconds"] != 259200.0 {
		t.Error(m)
	}
	f.press("c", "x")
	f.sees(f.T("tu_copied"))
	f.press("esc", "l", "esc")

	// Removing
	f.answers["DELETE /peers/p1"] = `409 {"code":"limited_on_host"}`
	f.press("d", "right", "enter")
	f.sees(f.T("e_limited_on_host"), "PUB")
	f.answers["DELETE /peers/p1"] = ``
	f.press("d", "right", "enter")
	f.sees("Peers")
}

func TestStatus(t *testing.T) {
	f := start(t, "hv_x")
	f.press("s")
	f.sees(f.T("e_not_found"))
	f.answers["GET /status"] = `{"version":"1.2","parts":[{"name":"database","state":"ok"},{"name":"agent","server":"one","state":"warning","notice":{"code":"change_not_permitted"}},{"name":"agent","server":"two","state":"error","notice":{"code":"agent_offline"}},{"name":"login_service","state":"off"}]}`
	for range 7 {
		f.do(f.top().tick())
	}
	f.sees("Database OK", "· one", "The agent may not change WireGuard.", f.T("e_agent_offline"), "1.2")
	f.hides("{command}", f.T("e_not_found"))
	f.App.h = 9
	f.press("end")
	f.sees("1.2")
	f.press("home", "x")
	f.sees("Database", "↓")
	f.press("esc")
	f.sees("Peers")
}

func TestWizard(t *testing.T) {
	f := start(t, "")
	f.do(f.top().screen.(*login).in(client.User{ID: "u1", Name: "anna", Role: "admin", Language: "en"}))
	f.press("n")
	f.sees("1/4", "What would you like to connect?", "‹ anna ›", "‹ wg0 · one ›")
	w := f.top().screen.(*wizard)
	press := func() { f.top().screen.(*wizard).steps[w.step].move(99); f.press("enter") }
	press()
	f.sees(f.T("e_required"))
	f.press("down", "down", "down", "enter", `"Guest phone"`, "down", "b")
	f.sees("‹ béla ›")
	f.press("right")
	f.sees("‹ Group: Web team ›")
	f.press("left", "left", "right", "enter", "enter", `"tomorrow"`)
	press()
	f.sees(f.T("tu_date"))
	w.steps[0].get("expires_at").input.SetValue("")
	press()
	f.sees("2027-01-08") // a guest ends, and one sees it before
	press()
	f.sees("2/4", "CRM", "10.0.0.1, TCP 443")
	f.hides("Wiki", f.T("enforce")) // of the other server; always on for guests
	press()
	f.sees(f.T("e_nothing_chosen"))
	w.steps[1].jump("services")
	f.press("space")
	press()
	f.sees("3/4", "Who makes the key?")
	f.press("esc")
	f.sees("[x] CRM")
	press()
	f.answers["POST /peers"] = `422 {"code":"invalid_input","fields":[{"field":"name","code":"too_long"}]}`
	press()
	f.sees("1/4", f.T("e_too_long"))
	press()
	press()
	f.answers["POST /peers"] = `409 {"code":"range_full"}`
	press()
	f.sees("3/4", f.T("e_range_full"))
	f.answers["POST /peers"] = `{"peer":` + strings.Replace(eva, `"active"`, `"waiting"`, 1) + `}`
	press()
	m := f.last("POST /peers")
	if m["kind"] != "guest" || m["name"] != "Guest phone" || !reflect.DeepEqual(m["owner"], map[string]any{"type": "user", "id": "u2"}) || !reflect.DeepEqual(m["access"], map[string]any{"mode": "selected", "service_ids": []any{"s1"}}) || m["key"].(map[string]any)["origin"] != "server" || m["interface_id"] != "i1" || !strings.HasPrefix(m["expires_at"].(string), "2027-01-0") {
		t.Error(m)
	}
	f.sees("██ ▄▄▄▄▄ █", f.T("wait"), f.T("logged"))
	f.answers["GET /peers/p1/connection"] = `{"connected":true,"last_handshake":"2027-01-01T12:00:00Z"}`
	f.do(f.top().tick())
	f.sees("Connected. First contact at")
	f.press("t")
	f.sees("PrivateKey = SECRET")
	f.press("esc")
	f.sees("Peers")
}

func (f *fake) last(request string) map[string]any { return f.sent(request + " ") }

func TestWizardWithoutStorage(t *testing.T) {
	f := start(t, "hv_x") // a token can't ask whether keys are stored
	delete(f.answers, "GET /settings/secret-store")
	delete(f.answers, "GET /users")
	f.answers["GET /interfaces"] = `[{"id":"i1","host_id":"h1","name":"wg0","listen_port":51820,"endpoint":"vpn.example.com:51820","in_sync":true}]`
	f.press("n", "down", "enter", `"Laptop"`)
	w := f.top().screen.(*wizard)
	press := func() { w.steps[w.step].move(99); f.press("enter") }
	press()
	f.press("down", "enter")
	w.steps[1].jump("enforce")
	f.press("enter")
	press()
	f.answers["POST /peers"] = `422 {"code":"invalid_input","fields":[{"field":"key.origin","code":"key_storage_disabled"}]}`
	press()
	f.sees("This program", f.T("e_key_storage_disabled"))
	f.answers["POST /peers"] = `{"peer":` + strings.Replace(strings.Replace(eva, `"phone"`, `"computer"`, 1), `"stored":true`, `"stored":false`, 1) + `,"profile_once":"[Interface]\nAddress = 10.0.0.5/32\n","by_hand":{"file":"/etc/wireguard/wg0.conf","section":"[Peer]\nPublicKey = X","command":"wg set wg0"}}`
	press()
	m := f.last("POST /peers")
	k := m["key"].(map[string]any)
	if k["origin"] != "browser" || k["private_key"] != nil || m["enforce"] != true || m["owner"] != nil || m["expires_at"] != nil {
		t.Error(m)
	}
	f.sees(f.T("once"), f.T("by_hand_t"), "PublicKey = X", "wg set wg0")
	f.hides("PrivateKey")
	f.press("t")
	h := f.top().screen.(*handover)
	_, private, _ := strings.Cut(h.text, "PrivateKey = ")
	private, _, _ = strings.Cut(private, "\n")
	if pub, ok := profile.PublicKey(private); !ok || pub != k["public_key"] {
		t.Error("the profile has another key")
	}
	f.sees(private)
	f.press("esc")
	f.sees(f.T("once"), "Cancel") // asks before it is gone
	f.press("enter", "ctrl+c")
	f.sees(f.T("once"), "Cancel") // here too
	if f.quit {
		t.Error("the only copy is gone")
	}
	f.press("enter", "f")
	b, err := os.ReadFile(filepath.Join(f.Folder, "Eva-31mphone.conf"))
	if err != nil || string(b) != h.text {
		t.Error(err)
	}
	f.sees("Saved as")
	f.press("f")
	f.sees("exists already")
	f.Folder = "/nothing"
	f.press("f")
	f.sees("couldn't be written")
	f.now = func() time.Time { return time.Date(2027, 1, 1, 12, 2, 0, 0, time.UTC) }
	f.sees(f.T("cause2", "port", 51820), "vpn.example.com:51820")
	f.press("esc")
	f.sees("Peers")
}

func TestWizardWithoutInterface(t *testing.T) {
	f := start(t, "hv_x")
	f.answers["GET /interfaces"] = `[]`
	f.press("n", "enter")
	f.sees(f.T("open_interface"))
	f.press("esc")
	f.answers["GET /interfaces"] = `403 {"code":"scope_missing"}`
	f.press("n")
	f.sees(f.T("e_scope_missing"))
}

func TestNewKey(t *testing.T) {
	f := start(t, "hv_x")
	f.press("down", "enter", "k")
	f.sees("New key: Office", f.T("new_key_h"), "What may it reach?")
	r := f.top().screen.(*rekey)
	press := func() { r.f.move(99); f.press("enter") }
	press()
	f.sees(f.T("e_nothing_chosen"))
	r.f.jump("access")
	f.press("down", "enter")
	r.f.jump("key.origin")
	f.press("down", "enter", "x")
	press()
	f.sees(f.T("e_not_a_key"))
	pub := strings.Repeat("A", 43) + "="
	r.f.get("key.public_key").input.SetValue(pub)
	f.answers["POST /peers/p2/replace-key"] = `422 {"code":"invalid_input","fields":[{"field":"key","code":"required"}]}`
	press()
	f.sees(f.T("e_required"))
	f.answers["POST /peers/p2/replace-key"] = strings.Replace(eva, `"key_origin":"server"`, `"key_origin":"device"`, 1)
	press()
	if m := f.last("POST /peers/p2/replace-key"); m["public_key"] != pub || m["access"].(map[string]any)["mode"] != "everything" {
		t.Error(m)
	}
	f.sees(f.T("how_own"))
	f.answers["GET /peers/p1/profile"] = "[Interface]\nAddress = 10.0.0.5/32\n"
	f.press("c")
	f.sees(f.T("e_private_key_unknown"))
	f.press("esc")
	f.press("k", "esc")
}

func TestProfile(t *testing.T) {
	f := start(t, "hv_x")
	f.press("enter", "s")
	f.hides("SECRET", f.T("wait"))
	f.answers["GET /peers/p1/profile"] = `409 {"code":"profile_not_stored"}`
	f.press("t")
	f.sees(f.T("e_profile_not_stored"))
	f.answers["GET /peers/p1/profile"] = "[Interface]\nPrivateKey = SECRET\n"
	f.press("c")
	f.sees("██ ▄▄▄▄▄ █")
	f.App.h = 12
	f.sees("The window is too small")
	f.press("esc", "t")
	f.sees("SECRET")
	f.press("t")
	f.hides("SECRET")
	f.press("esc")
	f.sees("Éva")
}

func TestQR(t *testing.T) {
	text := "[Interface]\nPrivateKey = " + strings.Repeat("a", 44) + "\nAddress = 10.0.0.5/32\nDNS = 10.0.0.1\n\n[Peer]\nPublicKey = " + strings.Repeat("b", 44) + "\nPresharedKey = " + strings.Repeat("c", 44) + "\nEndpoint = vpn.example.com:51820\nAllowedIPs = 10.0.0.0/24, 192.168.0.0/24\nPersistentKeepalive = 25\n"
	out, err := drawQR(text)
	if err != nil {
		t.Fatal(err)
	}
	w := ansi.StringWidth(out[0])
	t.Logf("%d x %d", w, len(out))
	if w > 75 || len(out) != (w+1)/2 {
		t.Errorf("%d x %d", w, len(out))
	}
	// Read back from the characters, each module is where it belongs.
	code, _ := qr.Encode(text, qr.L, qr.Unicode)
	for y, l := range out {
		for x, c := range []rune(ansi.Strip(l)) {
			for half, white := range []bool{c == '█' || c == '▀', c == '█' || c == '▄'} {
				at := image.Pt(x-border, 2*y+half-border)
				dark := false
				if at.In(code.Bounds()) {
					r, _, _, _ := code.At(at.X, at.Y).RGBA()
					dark = r == 0
				}
				if last := y == len(out)-1 && half == 1; dark == white && !last {
					t.Fatalf("wrong module at %v", at)
				}
			}
		}
	}
	if _, err := drawQR(strings.Repeat("x", 5000)); err == nil || strings.Contains(err.Error(), "xx") {
		t.Error(err)
	}
}

func TestCertificate(t *testing.T) {
	f := start(t, "hv_x")
	kept := ""
	f.Remember = func(p string) error { kept = p; return errors.New("disk full") }
	unknown := &client.UnknownCertificate{Fingerprint: strings.Repeat("AB:", 31) + "AB", Known: "CD"}
	f.do(f.fail(unknown))
	f.do(f.fail(unknown))
	f.sees(f.T("tu_cert"), "AB AB AB", "someone may be between")
	f.press("enter")
	if kept != "" {
		t.Fatal("trusted without asking")
	}
	f.sees("Peers")
	f.do(f.fail(unknown))
	f.press("right", "enter")
	f.sees("Peers", "disk full")
	if kept != unknown.Fingerprint {
		t.Error(kept)
	}
}

func TestTexts(t *testing.T) {
	f := start(t, "hv_x")
	for d, want := range map[time.Duration]string{-time.Second: "just now", time.Minute: "just now", 10 * time.Minute: "10 minutes ago", 5 * time.Hour: "5 hours ago", 72 * time.Hour: "3 days ago"} {
		if s := f.when(f.now().Add(-d)); s != want {
			t.Errorf("%s: %s", d, s)
		}
	}
	never := client.Peer{State: "active"}
	heard := f.now().Add(-time.Hour)
	if s, _, _ := f.state(never); s != "Never heard" {
		t.Error(s)
	}
	never.LastHandshake = &heard
	if s, _, on := f.state(never); s != "Last heard 60 minutes ago" || on {
		t.Error(s)
	}
	never.State = "waiting"
	if s, _, _ := f.state(never); s != "Waiting for first contact" {
		t.Error(s)
	}
	if s := f.explain(errors.New("x")); s != "x" {
		t.Error(s)
	}
	if s := f.reason("agent_offline", "", map[string]any{"reason": "expired"}); s != f.T("e_expired") {
		t.Error(s)
	}
	if s := f.reason("brand_new", "Something.", nil); s != "Something." {
		t.Error(s)
	}
	for in, want := range map[string]string{"Éva phone": "Eva-phone.conf", "../../etc/x": "etc-x.conf", "日本": "wireguard.conf", "A very long name of a device": "A-very-long-nam.conf", "": "wireguard.conf"} {
		if s := fileName(in); s != want {
			t.Errorf("%q: %q", in, s)
		}
	}
	if _, ok := end("2027-02-30"); ok {
		t.Error("30 February")
	}
	f.Init()
	f.Update(tea.WindowSizeMsg{Width: 50, Height: 20})
	f.Update(tickMsg{})
	if f.App.w != 50 {
		t.Error("size")
	}
}
