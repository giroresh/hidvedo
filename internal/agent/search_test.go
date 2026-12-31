// SPDX-License-Identifier: MPL-2.0

package agent

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func searchAgent(t *testing.T, control string) (*Agent, func() string) {
	t.Helper()
	a := testAgent(t, "[Interface]\n", nil, nil)
	a.control = filepath.Join(t.TempDir(), "control")
	if err := os.WriteFile(a.control, []byte(control), 0o600); err != nil {
		t.Fatal(err)
	}
	a.readLog = func(context.Context, time.Time) ([]string, error) {
		return []string{"wireguard: wg0: Peer 1 created", "usb: secret", "wireguard: wg1: other", "wireguard: wg0: Invalid MAC of handshake, dropping packet from 192.0.2.2:5"}, nil
	}
	return a, func() string { b, _ := os.ReadFile(a.control); return string(b) }
}

const quiet = "net/x.c:1 [x]f =p \"a\"\nnet/wireguard/receive.c:1 [wireguard]wg_receive =_ \"b =p\"\n"

func TestSearch(t *testing.T) {
	a, control := searchAgent(t, quiet)
	_, err := a.StartSearch(time.Minute)
	wantCode(t, err, "debug_not_permitted")
	_, err = a.Messages(t.Context(), "wg0", time.Now())
	wantCode(t, err, "logs_not_permitted")
	dir := t.TempDir()
	if err := a.AllowDebug(dir); err != nil {
		t.Fatal(err)
	}
	_, err = a.StartSearch(time.Minute)
	wantCode(t, err, "logs_not_permitted")
	a.AllowLogs()

	s, err := a.StartSearch(24 * time.Hour)
	if err != nil || !s.On || s.AlreadyOn || time.Until(*s.Until) > LongestSearch || !strings.HasPrefix(control(), "module wireguard +p") {
		t.Fatal(s, err, control())
	}
	if s, err := a.Messages(t.Context(), "wg0", time.Now()); err != nil || !s.On || !slices.Equal(s.Lines, []string{"Peer 1 created", "Invalid MAC of handshake, dropping packet from 192.0.2.2:5"}) {
		t.Error(s, err)
	}
	_, err = a.Messages(t.Context(), "wg1", time.Now())
	wantCode(t, err, "interface_not_managed")
	if err := a.StopSearch(); err != nil || !strings.HasPrefix(control(), "module wireguard -p") {
		t.Error(err, control())
	}

	// By itself.
	os.WriteFile(a.control, []byte(quiet), 0o600)
	a.StartSearch(time.Second)
	if _, err := a.StartSearch(time.Second); err != nil { // again while it is on
		t.Error(err)
	}
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(dir, "debug-on")); err != nil {
			break // the note goes last
		}
	}
	if !strings.HasPrefix(control(), "module wireguard -p") {
		t.Error("still on after its time")
	}

	// Killed while it was on: the next start switches it off.
	os.WriteFile(filepath.Join(dir, "debug-on"), nil, 0o600)
	os.WriteFile(a.control, nil, 0o600)
	if err := a.AllowDebug(dir); err != nil || control() != "module wireguard -p" {
		t.Error(err, control())
	}

	// Somebody else has it on: it isn't ours to switch off.
	on := strings.Replace(quiet, "=_", "=pf", 1)
	os.WriteFile(a.control, []byte(on), 0o600)
	if s, err := a.StartSearch(time.Minute); err != nil || !s.AlreadyOn {
		t.Error(s, err)
	}
	if err := a.StopSearch(); err != nil || control() != on {
		t.Error("changed what somebody else set", err)
	}
	for _, text := range []string{"net/x.c:1 [x]f =p \"a\"\n", ""} {
		os.WriteFile(a.control, []byte(text), 0o600)
		_, err = a.StartSearch(time.Minute)
		wantCode(t, err, "debug_not_possible")
	}
	a.control = "/nothing"
	_, err = a.StartSearch(time.Minute)
	wantCode(t, err, "debug_not_possible")
}

func TestSearchRequests(t *testing.T) {
	a, _ := searchAgent(t, quiet)
	a.AllowDebug(t.TempDir())
	a.AllowLogs()
	for _, c := range []struct {
		method, path, body string
		code               int
	}{
		{"POST", "wg0/search", `{"seconds":60}`, 200}, {"GET", "wg0/search?since=1", "", 200}, {"DELETE", "wg0/search", "", 200},
		{"POST", "wg0/search", `{"seconds":601}`, 400}, {"GET", "wg0/search", "", 400}, {"POST", "wg9/search", `{"seconds":60}`, 404},
	} {
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, httptest.NewRequest(c.method, "/v1/interfaces/"+c.path, strings.NewReader(c.body)))
		if w.Code != c.code {
			t.Error(c, w.Code, w.Body)
		}
	}
	got, err := messages(strings.NewReader(`{"MESSAGE":"a"}` + "\n" + `{"MESSAGE":[1,2]}` + "\n" + `{"x":1}`))
	if err != nil || !slices.Equal(got, []string{"a"}) {
		t.Error(got, err)
	}
	if _, err := messages(strings.NewReader("{")); err == nil {
		t.Error("broken text was accepted")
	}
}
