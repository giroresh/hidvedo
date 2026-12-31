// SPDX-License-Identifier: MPL-2.0

package agentapi

import (
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"hidvedo/internal/agent"
)

func TestClient(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "s")
	c := New(sock)
	if _, err := c.State(t.Context()); !errors.Is(err, ErrOffline) {
		t.Error(err)
	}
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	answer, status := `{"version":"0.1","permissions":{"change":true},"interfaces":[{"name":"wg0"}]}`, 200
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status); w.Write([]byte(answer)) })}
	go srv.Serve(l)
	defer srv.Close()
	s, err := c.State(t.Context()) // it appeared later
	if err != nil || !s.Permissions["change"] || s.Interfaces[0].Name != "wg0" {
		t.Error(s, err)
	}
	if err := c.Change(t.Context(), "wg0", agent.Change{}); err != nil {
		t.Error(err)
	}
	answer = `{"public_key":"p","private_key":"k","on":true,"lines":["x"]}`
	if k, err := c.ChangeInterface(t.Context(), "wg0", agent.InterfaceChange{}); k != "p" || err != nil {
		t.Error(k, err)
	}
	if k, err := c.CreateInterface(t.Context(), "wg1", agent.NewInterface{}); k != "p" || err != nil {
		t.Error(k, err)
	}
	if k, err := c.PrivateKey(t.Context(), "wg0"); k != "k" || err != nil {
		t.Error(k, err)
	}
	if s, err := c.StartSearch(t.Context(), "wg0", time.Minute); !s.On || err != nil {
		t.Error(s, err)
	}
	if s, err := c.Messages(t.Context(), "wg0", time.Now()); len(s.Lines) != 1 || err != nil {
		t.Error(s, err)
	}
	if err := errors.Join(c.StopSearch(t.Context(), "wg0"), c.Guests(t.Context(), "wg0", nil)); err != nil {
		t.Error(err)
	}
	answer, status = `{"code":"file_changed"}`, 409
	var r Refused
	if err := c.Change(t.Context(), "wg0", agent.Change{}); !errors.As(err, &r) || r.Code != "file_changed" || r.Error() == "" {
		t.Error(err)
	}
	for _, x := range []struct {
		status int
		answer string
	}{{500, "oops"}, {200, "oops"}} {
		answer, status = x.answer, x.status
		if _, err := c.State(t.Context()); !errors.Is(err, ErrOffline) {
			t.Error(err)
		}
	}
}
