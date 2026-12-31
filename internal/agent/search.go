// SPDX-License-Identifier: MPL-2.0

package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"hidvedo/internal/wgconf"
)

// LongestSearch is how long detailed messages of WireGuard may be on. There is no
// way to keep them on.
const LongestSearch = 10 * time.Minute

const maxLines = 200

// SearchState says what the kernel reports at the moment.
type SearchState struct {
	On        bool       `json:"on"`
	AlreadyOn bool       `json:"already_on"` // somebody else switched it on, so we leave it on
	Until     *time.Time `json:"until,omitempty"`
	Lines     []string   `json:"lines"`
}

// AllowLogs gives the permission to read the messages of WireGuard.
func (a *Agent) AllowLogs() { a.logs = true }

// AllowDebug gives the permission to switch on detailed messages for a short time.
// If an earlier agent was killed while they were on, they are switched off now.
func (a *Agent) AllowDebug(dir string) error {
	a.debugLock.Lock()
	a.debugDir = dir
	a.debugLock.Unlock()
	if _, err := os.Stat(a.marker()); err != nil {
		return nil
	}
	slog.Warn("detailed messages of WireGuard were still on from an earlier start, switching them off")
	return a.StopSearch()
}

func (a *Agent) marker() string { return filepath.Join(a.debugDir, "debug-on") }

// StartSearch switches on the detailed messages. They concern all WireGuard
// interfaces of this computer.
func (a *Agent) StartSearch(d time.Duration) (s SearchState, err error) {
	a.debugLock.Lock()
	defer a.debugLock.Unlock()
	if a.debugDir == "" {
		return s, refuse(http.StatusForbidden, "debug_not_permitted")
	}
	if !a.logs { // nobody could see them
		return s, refuse(http.StatusForbidden, "logs_not_permitted")
	}
	d = min(max(d, time.Second), LongestSearch)
	if a.debugEnd == nil {
		on, err := a.debugIsOn()
		if err != nil {
			slog.Warn("detailed messages aren't possible", "error", err)
			return s, refuse(http.StatusConflict, "debug_not_possible")
		}
		if on {
			return SearchState{On: true, AlreadyOn: true, Lines: []string{}}, nil
		}
		// First the note, so that they go off even if we are killed right after.
		if err := os.WriteFile(a.marker(), nil, 0o600); err != nil {
			return s, err
		}
		if err := a.setDebug("+p"); err != nil {
			slog.Warn("detailed messages aren't possible", "error", err)
			return s, errors.Join(refuse(http.StatusConflict, "debug_not_possible"), os.Remove(a.marker()))
		}
		slog.Info("detailed messages of WireGuard are on", "for", d)
	} else {
		a.debugEnd.Stop()
	}
	a.debugUntil = time.Now().Add(d)
	a.debugEnd = time.AfterFunc(d, func() {
		if err := a.StopSearch(); err != nil {
			slog.Error("detailed messages of WireGuard can't be switched off", "error", err)
		}
	})
	until := a.debugUntil.UTC()
	return SearchState{On: true, Until: &until, Lines: []string{}}, nil
}

// StopSearch switches them off if we switched them on.
func (a *Agent) StopSearch() error {
	a.debugLock.Lock()
	defer a.debugLock.Unlock()
	if a.debugEnd != nil {
		a.debugEnd.Stop()
		a.debugEnd = nil
	}
	if a.debugDir == "" {
		return nil
	}
	if _, err := os.Stat(a.marker()); err != nil {
		return nil // not by us
	}
	if err := a.setDebug("-p"); err != nil {
		return err
	}
	slog.Info("detailed messages of WireGuard are off again")
	return os.Remove(a.marker())
}

func (a *Agent) setDebug(flag string) error {
	f, err := os.OpenFile(a.control, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteString("module wireguard " + flag)
	return errors.Join(err, f.Close())
}

// debugIsOn looks for a message of WireGuard with the flag p, for example
// "net/wireguard/receive.c:1 [wireguard]wg_receive =p "...".
func (a *Agent) debugIsOn() (bool, error) {
	f, err := os.Open(a.control)
	if err != nil {
		return false, err
	}
	defer f.Close()
	found := false
	s := bufio.NewScanner(f)
	for s.Scan() {
		_, rest, ok := strings.Cut(s.Text(), " [wireguard]")
		if !ok {
			continue
		}
		found = true
		if _, flags, ok := strings.Cut(rest, " ="); ok {
			flags, _, _ = strings.Cut(flags, " ")
			if strings.Contains(flags, "p") {
				return true, nil
			}
		}
	}
	if s.Err() == nil && !found {
		return false, errors.New("the kernel has no detailed messages of WireGuard")
	}
	return false, s.Err()
}

// Messages of one interface since a time, the newest at the end.
func (a *Agent) Messages(ctx context.Context, name string, since time.Time) (s SearchState, err error) {
	if !slices.Contains(a.Names(), name) {
		return s, refuse(http.StatusNotFound, "interface_not_managed")
	}
	if !a.logs {
		return s, refuse(http.StatusForbidden, "logs_not_permitted")
	}
	all, err := a.readLog(ctx, since)
	if err != nil {
		return s, err
	}
	s.Lines = []string{}
	for _, l := range all {
		// Nothing else of the log leaves this program.
		if l, ok := strings.CutPrefix(l, "wireguard: "+name+": "); ok {
			s.Lines = append(s.Lines, l)
		}
	}
	s.Lines = s.Lines[max(0, len(s.Lines)-maxLines):]
	a.debugLock.Lock()
	defer a.debugLock.Unlock()
	if a.debugEnd != nil {
		until := a.debugUntil.UTC()
		s.On, s.Until = true, &until
	}
	return s, nil
}

// readLog asks the system log for messages of the kernel.
func readLog(ctx context.Context, since time.Time) ([]string, error) {
	cmd := exec.CommandContext(ctx, "journalctl", "-k", "-b", "-q", "-o", "json", "--output-fields=MESSAGE", "-n", "5000", "--since=@"+strconv.FormatInt(since.Unix(), 10))
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	b, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	return messages(bytes.NewReader(b))
}

func messages(r io.Reader) (out []string, err error) {
	d := json.NewDecoder(r)
	for {
		var l struct {
			Message any `json:"MESSAGE"` // a list of numbers if it isn't text
		}
		if err := d.Decode(&l); errors.Is(err, io.EOF) {
			return out, nil
		} else if err != nil {
			return nil, err
		}
		if s, ok := l.Message.(string); ok {
			out = append(out, s)
		}
	}
}

func (a *Agent) search(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var s SearchState
	var err error
	switch {
	case !slices.Contains(a.Names(), name):
		err = refuse(http.StatusNotFound, "interface_not_managed")
	case r.Method == http.MethodPost:
		var in struct {
			Seconds int `json:"seconds"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 1<<10)).Decode(&in) != nil || in.Seconds < 1 || in.Seconds > int(LongestSearch.Seconds()) {
			reply(w, http.StatusBadRequest, wgconf.Notice{Code: "invalid_json"})
			return
		}
		s, err = a.StartSearch(time.Duration(in.Seconds) * time.Second)
	case r.Method == http.MethodDelete:
		s.Lines, err = []string{}, a.StopSearch()
	default:
		n, bad := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
		if bad != nil {
			reply(w, http.StatusBadRequest, wgconf.Notice{Code: "invalid_json"})
			return
		}
		s, err = a.Messages(r.Context(), name, time.Unix(n, 0))
	}
	a.answer(w, r, "the search in the log", s, err)
}
