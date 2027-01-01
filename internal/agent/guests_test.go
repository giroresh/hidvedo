// SPDX-License-Identifier: MPL-2.0

package agent

import (
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fakeNFT is a firewall that only remembers the rules.
type fakeNFT struct {
	rules string
	runs  int
	fail  bool
}

func (f *fakeNFT) run(_ context.Context, rules string) error {
	if strings.HasPrefix(rules, "list") {
		if !strings.Contains(f.rules, "chain "+strings.Fields(rules)[4]+" ") {
			return errors.New("no such chain")
		}
		return nil
	}
	if f.fail {
		return errors.New("broken")
	}
	f.runs++
	f.rules = rules
	return nil
}

func TestGuests(t *testing.T) {
	a, _, _ := changeAgent(t)
	f, ctx := &fakeNFT{}, t.Context()
	a.runNFT = f.run
	guest := []Guest{{Addresses: []string{"10.0.0.200/32", "fd00::200/128"}, Allow: []Target{{"10.0.0.1/32", "tcp", 443}, {"fd00::1/128", "udp", 53}, {To: "192.168.7.0/24"}}}}
	wantCode(t, a.SetGuests(ctx, "wg0", guest), "guests_not_permitted")
	a.AllowGuests(t.TempDir())
	if err := a.Limit("10.0.0.128/25,fd00::/64", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := a.SetGuests(ctx, "wg0", guest); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ip daddr 10.0.0.1/32 tcp dport 443 accept", "ip6 daddr fd00::1/128 udp dport 53 accept", "ip daddr 192.168.7.0/24 accept", "counter drop", `iifname "wg0" ip saddr 10.0.0.200/32 jump guest_1`, `iifname "wg0" ip6 saddr fd00::200/128 jump guest_1`, "policy accept", "delete table inet hidvedo"} {
		if !strings.Contains(f.rules, want) {
			t.Errorf("%q is missing in\n%s", want, f.rules)
		}
	}
	if r := a.restricted(ctx, "wg0"); len(r) != 2 {
		t.Error(r)
	}
	// The same again does nothing, unless somebody emptied the firewall.
	if a.SetGuests(ctx, "wg0", guest); f.runs != 1 {
		t.Error(f.runs)
	}
	f.rules = ""
	if r := a.restricted(ctx, "wg0"); len(r) != 0 {
		t.Error("says restricted without rules")
	}
	if a.SetGuests(ctx, "wg0", guest); f.runs != 2 {
		t.Error("the rules didn't come back")
	}
	// After a restart of the computer.
	f.rules = ""
	if err := a.ApplyGuests(ctx); err != nil || !strings.Contains(f.rules, "10.0.0.200") {
		t.Error(err)
	}
	// If it fails, the old list stays.
	f.fail = true
	if a.SetGuests(ctx, "wg0", nil) == nil {
		t.Error("no error")
	}
	f.fail = false
	if all, _ := a.loadGuests(); len(all["wg0"]) != 1 {
		t.Error(all)
	}
	if err := a.SetGuests(ctx, "wg0", nil); err != nil || strings.Contains(f.rules, "chain") {
		t.Error(err, f.rules)
	}
	os.WriteFile(filepath.Join(a.guestDir, guestFile), []byte("{"), 0o600)
	if a.ApplyGuests(ctx) == nil || a.SetGuests(ctx, "wg0", nil) == nil {
		t.Error("damaged file")
	}
}

// What a server that was broken into would try.
func TestGuestsHold(t *testing.T) {
	a, _, _ := changeAgent(t)
	f, ctx := &fakeNFT{}, t.Context()
	a.runNFT = f.run
	a.AllowGuests(t.TempDir())
	try := func(g Guest) error { return a.SetGuests(ctx, "wg0", []Guest{g}) }
	if err := a.Limit("", key('a'), ""); err != nil {
		t.Fatal(err)
	}
	wantCode(t, try(Guest{Addresses: []string{"10.0.0.2/32"}}), "limited_on_host") // lock out a protected device
	wantCode(t, try(Guest{Addresses: []string{"10.0.0.0/24"}}), "limited_on_host")
	if err := a.Limit("10.0.0.128/25", "", ""); err != nil {
		t.Fatal(err)
	}
	wantCode(t, try(Guest{Addresses: []string{"10.0.0.3/32"}}), "limited_on_host")
	in := []string{"10.0.0.200/32"}
	wantCode(t, try(Guest{}), "address_missing")
	wantCode(t, try(Guest{Addresses: []string{"10.0.0.200; flush ruleset"}}), "address_invalid")
	wantCode(t, try(Guest{in, []Target{{To: "10.0.0.1 accept; flush ruleset"}}}), "address_invalid")
	wantCode(t, try(Guest{in, []Target{{"10.0.0.1/32", "tcp accept", 1}}}), "port_invalid")
	wantCode(t, try(Guest{in, []Target{{"10.0.0.1/32", "tcp", 0}}}), "port_invalid")
	wantCode(t, try(Guest{in, []Target{{"10.0.0.1/32", "tcp", 70000}}}), "port_invalid")
	wantCode(t, a.SetGuests(ctx, "wg0", make([]Guest, maxGuests+1)), "too_many")
	wantCode(t, a.SetGuests(ctx, "wg9", nil), "interface_not_managed")
	if f.runs != 0 {
		t.Error("something was set")
	}
	for body, code := range map[string]int{`{"guests":[]}`: 200, `{"rules":"x"}`: 400, `{"guests":[{"addresses":["x"]}]}`: 422} {
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, httptest.NewRequest("PUT", "/v1/interfaces/wg0/guests", strings.NewReader(body)))
		if w.Code != code {
			t.Error(body, w.Code, w.Body)
		}
	}
	if !slices.Equal(a.restricted(ctx, "wg0"), []string{}) {
		t.Error("restricted")
	}
}
