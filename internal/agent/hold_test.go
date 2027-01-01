// SPDX-License-Identifier: MPL-2.0

package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// twoInterfaces is an agent that looks after wg0 and after wg1, which was created.
func twoInterfaces(t *testing.T) (*Agent, *fakeNFT) {
	t.Helper()
	a, _, _ := changeAgent(t)
	if err := a.AllowCreate("wg1", t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(a.dir, "wg1.conf"), []byte("[Interface]\nAddress = 10.1.0.1/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fakeNFT{}
	a.runNFT = f.run
	a.AllowGuests(t.TempDir())
	return a, f
}

func guest(addr string) []Guest {
	return []Guest{{Addresses: []string{addr}, Allow: []Target{{"10.0.0.1/32", "tcp", 443}}}}
}

// At the start of the computer, the agent has only the permission for the firewall
// and doesn't know interfaces that were created.
func TestGuestsAfterRestart(t *testing.T) {
	a, f := twoInterfaces(t)
	ctx := t.Context()
	for name, addr := range map[string]string{"wg0": "10.0.0.200/32", "wg1": "10.1.0.200/32"} {
		if err := a.SetGuests(ctx, name, guest(addr)); err != nil {
			t.Fatal(err)
		}
	}
	all := f.rules
	for _, names := range []string{"wg0", ""} {
		boot, err := New(names, a.dir)
		if err != nil {
			t.Fatal(err)
		}
		boot.runNFT = f.run
		boot.AllowGuests(a.guestDir)
		f.rules = ""
		if err := boot.ApplyGuests(ctx); err != nil || f.rules != all {
			t.Errorf("with %q: %v\n%s", names, err, f.rules)
		}
	}
}

// Whatever set other rules, we don't say that a guest is held back, and repair it.
func TestGuestsWithOtherRules(t *testing.T) {
	a, f := twoInterfaces(t)
	ctx := t.Context()
	for name, addr := range map[string]string{"wg0": "10.0.0.200/32", "wg1": "10.1.0.200/32"} {
		if err := a.SetGuests(ctx, name, guest(addr)); err != nil {
			t.Fatal(err)
		}
	}
	all := f.rules
	f.rules = guestRules(map[string][]Guest{"wg0": guest("10.0.0.200/32")})
	if r := a.restricted(ctx, "wg1"); len(r) != 0 {
		t.Error("says restricted, but there is no rule for it:", r)
	}
	if err := a.SetGuests(ctx, "wg1", guest("10.1.0.200/32")); err != nil || f.rules != all {
		t.Error("the rules weren't repaired", err)
	}
	if r := a.restricted(ctx, "wg1"); len(r) != 1 {
		t.Error(r)
	}
}

// What a guest sends is checked each time, not only when it connects.
func TestGuestConnectionsEnd(t *testing.T) {
	r := guestRules(map[string][]Guest{"wg0": guest("10.0.0.200/32"), "bad name; flush": guest("10.0.0.201/32")})
	for l := range strings.Lines(r) {
		if strings.Contains(l, "established") && !strings.Contains(l, "ct direction reply") || strings.Contains(l, "related") && !strings.Contains(l, "icmp") {
			t.Error("lets a guest go on:", l)
		}
	}
	if !strings.Contains(r, "established") || strings.Contains(r, "flush") {
		t.Error(r)
	}
}

func TestPartOfAProtectedDevice(t *testing.T) {
	a, f, file := changeAgent(t)
	f.peers[key('b')].AllowedIPs = []string{"10.0.0.64/28", "192.168.7.0/24"}
	if err := a.Limit("", key('b'), ""); err != nil {
		t.Fatal(err)
	}
	add := func(k byte, ip string) error {
		return apply(t, a, file(), Action{Do: "add", PublicKey: key(k), AllowedIPs: []string{ip}})
	}
	wantCode(t, add('c', "10.0.0.65"), "address_in_use")
	if err := add('c', "10.0.0.80"); err != nil {
		t.Error(err)
	}
	// Somebody who gets everything doesn't keep others from getting an address.
	f.peers[key('b')].AllowedIPs = []string{"0.0.0.0/0"}
	if err := add('d', "10.0.0.66"); err != nil {
		t.Error(err)
	}
}

// If the time is over in the middle, there is still time for going back.
func TestUndoAfterTimeout(t *testing.T) {
	a, f, file := changeAgent(t)
	before := file()
	run := a.runWG
	over := false
	a.runWG = func(ctx context.Context, in string, args ...string) ([]byte, error) {
		if args[0] == "set" && !over {
			over = true
			run(ctx, in, args...)
			return nil, context.DeadlineExceeded
		}
		if d, ok := ctx.Deadline(); over && (!ok || time.Until(d) < 10*time.Second || time.Until(d) > 16*time.Second) {
			return nil, errors.New("no time left")
		}
		return run(ctx, in, args...)
	}
	wantCode(t, apply(t, a, before, Action{Do: "remove", PublicKey: key('a')}), "change_undone")
	if file() != before || f.peers[key('a')] == nil {
		t.Error("not as before")
	}
	a.runWG = func(ctx context.Context, in string, args ...string) ([]byte, error) {
		if args[0] == "set" {
			return nil, errors.New("broken")
		}
		return run(ctx, in, args...)
	}
	wantCode(t, apply(t, a, before, Action{Do: "remove", PublicKey: key('a')}), "undo_failed")
}

func TestVersionsOfSimilarNames(t *testing.T) {
	dir := t.TempDir()
	for i := range keepOld + 3 {
		if err := keepVersion(dir, "wg0-guests", []byte(fmt.Sprint(i))); err != nil {
			t.Fatal(err)
		}
		if err := keepVersion(dir, "wg0", []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if all, _ := filepath.Glob(filepath.Join(dir, "*.conf")); len(all) != 2*keepOld {
		t.Error(len(all))
	}
}
