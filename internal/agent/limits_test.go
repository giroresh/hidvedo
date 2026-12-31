// SPDX-License-Identifier: MPL-2.0

package agent

import (
	"testing"

	"hidvedo/internal/wgconf"
)

func TestLimit(t *testing.T) {
	a := &Agent{}
	for _, bad := range [][2]string{{"10.0.0.1/24", ""}, {"10.0.0.4", ""}, {"x", ""}, {",", ""}, {"", "abc"}, {"", " , "}, {"10.0.0.0/24 y", ""}} {
		if a.Limit(bad[0], bad[1], "") == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if err := a.Limit("", "", ""); err != nil || !a.limits.Allow(key('a'), []string{"1.2.3.4/32"}) {
		t.Error("without limits everything stays as it was", err)
	}
	if err := a.Limit("10.0.0.128/25, fd00::/112", key('b'), ""); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		key byte
		ips []string
		ok  bool
	}{
		{'a', []string{"10.0.0.200/32", "fd00::9/128"}, true},
		{'a', []string{"10.0.0.200/32", "10.0.0.2/32"}, false}, // all must be inside
		{'a', []string{"10.0.0.0/24"}, false},                  // bigger than the range
		{'a', []string{"fd01::9/128"}, false},
		{'a', []string{"nonsense"}, false},
		{'b', []string{"10.0.0.200/32"}, false},
	} {
		if a.limits.Allow(key(c.key), c.ips) != c.ok {
			t.Errorf("%c %v: want %v", c.key, c.ips, c.ok)
		}
	}
}

// What a server that was broken into would try.
func TestLimitsHold(t *testing.T) {
	a, f, file := changeAgent(t)
	start := file()
	add := func(ip string) Action { return Action{Do: "add", PublicKey: key('c'), AllowedIPs: []string{ip}} }
	if err := a.Limit("10.0.0.2/32 10.0.0.128/25", key('a'), ""); err != nil {
		t.Fatal(err)
	}
	for _, x := range [][]Action{
		{{Do: "remove", PublicKey: key('a')}}, {{Do: "pause", PublicKey: key('a')}}, // protected, although inside the range
		{{Do: "remove", PublicKey: key('b')}}, {{Do: "pause", PublicKey: key('b')}}, // outside
		{{Do: "remove", PublicKey: key('b')}, add("10.0.0.3")}, // its address for another key
		{add("10.0.0.4")},
		{add("10.0.0.200"), {Do: "pause", PublicKey: key('b')}}, // together or not at all
	} {
		wantCode(t, apply(t, a, start, x...), "limited_on_host")
	}
	if file() != start || len(f.peers) != 2 {
		t.Fatal("something was changed")
	}
	if err := apply(t, a, start, add("10.0.0.200")); err != nil {
		t.Error(err)
	}
	for _, do := range []string{"pause", "resume", "remove"} {
		if err := apply(t, a, file(), Action{Do: do, PublicKey: key('c')}); err != nil {
			t.Error(do, err)
		}
	}
	// Paused before the limit was set.
	a.limits = Limits{}
	if err := apply(t, a, file(), Action{Do: "pause", PublicKey: key('b')}); err != nil {
		t.Fatal(err)
	}
	if err := a.Limit("10.0.0.128/25", "", ""); err != nil {
		t.Fatal(err)
	}
	wantCode(t, apply(t, a, file(), Action{Do: "resume", PublicKey: key('b')}), "limited_on_host")
	wantCode(t, apply(t, a, file(), Action{Do: "remove", PublicKey: key('b')}), "limited_on_host")
	if len(wgconf.Parse([]byte(file())).Paused) != 1 {
		t.Error("the paused device is gone")
	}
}
