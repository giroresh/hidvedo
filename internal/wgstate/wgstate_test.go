// SPDX-License-Identifier: MPL-2.0

package wgstate

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseDump(t *testing.T) {
	in := "SECRET1\tPUB\t51820\toff\n" +
		"PEERB\tSECRET2\t203.0.113.7:4242\t10.0.0.3/32,fd00::3/128\t1767225600\t10\t20\t25\n" +
		"PEERA\t(none)\t(none)\t(none)\t0\t0\t0\toff\n"
	i, err := parseDump([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	a, b := i.Peers[0], i.Peers[1]
	if i.ListenPort != 51820 || !i.HasPrivateKey || a.PublicKey != "PEERA" || a.LastHandshake != nil || a.HasPresharedKey || len(a.AllowedIPs) != 0 {
		t.Errorf("%+v", i)
	}
	if !b.HasPresharedKey || len(b.AllowedIPs) != 2 || b.LastHandshake == nil || b.Keepalive != 25 || b.SentBytes != 20 {
		t.Errorf("%+v", b)
	}
	out, _ := json.Marshal(i)
	if strings.Contains(string(out), "SECRET") {
		t.Errorf("secret came out: %s", out)
	}
	for _, bad := range []string{"", "a\tb\n", "a\tb\tx\toff\n", "a\tb\t1\toff\nshort\n", "a\tb\t1\toff\np\t(none)\t(none)\t(none)\tx\t0\t0\toff\n"} {
		if _, err := parseDump([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		} else if strings.Contains(err.Error(), "short") {
			t.Errorf("output in the error: %v", err)
		}
	}
}

// Read is tested with a made-up "wg", so that the test needs neither root nor WireGuard.
func TestRead(t *testing.T) {
	for name, c := range map[string]struct {
		script string
		check  func(*Interface, error) bool
	}{
		"works": {`[ "$*" = "show wg0 dump" ] && printf 'S\tP\t7\toff\n'`, func(i *Interface, err error) bool { return err == nil && i.ListenPort == 7 }},
		"down":  {`echo "Unable to access interface: No such device" >&2; exit 1`, func(_ *Interface, err error) bool { return errors.Is(err, ErrDown) }},
		"not permitted": {`echo SECRET; echo "Operation not permitted" >&2; exit 1`, func(_ *Interface, err error) bool {
			return err != nil && !errors.Is(err, ErrDown) && !strings.Contains(err.Error(), "SECRET")
		}},
		"nonsense": {`echo hello`, func(_ *Interface, err error) bool { return err != nil }},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "wg"), []byte("#!/bin/sh\n"+c.script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", dir)
		if i, err := Read(t.Context(), "wg0"); !c.check(i, err) {
			t.Errorf("%s: %+v %v", name, i, err)
		}
	}
}
