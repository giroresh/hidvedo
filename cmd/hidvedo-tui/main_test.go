// SPDX-License-Identifier: MPL-2.0

package main

import (
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrepare(t *testing.T) {
	dir := t.TempDir()
	env := map[string]string{"XDG_CONFIG_HOME": dir, "LANG": "hu_HU.UTF-8"}
	start := func(args ...string) error {
		out := &strings.Builder{}
		app, err := prepare(args, func(k string) string { return env[k] }, out)
		if (app == nil) == (err == nil) {
			t.Error(args, "app and error don't fit")
		}
		return err
	}
	if start() == nil {
		t.Error("no address")
	}
	if err := start("-help"); !errors.Is(err, flag.ErrHelp) {
		t.Error(err)
	}
	for _, a := range [][]string{{"a", "b"}, {"-language", "fr", "a"}, {"http://vpn.example.com"}, {"-token-file", "/nothing", "a"}} {
		if start(a...) == nil {
			t.Error(a, "is accepted")
		}
	}
	if err := start("vpn.example.com"); err != nil {
		t.Error(err)
	}
	if err := start(); err != nil {
		t.Error("the address isn't remembered:", err)
	}
	t.Setenv("HOME", filepath.Join(dir, "home")) // where it looks without XDG_CONFIG_HOME
	env["XDG_CONFIG_HOME"] = ""
	t.Setenv("XDG_CONFIG_HOME", "")
	if start() == nil {
		t.Error("another folder has the same address")
	}
	t.Setenv("HOME", "")
	if start("x") == nil {
		t.Error("no folder for settings")
	}
	env["XDG_CONFIG_HOME"] = dir
	token := filepath.Join(dir, "token")
	env["HIDVEDO_TOKEN_FILE"] = token
	for _, c := range []struct {
		text string
		mode os.FileMode
		ok   bool
	}{{"hv_abc\n", 0o600, true}, {"hv_abc\n", 0o644, false}, {"abc", 0o600, false}, {"hv_a b", 0o600, false}} {
		os.WriteFile(token, []byte(c.text), 0o600)
		os.Chmod(token, c.mode)
		if err := start(); (err == nil) != c.ok {
			t.Errorf("%q with %o: %v", c.text, c.mode, err)
		}
	}
	env["HIDVEDO_TOKEN_FILE"] = ""
	os.Chmod(filepath.Join(dir, "hidvedo"), 0o500)
	if os.Getuid() != 0 && start("other.example.com") == nil {
		t.Error("an address that can't be remembered")
	}
	os.Chmod(filepath.Join(dir, "hidvedo"), 0o700)
	os.WriteFile(filepath.Join(dir, "hidvedo", "servers.json"), []byte("{"), 0o600)
	if start("x") == nil {
		t.Error("a broken file is accepted")
	}
}
