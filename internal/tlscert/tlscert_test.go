// SPDX-License-Identifier: MPL-2.0

package tlscert

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"
)

func TestGenerated(t *testing.T) {
	dir := t.TempDir()
	s, isNew, err := Generated(dir, []string{"vpn.example.com", "10.0.0.1", ""})
	if err != nil || !isNew {
		t.Fatal(isNew, err)
	}
	c := s.Leaf()
	if c.VerifyHostname("vpn.example.com") != nil || c.VerifyHostname("10.0.0.1") != nil || c.VerifyHostname("other") == nil {
		t.Error("wrong names")
	}
	if !regexp.MustCompile(`^([0-9A-F]{2}:){31}[0-9A-F]{2}$`).MatchString(Fingerprint(c)) {
		t.Error(Fingerprint(c))
	}
	if st, _ := os.Stat(filepath.Join(dir, "page.key")); st.Mode().Perm() != 0o600 {
		t.Error("others may read the key")
	}
	again, isNew, err := Generated(dir, nil)
	if err != nil || isNew || Fingerprint(again.Leaf()) != Fingerprint(c) {
		t.Error("not the same certificate after a restart")
	}
}

func TestRenewal(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	s, _, err := Generated(a, nil)
	if err != nil {
		t.Fatal(err)
	}
	old := Fingerprint(s.Leaf())
	if _, _, err := Generated(b, nil); err != nil {
		t.Fatal(err)
	}
	put := func(name string, data []byte) {
		if err := os.WriteFile(filepath.Join(a, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	get := func() string {
		s.checked = time.Time{}
		c, err := s.Get(nil)
		if err != nil {
			t.Fatal(err)
		}
		return Fingerprint(c.Leaf)
	}
	put("page.crt", []byte("broken"))
	if get() != old {
		t.Error("a broken file replaced the certificate")
	}
	for _, n := range []string{"page.crt", "page.key"} {
		d, _ := os.ReadFile(filepath.Join(b, n))
		put(n, d)
	}
	if get() == old {
		t.Error("renewal not noticed")
	}
}

func TestErrors(t *testing.T) {
	dir := t.TempDir()
	if _, err := Files(dir+"/x", dir+"/y"); err == nil {
		t.Error("missing files accepted")
	}
	if _, _, err := Generated(dir+"/missing", nil); err == nil {
		t.Error("missing folder accepted")
	}
	os.WriteFile(dir+"/page.crt", []byte("x"), 0o600)
	os.WriteFile(dir+"/page.key", []byte("x"), 0o600)
	if _, _, err := Generated(dir, nil); err == nil {
		t.Error("broken files were replaced without asking")
	}
}
