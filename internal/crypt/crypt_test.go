// SPDX-License-Identifier: MPL-2.0

package crypt

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSealOpen(t *testing.T) {
	k := NewKey()
	box := Seal(k, "t1/factor/1", []byte("secret"))
	if p, err := Open(k, "t1/factor/1", box); err != nil || string(p) != "secret" {
		t.Fatalf("%q %v", p, err)
	}
	if bytes.Contains(box, []byte("secret")) {
		t.Error("not encrypted")
	}
	if bytes.Equal(box, Seal(k, "t1/factor/1", []byte("secret"))) {
		t.Error("the same secret looks the same twice")
	}
	if _, err := Open(k, "t2/factor/1", box); !errors.Is(err, ErrOpen) {
		t.Error("opened for another tenant")
	}
	if _, err := Open(NewKey(), "t1/factor/1", box); !errors.Is(err, ErrOpen) {
		t.Error("opened with another key")
	}
	// Any single changed byte and any shorter version must be refused.
	for i := range box {
		c := bytes.Clone(box)
		c[i] ^= 1
		if _, err := Open(k, "t1/factor/1", c); err == nil {
			t.Fatalf("change at %d not noticed", i)
		}
		if _, err := Open(k, "t1/factor/1", box[:i]); err == nil {
			t.Fatalf("cut at %d not noticed", i)
		}
	}
}

func TestWrapKey(t *testing.T) {
	m, k := NewKey(), NewKey()
	w := WrapKey(m, k, "t1")
	if got, err := UnwrapKey(m, "t1", w); err != nil || got != k {
		t.Error(err)
	}
	if _, err := UnwrapKey(m, "t2", w); err == nil {
		t.Error("opened for another tenant")
	}
	// A secret isn't a key, even with the same purpose.
	if _, err := UnwrapKey(m, "t1", seal(m, "t1", k[:])); err == nil {
		t.Error("a secret was accepted as a key")
	}
}

func TestKeyIsNotPrinted(t *testing.T) {
	k := Key{65, 66, 67}
	for _, s := range []string{fmt.Sprint(k), fmt.Sprintf("%+v", struct{ K Key }{k}), fmt.Sprintf("%#v", k), fmt.Sprintf("%s", k)} {
		if strings.Contains(s, "65") || strings.Contains(s, "ABC") || strings.Contains(s, "41") {
			t.Error(s)
		}
	}
}

func TestMasterFile(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadMaster(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file: %v", err)
	}
	k, err := CreateMaster(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := LoadMaster(dir); err != nil || got != k {
		t.Error(err)
	}
	if _, err := CreateMaster(dir); err == nil {
		t.Error("an existing master key was replaced")
	}
	path := filepath.Join(dir, keyFile)
	os.Chmod(path, 0o640)
	if _, err := LoadMaster(dir); err == nil {
		t.Error("a key that others may read was accepted")
	}
	os.WriteFile(path, []byte("SECRETBUTSHORT"), 0o600)
	os.Chmod(path, 0o600)
	if _, err := LoadMaster(dir); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("broken key: %v", err)
	}
}

func TestDerive(t *testing.T) {
	a, b := NewKey(), NewKey()
	x := Derive(a, "one")
	if len(x) != 32 || !bytes.Equal(x, Derive(a, "one")) || bytes.Equal(x, Derive(a, "two")) || bytes.Equal(x, Derive(b, "one")) || bytes.Equal(x, a[:]) {
		t.Error("derived secrets must depend on key and purpose, and on nothing else")
	}
}
