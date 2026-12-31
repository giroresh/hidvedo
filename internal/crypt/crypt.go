// SPDX-License-Identifier: MPL-2.0

// Package crypt encrypts secrets for the database.
//
// Three layers: the master key protects one key per tenant, the tenant key
// protects one key per secret, and that key encrypts the secret. Everything is
// AES-256-GCM. The purpose (tenant, record, version) is bound to the data, so
// that an encrypted secret can't be moved to another record.
package crypt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Key is a 256-bit key.
type Key [32]byte

// String keeps a key out of logs that print it by mistake.
func (Key) String() string { return "(key)" }

// GoString does the same for %#v.
func (Key) GoString() string { return "(key)" }

// ErrOpen means: wrong key, wrong purpose or changed data.
var ErrOpen = errors.New("secret can't be decrypted")

// NewKey makes a random key.
func NewKey() (k Key) {
	rand.Read(k[:])
	return k
}

const format = 1 // first byte of everything encrypted, for later changes

func aead(k Key) cipher.AEAD {
	b, err := aes.NewCipher(k[:])
	if err != nil {
		panic(err) // only possible with a wrong key length
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return g
}

func seal(k Key, purpose string, plain []byte) []byte {
	g := aead(k)
	out := make([]byte, 1+g.NonceSize(), 1+g.NonceSize()+len(plain)+g.Overhead())
	out[0] = format
	rand.Read(out[1:])
	return g.Seal(out, out[1:1+g.NonceSize()], plain, []byte(purpose))
}

func open(k Key, purpose string, box []byte) ([]byte, error) {
	g := aead(k)
	n := 1 + g.NonceSize()
	if len(box) < n || box[0] != format {
		return nil, ErrOpen
	}
	p, err := g.Open(nil, box[1:n], box[n:], []byte(purpose))
	if err != nil {
		return nil, ErrOpen
	}
	return p, nil
}

// WrapKey protects a tenant key with the master key.
func WrapKey(master, tenant Key, purpose string) []byte {
	return seal(master, "key:"+purpose, tenant[:])
}

// UnwrapKey is the reverse of WrapKey.
func UnwrapKey(master Key, purpose string, box []byte) (k Key, err error) {
	p, err := open(master, "key:"+purpose, box)
	if err != nil || len(p) != len(k) {
		return Key{}, ErrOpen
	}
	copy(k[:], p)
	clear(p)
	return k, nil
}

const wrappedLen = 1 + 12 + 32 + 16

// Seal encrypts a secret with its own new key.
func Seal(tenant Key, purpose string, plain []byte) []byte {
	k := NewKey()
	return append(WrapKey(tenant, k, purpose), seal(k, purpose, plain)...)
}

// Open is the reverse of Seal.
func Open(tenant Key, purpose string, box []byte) ([]byte, error) {
	if len(box) < wrappedLen {
		return nil, ErrOpen
	}
	k, err := UnwrapKey(tenant, purpose, box[:wrappedLen])
	if err != nil {
		return nil, err
	}
	return open(k, purpose, box[wrappedLen:])
}

// Derive makes a secret from a key that is always the same for the same purpose.
func Derive(tenant Key, purpose string) []byte {
	b, err := hkdf.Key(sha256.New, tenant[:], nil, "hidvedo/"+purpose, 32)
	if err != nil {
		panic(err) // only with an impossible length
	}
	return b
}

const keyFile = "master.key"

// CreateMaster makes the master key file. It never replaces an existing one.
func CreateMaster(dir string) (Key, error) {
	k := NewKey()
	f, err := os.OpenFile(filepath.Join(dir, keyFile), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return Key{}, err
	}
	_, err = f.WriteString(base64.StdEncoding.EncodeToString(k[:]) + "\n")
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return Key{}, err
	}
	return k, nil
}

// LoadMaster reads the master key file and refuses one that others may read.
func LoadMaster(dir string) (k Key, err error) {
	path := filepath.Join(dir, keyFile)
	st, err := os.Stat(path)
	if err != nil {
		return Key{}, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return Key{}, fmt.Errorf("%s may be read by others, allow only its owner (chmod 600)", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return Key{}, err
	}
	p, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(p) != len(k) {
		return Key{}, fmt.Errorf("%s doesn't contain a valid key", path) // never the content
	}
	copy(k[:], p)
	return k, nil
}
