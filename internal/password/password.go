// SPDX-License-Identifier: MPL-2.0

// Package password stores passwords with Argon2id.
package password

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Second recommendation of RFC 9106.
const (
	rounds  = 3
	memory  = 64 * 1024 // KiB
	threads = 4
	length  = 32
)

// Limits for new passwords.
const (
	MinLength = 12
	MaxLength = 1024
)

// Each check needs 64 MB. More than two at once could use up the memory of a
// small server.
var slots = make(chan struct{}, 2)

// Acceptable says whether a new password is long enough.
func Acceptable(pw string) bool {
	return len(pw) <= MaxLength && utf8.ValidString(pw) && utf8.RuneCountInString(pw) >= MinLength
}

func derive(ctx context.Context, pw string, salt []byte) ([]byte, error) {
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return argon2.IDKey([]byte(pw), salt, rounds, memory, threads, length), nil
}

var b64 = base64.RawStdEncoding

// Hash makes the text that is stored.
func Hash(ctx context.Context, pw string) (string, error) {
	salt := make([]byte, 16)
	rand.Read(salt)
	h, err := derive(ctx, pw, salt)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, memory, rounds, threads, b64.EncodeToString(salt), b64.EncodeToString(h)), nil
}

var errFormat = errors.New("stored password has an unknown form")

// Check compares a password with the stored text. An empty text means that the
// user doesn't exist: it takes the same time, so that nobody can find out names.
func Check(ctx context.Context, pw, stored string) (bool, error) {
	if len(pw) > MaxLength {
		return false, nil
	}
	if stored == "" {
		_, err := derive(ctx, pw, make([]byte, 16))
		return false, err
	}
	p := strings.Split(stored, "$")
	want := fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d", argon2.Version, memory, rounds, threads)
	if len(p) != 6 || strings.Join(p[:4], "$") != want {
		return false, errFormat
	}
	salt, err1 := b64.DecodeString(p[4])
	hash, err2 := b64.DecodeString(p[5])
	if err1 != nil || err2 != nil || len(hash) != length {
		return false, errFormat
	}
	h, err := derive(ctx, pw, salt)
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(h, hash) == 1, nil
}
