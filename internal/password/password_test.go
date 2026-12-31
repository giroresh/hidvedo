// SPDX-License-Identifier: MPL-2.0

package password

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestHashAndCheck(t *testing.T) {
	h, err := Hash(t.Context(), "correct horse battery")
	if err != nil || strings.Contains(h, "horse") {
		t.Fatalf("%s %v", h, err)
	}
	for pw, want := range map[string]bool{"correct horse battery": true, "Correct horse battery": false, "": false, strings.Repeat("x", MaxLength+1): false} {
		if ok, err := Check(t.Context(), pw, h); ok != want || err != nil {
			t.Errorf("%.20q: %v %v", pw, ok, err)
		}
	}
	for _, bad := range []string{"plain", "$argon2id$v=19$m=8,t=1,p=1$AAAA$AAAA", strings.Replace(h, "argon2id", "argon2i", 1), h[:len(h)-4], h + "$x"} {
		if ok, err := Check(t.Context(), "correct horse battery", bad); ok || err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// An unknown user must not be recognisable by a faster answer.
func TestUnknownUserTakesTime(t *testing.T) {
	start := time.Now()
	if ok, err := Check(t.Context(), "x", ""); ok || err != nil {
		t.Error(ok, err)
	}
	if d := time.Since(start); d < 5*time.Millisecond {
		t.Errorf("only %v", d)
	}
}

func TestAcceptable(t *testing.T) {
	for pw, want := range map[string]bool{"short": false, "tizenkét-őű": false, "tizenkét-őűá": true, "\xff-invalid-text-": false, strings.Repeat("a", MaxLength+1): false} {
		if Acceptable(pw) != want {
			t.Errorf("%.20q", pw)
		}
	}
}

func TestCancelled(t *testing.T) {
	slots <- struct{}{}
	slots <- struct{}{}
	defer func() { <-slots; <-slots }()
	ctx, stop := context.WithTimeout(t.Context(), time.Millisecond)
	defer stop()
	if _, err := Hash(ctx, "x"); err == nil {
		t.Error("didn't stop waiting")
	}
	for _, stored := range []string{"", "$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$" + strings.Repeat("A", 43)} {
		if _, err := Check(ctx, "x", stored); err == nil {
			t.Error("didn't stop waiting")
		}
	}
}
