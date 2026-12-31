// SPDX-License-Identifier: MPL-2.0

package limit

import (
	"fmt"
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := New(3)
	l.now = func() time.Time { return now }
	for i := range 3 {
		if d := l.Begin("a"); d != 0 {
			t.Fatalf("attempt %d has to wait %v", i, d)
		}
	}
	if d := l.Begin("a", "other"); d != time.Second {
		t.Errorf("wait %v", d)
	}
	if d := l.Begin("b"); d != 0 {
		t.Error("someone else has to wait")
	}
	// Waiting times grow, but not without end.
	last := time.Duration(0)
	for range 40 {
		now = now.Add(last)
		l.Begin("a")
		d := l.Begin("a")
		if d < last || d > longest {
			t.Fatalf("%v after %v", d, last)
		}
		last = d
	}
	if last != longest {
		t.Errorf("longest is %v", last)
	}
	l.Success("a")
	if d := l.Begin("a"); d != 0 {
		t.Error("still has to wait after a success")
	}
	now = now.Add(forget + time.Second)
	for range 3 {
		if d := l.Begin("a"); d != 0 {
			t.Error("old failures still count")
		}
	}
}

func TestMemoryStaysSmall(t *testing.T) {
	now := time.Unix(1000, 0)
	l := New(3)
	l.now = func() time.Time { return now }
	for i := range maxKeys + 1 {
		l.Begin(fmt.Sprint(i))
	}
	now = now.Add(forget + time.Second)
	l.Begin("new")
	if len(l.m) != 1 {
		t.Errorf("%d keys", len(l.m))
	}
}
