// SPDX-License-Identifier: MPL-2.0

// Package limit slows down people who try out passwords and codes.
package limit

import (
	"sync"
	"time"
)

// Limiter counts failures per key, for example a user name or an address.
type Limiter struct {
	mu    sync.Mutex
	m     map[string]entry
	free  int  // failures without waiting
	all   bool // counts from the first failure on, see NewWide
	sweep time.Time
	now   func() time.Time
}

type entry struct {
	fails int
	until time.Time // no attempt before
	first time.Time
	last  time.Time
}

const (
	longest = 5 * time.Minute // short enough that nobody can lock others out for long
	forget  = 30 * time.Minute
	maxKeys = 10000
)

// New makes a limiter that allows some failures before it makes people wait.
func New(free int) *Limiter { return &Limiter{m: map[string]entry{}, free: free, now: time.Now} }

// NewWide makes a limiter for keys that strangers can use up for others, such as
// a name from any address. It starts anew half an hour after the first failure, so
// that a single visitor who has to wait elsewhere never reaches it.
func NewWide(free int) *Limiter { l := New(free); l.all = true; return l }

func (l *Limiter) old(e entry, now time.Time) bool {
	if l.all {
		return now.Sub(e.first) > forget
	}
	return now.Sub(e.last) > forget
}

// Begin reserves an attempt for all keys. If one of them has to wait, it returns
// how long. Attempts count as failed until Success is called, so that many at
// the same time don't get around the limit.
func (l *Limiter) Begin(keys ...string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	var wait time.Duration
	for _, k := range keys {
		if e := l.m[k]; !l.old(e, now) {
			wait = max(wait, e.until.Sub(now))
		}
	}
	if wait > 0 {
		return wait
	}
	if len(l.m)+len(keys) > maxKeys {
		l.makeRoom(now, len(keys))
	}
	for _, k := range keys {
		e := l.m[k]
		if l.old(e, now) {
			e = entry{first: now}
		}
		e.fails++
		e.last = now
		if over := e.fails - l.free; over >= 0 {
			e.until = now.Add(min(longest, time.Second<<min(over, 20)))
		}
		l.m[k] = e
	}
	return 0
}

// makeRoom keeps the memory small. Looking at all keys takes time, so at most once
// a minute; otherwise any of them have to go.
func (l *Limiter) makeRoom(now time.Time, n int) {
	if now.Sub(l.sweep) > time.Minute {
		l.sweep = now
		for k, e := range l.m {
			if l.old(e, now) {
				delete(l.m, k)
			}
		}
	}
	for k := range l.m {
		if len(l.m)+n <= maxKeys {
			return
		}
		delete(l.m, k)
	}
}

// Success forgets the failures of these keys.
func (l *Limiter) Success(keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		delete(l.m, k)
	}
}
