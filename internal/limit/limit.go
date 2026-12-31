// SPDX-License-Identifier: MPL-2.0

// Package limit slows down people who try out passwords and codes.
package limit

import (
	"sync"
	"time"
)

// Limiter counts failures per key, for example a user name or an address.
type Limiter struct {
	mu   sync.Mutex
	m    map[string]entry
	free int // failures without waiting
	now  func() time.Time
}

type entry struct {
	fails int
	until time.Time // no attempt before
	last  time.Time
}

const (
	longest = 5 * time.Minute // short enough that nobody can lock others out for long
	forget  = 30 * time.Minute
	maxKeys = 10000
)

// New makes a limiter that allows some failures before it makes people wait.
func New(free int) *Limiter { return &Limiter{m: map[string]entry{}, free: free, now: time.Now} }

// Begin reserves an attempt for all keys. If one of them has to wait, it returns
// how long. Attempts count as failed until Success is called, so that many at
// the same time don't get around the limit.
func (l *Limiter) Begin(keys ...string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	var wait time.Duration
	for _, k := range keys {
		if d := l.m[k].until.Sub(now); d > wait {
			wait = d
		}
	}
	if wait > 0 {
		return wait
	}
	if len(l.m) > maxKeys {
		for k, e := range l.m {
			if now.Sub(e.last) > forget {
				delete(l.m, k)
			}
		}
	}
	for _, k := range keys {
		e := l.m[k]
		if now.Sub(e.last) > forget {
			e = entry{}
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

// Success forgets the failures of these keys.
func (l *Limiter) Success(keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		delete(l.m, k)
	}
}
