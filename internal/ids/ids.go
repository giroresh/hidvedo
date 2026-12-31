// SPDX-License-Identifier: MPL-2.0

// Package ids makes the IDs of records and random secrets.
package ids

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"sync"
	"time"
)

var last struct {
	sync.Mutex
	n uint64 // milliseconds and, in the lowest 12 bits, a counter
}

// New makes a UUID version 7 (RFC 9562): sortable by time, otherwise random. The
// counter keeps the order within a millisecond, which the change log needs.
func New() string {
	last.Lock()
	last.n = max(uint64(time.Now().UnixMilli())<<12, last.n+1)
	n := last.n
	last.Unlock()
	var b [16]byte
	rand.Read(b[:])
	binary.BigEndian.PutUint64(b[:8], n>>12<<16|0x7000|n&0xfff)
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// Token makes a random secret with 256 bits, for sessions and links.
func Token() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// Hash is what the database keeps of a token. A plain hash is enough because
// tokens are random; passwords need package password.
func Hash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

const letters = "ABCDEFGHJKMNPQRSTUVWXYZ23456789" // without 0 O 1 I L

// Code makes a code that people can type, for example "K7QM-2XPD-94TB".
func Code(groups int) string {
	out := make([]byte, 0, groups*5)
	var b [1]byte
	for i := 0; i < groups*4; {
		rand.Read(b[:])
		if int(b[0]) >= 256/len(letters)*len(letters) {
			continue // otherwise some letters would be more frequent
		}
		if i > 0 && i%4 == 0 {
			out = append(out, '-')
		}
		out = append(out, letters[int(b[0])%len(letters)])
		i++
	}
	return string(out)
}
