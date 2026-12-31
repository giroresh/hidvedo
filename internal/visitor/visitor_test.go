// SPDX-License-Identifier: MPL-2.0

package visitor

import (
	"net/http/httptest"
	"testing"
)

func TestAddr(t *testing.T) {
	trusted, err := Proxies("127.0.0.1 10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Proxies("nonsense"); err == nil {
		t.Error("nonsense was accepted")
	}
	for _, c := range []struct{ remote, forwarded, want string }{
		{"203.0.113.9:1", "1.2.3.4", "203.0.113.9"}, // not a proxy: invented
		{"127.0.0.1:1", "1.2.3.4", "1.2.3.4"},
		{"127.0.0.1:1", "9.9.9.9, 1.2.3.4", "1.2.3.4"}, // the first part is invented
		{"127.0.0.1:1", "1.2.3.4, 10.1.1.1", "1.2.3.4"},
		{"127.0.0.1:1", "", "127.0.0.1"},
		{"127.0.0.1:1", "nonsense", "127.0.0.1"},
		{"[::ffff:127.0.0.1]:1", "2001:db8::1", "2001:db8::1"},
		{"@", "1.2.3.4", "@"},
		{"name:1", "1.2.3.4", "name"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		if c.forwarded != "" {
			r.Header.Set("X-Forwarded-For", c.forwarded)
		}
		if got := Addr(r, trusted); got != c.want {
			t.Errorf("%+v: %s", c, got)
		}
	}
}
