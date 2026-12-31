// SPDX-License-Identifier: MPL-2.0

package ids

import (
	"regexp"
	"testing"
)

func TestShapes(t *testing.T) {
	for name, c := range map[string]struct {
		make func() string
		re   string
	}{
		"id":    {New, `^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`},
		"token": {Token, `^[A-Za-z0-9_-]{43}$`},
		"code":  {func() string { return Code(3) }, `^[A-HJKMNP-Z2-9]{4}(-[A-HJKMNP-Z2-9]{4}){2}$`},
	} {
		seen := map[string]bool{}
		for range 500 {
			s := c.make()
			if !regexp.MustCompile(c.re).MatchString(s) || seen[s] {
				t.Fatalf("%s: %q", name, s)
			}
			seen[s] = true
		}
	}
}

func TestIDsAreSortedByTime(t *testing.T) {
	if a, b := New(), New(); a[:13] > b[:13] {
		t.Errorf("%s after %s", a, b)
	}
}

func TestHash(t *testing.T) {
	if Hash("a") == Hash("b") || Hash("a") != "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb" {
		t.Error("wrong hash")
	}
}
