// SPDX-License-Identifier: MPL-2.0

package ids

import (
	"regexp"
	"testing"
)

func TestOrder(t *testing.T) {
	uuid7 := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	old := ""
	for range 20000 { // many in one millisecond, more than the counter has room for
		n := New()
		if n <= old || !uuid7.MatchString(n) {
			t.Fatal(old, n)
		}
		old = n
	}
}
