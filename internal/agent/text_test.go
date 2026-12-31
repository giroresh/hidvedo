// SPDX-License-Identifier: MPL-2.0

package agent

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// Every code used anywhere needs a text, and every text a code.
func TestTextsComplete(t *testing.T) {
	used := map[string]bool{}
	re := regexp.MustCompile(`(?:note\(|add\(|Notice\{Code: )"([a-z_]+)"`)
	for _, dir := range []string{"../wgconf", "."} {
		files, _ := filepath.Glob(dir + "/*.go")
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range re.FindAllStringSubmatch(string(b), -1) {
				used[m[1]] = true
			}
		}
	}
	for _, c := range []string{"interface_not_managed", "invalid_json", "change_failed"} {
		delete(used, c) // only for the server
	}
	for c := range used {
		if texts[c] == "" {
			t.Errorf("no text for %s", c)
		}
	}
	for c := range texts {
		if !used[c] {
			t.Errorf("text without use: %s", c)
		}
	}
}
