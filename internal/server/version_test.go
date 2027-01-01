// SPDX-License-Identifier: MPL-2.0

package server

import (
	"os"
	"regexp"
	"testing"

	"hidvedo/api"
	"hidvedo/internal/agent"
)

// One version everywhere: programs, API description and images.
func TestVersionIsTheSameEverywhere(t *testing.T) {
	if agent.Version != Version {
		t.Errorf("agent %s, server %s", agent.Version, Version)
	}
	if m := regexp.MustCompile(`(?m)^  version: (\S+)$`).FindSubmatch(api.Spec); m == nil || string(m[1]) != Version {
		t.Errorf("the API description says %s", m)
	}
	image := regexp.MustCompile(`(?:localhost|ghcr\.io/giroresh)/hidvedo(?:-portal)?:([\w.-]+)`)
	for _, f := range []string{
		"quadlet/hidvedo.container", "quadlet/hidvedo-portal.container", "../docs/admin/installation.md", "../docs/admin/configuration.md", "container/Containerfile",
		"ansible/roles/hidvedo/defaults/main.yml", "ansible/roles/hidvedo/meta/argument_specs.yml",
	} {
		b, err := os.ReadFile("../../deploy/" + f)
		if err != nil {
			t.Fatal(err)
		}
		all := image.FindAllSubmatch(b, -1)
		if len(all) == 0 {
			t.Errorf("%s names no image", f)
		}
		for _, m := range all {
			if string(m[1]) != Version {
				t.Errorf("%s: %s instead of %s", f, m[0], Version)
			}
		}
	}
}
