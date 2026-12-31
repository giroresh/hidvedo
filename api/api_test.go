// SPDX-License-Identifier: MPL-2.0

package api

import (
	"bytes"
	"testing"
)

func TestSpec(t *testing.T) {
	if !bytes.HasPrefix(Spec, []byte("openapi: 3.2")) || !bytes.Contains(Spec, []byte("\ncomponents:\n")) {
		t.Error("openapi.yaml isn't built in")
	}
}
