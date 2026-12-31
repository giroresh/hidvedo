// SPDX-License-Identifier: MPL-2.0

package web

import (
	"net/http/httptest"
	"testing"
)

func TestHandler(t *testing.T) {
	w := httptest.NewRecorder()
	Handler().ServeHTTP(w, httptest.NewRequest("GET", "/", nil)) // built or not
	if w.Code != 200 && w.Code != 404 {
		t.Error(w.Code)
	}
}
