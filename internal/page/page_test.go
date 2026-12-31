// SPDX-License-Identifier: MPL-2.0

package page

import (
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestHandler(t *testing.T) {
	f := func(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }
	h := Handler(fstest.MapFS{"index.html": f("start"), "docs.html": f("docs"), "assets/a.js": f("js"), "x.bin": f("bin"), ".gitkeep": f("")}, "index.html", map[string]string{"api/docs": "docs.html"})
	for _, c := range []struct {
		method, path string
		status       int
		body, typ    string
	}{
		{"GET", "/", 200, "start", "text/html; charset=utf-8"},
		{"GET", "/api/docs", 200, "docs", "text/html; charset=utf-8"},
		{"GET", "/assets/a.js", 200, "js", "text/javascript; charset=utf-8"},
		{"GET", "/x.bin", 200, "bin", "application/octet-stream"},
		{"HEAD", "/", 200, "", "text/html; charset=utf-8"},
		{"POST", "/", 405, "only GET", ""},
		{"GET", "/assets", 404, "not found", ""},
		{"GET", "/.gitkeep", 404, "not found", ""},
		{"GET", "/../../etc/passwd", 404, "not found", ""},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(c.method, "/", nil)
		r.URL.Path = c.path
		h.ServeHTTP(w, r)
		if w.Code != c.status || strings.TrimSpace(w.Body.String()) != c.body || c.typ != "" && w.Header().Get("Content-Type") != c.typ {
			t.Errorf("%s %s: %d %q %s", c.method, c.path, w.Code, w.Body, w.Header().Get("Content-Type"))
		}
		if p := w.Header().Get("Content-Security-Policy"); w.Code == 200 && (!strings.Contains(p, "script-src 'self';") || strings.Contains(p, "unsafe")) {
			t.Errorf("policy %q", p)
		}
		if long := strings.Contains(w.Header().Get("Cache-Control"), "immutable"); w.Code == 200 && long != strings.HasPrefix(c.path, "/assets/") {
			t.Errorf("%s: wrong caching", c.path)
		}
	}
	w := httptest.NewRecorder()
	Handler(fstest.MapFS{}, "index.html", nil).ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 404 || !strings.Contains(w.Body.String(), "npm run build") {
		t.Errorf("not built: %d %s", w.Code, w.Body)
	}
}
