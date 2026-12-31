// SPDX-License-Identifier: MPL-2.0

// Package page serves the files of a built web page.
package page

import (
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// policy lets the browser load only our own files. Even if somebody managed
// to get a script into a name of a device, it wouldn't run.
const policy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self'; " +
	"form-action 'none'; base-uri 'none'; frame-ancestors 'none'"

// Handler serves files. start is the name of the page for "/", names are other
// addresses of files.
func Handler(files fs.FS, start string, names map[string]string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "only GET", http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if name == "" {
			name = start
		} else if n := names[name]; n != "" {
			name = n
		}
		b, err := fs.ReadFile(files, name)
		if err != nil || strings.HasPrefix(path.Base(name), ".") {
			if name == start {
				http.Error(w, "The web page was not built into this program. Run \"npm ci && npm run build\" in the folder web, then build the program again. The API works.", http.StatusNotFound)
				return
			}
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", policy)
		h.Set("Cache-Control", "no-cache")
		if strings.HasPrefix(name, "assets/") { // their names change with their content
			h.Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		// Not from the system: a container has no list of types.
		t := map[string]string{".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".txt": "text/plain; charset=utf-8"}[path.Ext(name)]
		if t == "" {
			t = "application/octet-stream"
		}
		h.Set("Content-Type", t)
		if r.Method == http.MethodGet {
			w.Write(b)
		}
	})
}
