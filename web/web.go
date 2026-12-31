// SPDX-License-Identifier: MPL-2.0

// Package web is the web page, built into the program.
// "npm run build" in this folder makes dist.
package web

import (
	"embed"
	"io/fs"
	"net/http"

	"hidvedo/internal/page"
)

//go:embed all:dist
var built embed.FS

// Handler serves the page.
func Handler() http.Handler {
	d, _ := fs.Sub(built, "dist") // the name is valid
	return page.Handler(d, "index.html", map[string]string{"api/docs": "docs.html"})
}
