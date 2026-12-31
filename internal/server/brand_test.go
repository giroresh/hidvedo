// SPDX-License-Identifier: MPL-2.0

package server

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestBrand(t *testing.T) {
	d := newDevices(t)
	data := func(kind, content string) string {
		return "data:" + kind + ";base64," + base64.StdEncoding.EncodeToString([]byte(content))
	}
	svg := data("image/svg+xml", `<svg xmlns="http://www.w3.org/2000/svg"/>`)
	for _, x := range []struct{ name, color, logo, code string }{
		{strings.Repeat("x", 101), "", "", "too_long"},
		{"", "red;x:url(//a)", "", "color_invalid"},
		{"", "", "https://example.com/a.png", "logo_invalid"},
		{"", "", data("text/html", "<svg"), "logo_invalid"},
		{"", "", data("image/png", "<svg"), "logo_invalid"},
		{"", "", data("image/svg+xml", "<html>"), "logo_invalid"},
		{"", "", data("image/svg+xml", "<svg"+strings.Repeat(" ", largestLogo)), "logo_too_large"},
	} {
		if a := d.do("PUT", "/brand", obj{"name": x.name, "color": x.color, "logo": x.logo}); a.Code != 422 || !strings.Contains(a.Raw, x.code) {
			t.Errorf("%s: %d %.200s", x.code, a.Code, a.Raw)
		}
	}
	for _, logo := range []string{data("image/png", "\x89PNG\r\n\x1a\nx"), data("image/jpeg", "\xff\xd8\xffx"), data("image/webp", "RIFF1234WEBPx"), svg} {
		if a := d.do("PUT", "/brand", obj{"name": " Example Ltd. ", "color": "#FFCC00", "logo": logo}); a.Code != 200 {
			t.Error(a.Raw)
		}
	}
	// A restart reads it again.
	d.brand.Store(&Brand{})
	if err := d.Load(t.Context()); err != nil {
		t.Fatal(err)
	}
	d.do("POST", "/auth/logout", nil)
	if a := d.do("GET", "/brand", nil); a.Code != 200 || a.Body["name"] != "Example Ltd." || a.Body["color"] != "#ffcc00" || a.Body["logo"] != svg {
		t.Error("the login page doesn't see it", a.Raw)
	}
	if a := d.do("PUT", "/brand", obj{"name": "x"}); a.Code != 401 {
		t.Error("changed without a login", a.Code)
	}
}
