// SPDX-License-Identifier: MPL-2.0

package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"regexp"
	"strings"

	"hidvedo/internal/store"
)

const (
	brandSetting = "brand"
	largestLogo  = 100 << 10
)

// Brand is how the page looks for an organisation. Empty fields: as delivered.
type Brand struct {
	Name  string `json:"name"`
	Color string `json:"color"` // #rrggbb; the page makes shades with enough contrast from it
	// Logo is a data: address. Browsers never run scripts of a picture that is
	// loaded this way, and the picture has no address of its own to open.
	Logo string `json:"logo"`
}

var validColor = regexp.MustCompile(`^#[0-9a-f]{6}$`)

func (s *Server) loadBrand(ctx context.Context) error {
	var b Brand
	box, err := s.Store.Setting(ctx, s.Tenant.ID, brandSetting)
	if err == nil {
		err = s.openJSON("setting/"+brandSetting, box, &b)
	} else if errors.Is(err, store.ErrNotFound) {
		err = nil
	}
	s.brand.Store(&b)
	return err
}

func (s *Server) getBrand(w http.ResponseWriter, r *http.Request, _ *request) error {
	return reply(w, r, http.StatusOK, s.brand.Load())
}

func (s *Server) setBrand(w http.ResponseWriter, r *http.Request, q *request) error {
	var b Brand
	if err := read(r, &b); err != nil {
		return err
	}
	b.Name, b.Color = strings.TrimSpace(b.Name), strings.ToLower(strings.TrimSpace(b.Color))
	if b.Name != "" {
		if err := checkName("name", b.Name); err != nil {
			return err
		}
	}
	if b.Color != "" && !validColor.MatchString(b.Color) {
		return invalid("color", "color_invalid")
	}
	if code := checkLogo(b.Logo); code != "" {
		return invalid("logo", code)
	}
	unlock := s.oneAtATime()
	defer unlock()
	box, err := s.sealJSON("setting/"+brandSetting, b)
	if err != nil {
		return err
	}
	c := by(q.user, q, "settings.brand", "")
	c.Detail = map[string]any{"name": b.Name, "color": b.Color, "logo": b.Logo != ""}
	if err := s.Store.SetSetting(r.Context(), s.Tenant.ID, brandSetting, box, c); err != nil {
		return err
	}
	s.brand.Store(&b)
	return reply(w, r, http.StatusOK, b)
}

// checkLogo returns what is wrong. The content must be what the type says.
func checkLogo(logo string) string {
	if logo == "" {
		return ""
	}
	kind, data, _ := strings.Cut(logo, ";base64,")
	b, err := base64.StdEncoding.DecodeString(data)
	if len(b) > largestLogo {
		return "logo_too_large"
	}
	ok := false
	switch kind {
	case "data:image/png":
		ok = bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n"))
	case "data:image/jpeg":
		ok = bytes.HasPrefix(b, []byte("\xff\xd8\xff"))
	case "data:image/webp":
		ok = len(b) > 12 && string(b[:4]) == "RIFF" && string(b[8:12]) == "WEBP"
	case "data:image/svg+xml":
		ok = bytes.Contains(b, []byte("<svg"))
	}
	if err != nil || !ok {
		return "logo_invalid"
	}
	return ""
}
