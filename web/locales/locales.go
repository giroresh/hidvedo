// SPDX-License-Identifier: MPL-2.0

// Package locales has the texts of the web page for programs written in Go, so that
// both say the same.
package locales

import (
	"embed"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

//go:embed *.json
var files embed.FS

// Names are the languages, each in its own words.
var Names = map[string]string{"en": "English", "de": "Deutsch", "hu": "Magyar"}

// Texts are all texts in one language.
type Texts struct {
	Language string
	texts    map[string]string
	english  map[string]string
}

func load(l string) map[string]string {
	b, _ := files.ReadFile(l + ".json") // both are checked by the test
	m := map[string]string{}
	json.Unmarshal(b, &m)
	return m
}

// Pick takes the first of the wanted languages that we have, otherwise English. It
// also understands values such as de_AT.UTF-8.
func Pick(wanted ...string) Texts {
	l := "en"
	for _, w := range wanted {
		w, _, _ = strings.Cut(strings.ToLower(strings.ReplaceAll(w, "_", "-")), "-")
		w, _, _ = strings.Cut(w, ".")
		if Names[w] != "" {
			l = w
			break
		}
	}
	return Texts{l, load(l), load("en")}
}

// Has says whether there is a text, for example for the code of an error.
func (t Texts) Has(key string) bool { return t.english[key] != "" }

var hole = regexp.MustCompile(`\{\w+\}`)

// T returns a text. Holes such as {name} are filled from pairs of name and value.
func (t Texts) T(key string, pairs ...any) string {
	p := map[string]any{}
	for i := 0; i+1 < len(pairs); i += 2 {
		p[fmt.Sprint(pairs[i])] = pairs[i+1]
	}
	return t.With(key, p)
}

// With is T with the values in a map.
func (t Texts) With(key string, p map[string]any) string {
	s := t.texts[key]
	if s == "" {
		s = t.english[key]
	}
	if s == "" {
		return key
	}
	return hole.ReplaceAllStringFunc(s, func(h string) string {
		if v, ok := p[h[1:len(h)-1]]; ok {
			return fmt.Sprint(v)
		}
		if h == "{peer_name}" {
			return "?"
		}
		return h
	})
}
