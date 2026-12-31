// SPDX-License-Identifier: MPL-2.0

package locales

import "testing"

func TestTexts(t *testing.T) {
	for l := range Names {
		x := Pick(l)
		if x.Language != l || len(x.texts) != len(x.english) || len(x.texts) < 100 {
			t.Errorf("%s: %q with %d of %d texts", l, x.Language, len(x.texts), len(x.english))
		}
	}
}

func TestPick(t *testing.T) {
	for want, in := range map[string][]string{"de": {"", "de_AT.UTF-8"}, "hu": {"hu-HU", "de"}, "en": {"C.UTF-8", "fr"}} {
		if got := Pick(in...).Language; got != want {
			t.Errorf("%v: %s", in, got)
		}
	}
}

func TestT(t *testing.T) {
	x := Pick("en")
	for _, c := range [][2]string{
		{x.T("q4", "name", "{x}"), "Connect {x}"}, // values aren't filled again
		{x.T("q4"), "Connect {name}"},
		{x.T("nonsense"), "nonsense"},
		{x.With("e_public_key_in_use", nil), "This key already belongs to ?."},
	} {
		if c[0] != c[1] {
			t.Errorf("%q, not %q", c[0], c[1])
		}
	}
	delete(x.texts, "yes")
	if x.english["yes"] = "Yes"; x.T("yes") != "Yes" || !x.Has("yes") || x.Has("nonsense") {
		t.Error("English isn't the fallback")
	}
}
