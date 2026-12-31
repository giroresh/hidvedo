// SPDX-License-Identifier: MPL-2.0

package directory

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"hidvedo/internal/directory/directorytest"
)

const base = "dc=example,dc=com"

func entries() []directorytest.Entry {
	person := func(uid, pw string, more map[string][]string) directorytest.Entry {
		f := map[string][]string{"objectClass": {"person"}, "uid": {uid}}
		for k, v := range more {
			f[k] = v
		}
		return directorytest.Entry{DN: "uid=" + uid + ",ou=people," + base, Password: pw, Fields: f}
	}
	return []directorytest.Entry{
		{DN: base}, {DN: "ou=people," + base}, {DN: "ou=groups," + base},
		{DN: "cn=reader," + base, Password: "read"},
		person("anna", "right", map[string][]string{"cn": {"Anna K"}, "displayName": {"Anna"}, "mail": {"anna@example.com"}, "entryUUID": {"AB-1"},
			"memberOf": {"cn=admins,ou=groups," + base, "cn=vpn,ou=groups," + base}}),
		person("bela", "right", map[string][]string{"cn": {"Béla"}, "objectGUID": {"\x01\xff"}}),
		person("twin", "right", nil), {DN: "uid=twin,ou=old," + base, Fields: map[string][]string{"objectClass": {"person"}, "uid": {"twin"}}},
		{DN: "uid=printer,ou=people," + base, Password: "right", Fields: map[string][]string{"objectClass": {"device"}, "uid": {"printer"}}},
		{DN: "cn=staff,ou=groups," + base, Fields: map[string][]string{"objectClass": {"groupOfNames"}, "member": {"uid=bela,ou=people," + base}}},
		{DN: "cn=admins,ou=people," + base, Fields: map[string][]string{"objectClass": {"groupOfNames"}, "member": {"uid=bela,ou=people," + base}}},
	}
}

func config(s *directorytest.Server) Config {
	return Config{Address: s.Address, BindDN: "cn=reader," + base, Password: "read", BaseDN: base, LoginField: "uid", CAFile: s.CAFile}
}

func TestLogin(t *testing.T) {
	for _, how := range []string{"plain on this computer", "ldaps", "StartTLS"} {
		s := directorytest.Start(t, how == "ldaps", entries()...)
		c := config(s)
		c.StartTLS, c.AdminGroup, c.UserGroup = how == "StartTLS", "Admins", "vpn"
		if err := c.Check(t.Context()); err != nil {
			t.Fatal(how, err)
		}
		p, ok, err := c.Login(t.Context(), " Anna ", "right")
		if err != nil || !ok || p.ID != "ab-1" || p.Name != "Anna" || p.Mail != "anna@example.com" || !p.Admin || !p.May || !slices.Equal(p.Groups, []string{"admins", "vpn"}) {
			t.Error(how, p, ok, err)
		}
	}
}

func TestLoginRefuses(t *testing.T) {
	s := directorytest.Start(t, false, entries()...)
	c := config(s)
	for name, x := range map[string][2]string{
		"wrong password": {"anna", "wrong"}, "empty password": {"anna", ""}, "no name": {" ", "right"}, "unknown": {"zoe", "right"}, "everyone": {"*", "right"},
		"own filter": {"anna)(uid=*", "right"}, "two people": {"twin", "right"}, "not a person": {"printer", "right"}, "long": {strings.Repeat("a", 300), "right"},
	} {
		if p, ok, err := c.Login(t.Context(), x[0], x[1]); ok || err != nil {
			t.Error(name, p, ok, err)
		}
	}
	if slices.ContainsFunc(s.Asked, func(f string) bool { return strings.Contains(f, "(uid=*)") }) {
		t.Error("a name became part of the filter", s.Asked)
	}
}

func TestGroups(t *testing.T) {
	s := directorytest.Start(t, false, entries()...)
	c := config(s)
	c.UserGroup = "staff"
	p, ok, err := c.Login(t.Context(), "bela", "right")
	if err != nil || !ok || p.May || p.ID != "01ff" || p.Name != "Béla" {
		t.Error("without memberOf, there are no groups", p, ok, err)
	}
	c.GroupBaseDN = "ou=groups," + base
	if p, _, err = c.Login(t.Context(), "bela", "right"); err != nil || !p.May || p.Admin || !slices.Equal(p.Groups, []string{"staff"}) {
		t.Error(p, err)
	}
	// Somebody made a group with the same name in another place.
	c.GroupBaseDN, c.AdminGroup = base, "cn=admins,ou=groups,"+base
	if p, _, err = c.Login(t.Context(), "bela", "right"); err != nil || p.Admin {
		t.Error("the whole DN has to fit", p, err)
	}
	if p, _, _ = c.Login(t.Context(), "anna", "right"); !p.Admin {
		t.Error(p)
	}
	if cn("x") != "" || in([]string{"cn=a"}, "=") {
		t.Error("nonsense is a group")
	}
}

func TestSettings(t *testing.T) {
	s := directorytest.Start(t, true, entries()...)
	for name, x := range map[string]struct {
		want   error
		change func(*Config)
	}{
		"http":           {ErrAddress, func(c *Config) { c.Address = "https://example.com" }},
		"not encrypted":  {ErrAddress, func(c *Config) { c.Address = "ldap://ldap.example.com" }},
		"password in it": {ErrAddress, func(c *Config) { c.Address = "ldaps://a:b@ldap.example.com" }},
		"twice":          {ErrAddress, func(c *Config) { c.StartTLS = true }},
		"field":          {ErrField, func(c *Config) { c.LoginField = "uid=*)(x" }},
		"no field":       {ErrField, func(c *Config) { c.LoginField = "" }},
		"no base":        {ErrDN, func(c *Config) { c.BaseDN = "" }},
		"bind":           {ErrDN, func(c *Config) { c.BindDN = "reader" }},
		"group base":     {ErrDN, func(c *Config) { c.GroupBaseDN = "groups" }},
		"authority":      {ErrCA, func(c *Config) { c.CAFile = "/missing" }},
		"unknown issuer": {ErrUnreachable, func(c *Config) { c.CAFile = "" }},
		"wrong password": {ErrBind, func(c *Config) { c.Password = "x" }},
		"other base":     {ErrBase, func(c *Config) { c.BaseDN = "dc=other" }},
		"no groups":      {ErrBase, func(c *Config) { c.GroupBaseDN = "ou=x," + base }},
		"nobody there":   {ErrUnreachable, func(c *Config) { c.Address = "ldap://127.0.0.1:1" }},
	} {
		c := config(s)
		x.change(&c)
		if err := c.Check(t.Context()); !errors.Is(err, x.want) {
			t.Error(name, err)
		}
		if _, ok, err := c.Login(t.Context(), "anna", "right"); ok && !strings.Contains(name, "group") || !ok && err == nil {
			t.Error(name, "login", ok, err)
		}
	}
	if (Config{BaseDN: "DC=Example"}).Issuer() != "dc=example" {
		t.Error("issuer")
	}
}
