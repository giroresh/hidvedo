// SPDX-License-Identifier: MPL-2.0

package server

import (
	"strings"
	"testing"
	"time"

	"hidvedo/internal/directory"
	"hidvedo/internal/directory/directorytest"
)

const (
	ldapBase = "dc=example,dc=com"
	ldapPass = "ldap password"
)

func ldapPerson(uid, name string, groups ...string) directorytest.Entry {
	return directorytest.Entry{DN: "uid=" + uid + "," + ldapBase, Password: ldapPass, Fields: map[string][]string{"objectClass": {"person"}, "uid": {uid}, "displayName": {name}, "entryUUID": {"id-" + uid}, "memberOf": groups}}
}

func startLDAP(t *testing.T) (*directorytest.Server, obj) {
	vpn, admins := "cn=vpn,"+ldapBase, "cn=vpn-admins,"+ldapBase
	d := directorytest.Start(t, true, directorytest.Entry{DN: ldapBase}, directorytest.Entry{DN: "cn=reader," + ldapBase, Password: "very-secret"},
		ldapPerson("bela", "Béla", vpn), ldapPerson("eva", "Anna", vpn, admins), ldapPerson("anna", "Other Anna", vpn, admins), ldapPerson("zoe", "Zoe"))
	return d, obj{"address": d.Address, "bind_dn": "cn=reader," + ldapBase, "password": "very-secret", "base_dn": ldapBase, "ca_file": d.CAFile, "user_group": "vpn", "admin_group": "vpn-admins"}
}

func TestLDAP(t *testing.T) {
	d, in := startLDAP(t)
	s := newTest(t)
	s.admin()
	if a := s.do("GET", "/settings/ldap", nil); a.Body["active"] != false {
		t.Error(a.Raw)
	}
	s.want(s.do("PUT", "/settings/ldap?dry_run=true", in), 200, "")
	if s.ldap.Load() != nil {
		t.Error("a test run changed something")
	}
	s.want(s.do("PUT", "/settings/ldap", in), 200, "")
	if a := s.do("GET", "/settings/ldap", nil); a.Body["active"] != true || a.Body["login_attribute"] != "uid" || strings.Contains(a.Raw, "very-secret") {
		t.Error(a.Raw)
	}
	admin := s.cookie
	login := func(name, pw string) answer {
		s.cookie = ""
		return s.do("POST", "/auth/login", obj{"name": name, "password": pw})
	}
	s.want(login("bela", "wrong"), 401, "login_failed")
	s.want(login("bela", ""), 401, "login_failed")
	s.want(login("zoe", ldapPass), 403, "not_in_group")
	// The local account wins. Somebody in LDAP can't take its name.
	s.want(login("anna", ldapPass), 401, "login_failed")

	a := login("bela", ldapPass)
	s.want(a, 200, "")
	if a.Body["must_enrol"] != true {
		t.Fatal("no second factor is asked for", a.Raw)
	}
	s.want(s.do("GET", "/peers", nil), 401, "second_factor_needed")
	secret, factor := s.addTOTP()
	me := s.do("GET", "/me", nil).Body["user"].(obj)
	if me["name"] != "Béla" || me["role"] != "member" || me["sources"].([]any)[0] != "ldap" {
		t.Fatal(me)
	}
	s.want(s.do("DELETE", "/me/second-factors/"+factor, nil), 409, "last_second_factor")
	for i := range 10 { // a right password never locks anybody out
		if a = login("bela", ldapPass); a.Code != 200 || a.Body["complete"] == true {
			t.Fatal(i, a.Raw)
		}
	}
	s.want(s.do("POST", "/auth/second-factor", obj{"totp_code": s.codeAt(secret, 1)}), 200, "")
	bela := s.cookie

	// Lost phone.
	id := me["id"].(string)
	s.cookie = admin
	s.want(s.do("POST", "/users/"+id+"/start-code", nil), 404, "not_found")
	s.want(s.do("DELETE", "/users/"+id+"/second-factors", nil), 204, "")
	mine := s.do("GET", "/me", nil).Body["user"].(obj)["id"].(string)
	s.want(s.do("DELETE", "/users/"+mine+"/second-factors", nil), 404, "not_found") // local
	s.cookie = bela
	s.want(s.do("GET", "/me", nil), 401, "not_logged_in")
	if a = login("bela", ldapPass); a.Body["must_enrol"] != true {
		t.Error(a.Raw)
	}

	// Another role in LDAP counts from the next login on. Locked here is locked.
	a = login("eva", ldapPass)
	s.want(a, 200, "")
	s.addTOTP()
	eva := s.do("GET", "/me", nil).Body["user"].(obj)
	if eva["role"] != "admin" || eva["id"] == mine {
		t.Error("the same name is another person", eva)
	}
	d.Lock.Lock()
	d.Entries[3].Fields["memberOf"] = []string{"cn=vpn," + ldapBase}
	d.Lock.Unlock()
	login("eva", ldapPass)
	if u, err := s.Store.User(t.Context(), s.Tenant.ID, eva["id"].(string)); err != nil || u.Role != "member" {
		t.Error(u, err)
	}
	s.cookie = admin
	s.want(s.do("PATCH", "/users/"+id, obj{"state": "locked"}), 200, "")
	s.want(login("bela", ldapPass), 403, "locked")

	// It is still there after a restart.
	s.ldap.Store(nil)
	if err := s.loadLDAP(t.Context()); err != nil || s.ldap.Load() == nil || s.ldap.Load().Password != "very-secret" {
		t.Error("not loaded", err)
	}
	s.ldap.Load().Address = "ldap://127.0.0.1:1"
	s.want(login("eva", ldapPass), 503, "ldap_unavailable")
	s.want(login("Anna", goodPass), 200, "") // local ones still can

	s.cookie = admin
	s.offset = time.Hour
	s.want(s.do("DELETE", "/settings/ldap", nil), 403, "login_again_needed")
	s.want(s.do("PUT", "/settings/ldap", in), 403, "login_again_needed")
	s.want(s.do("DELETE", "/users/"+id+"/second-factors", nil), 403, "login_again_needed")
	s.offset = 0
	s.want(s.do("DELETE", "/settings/ldap", nil), 204, "")
	if err := s.loadLDAP(t.Context()); err != nil || s.ldap.Load() != nil {
		t.Error("still on", err)
	}
	s.LDAP = &directory.Config{Address: "ldaps://ldap.example.com"}
	s.want(s.do("PUT", "/settings/ldap", in), 409, "set_on_host")
	s.want(s.do("DELETE", "/settings/ldap", nil), 409, "set_on_host")
	if err := s.loadLDAP(t.Context()); err != nil {
		t.Error(err)
	}
}

func TestLDAPSettings(t *testing.T) {
	_, in := startLDAP(t)
	s := newTest(t)
	s.admin()
	for field, x := range map[string][2]string{
		"address": {"ldap://ldap.example.com", "ldap_address_invalid"}, "bind_dn": {"reader", "dn_invalid"}, "base_dn": {"dc=other", "ldap_base_missing"}, "password": {"x", "ldap_bind_refused"},
		"login_attribute": {"a b", "attribute_invalid"}, "ca_file": {"/missing", "store_ca_unreadable"}, "group_base_dn": {"x", "dn_invalid"},
	} {
		o := obj{}
		for k, v := range in {
			o[k] = v
		}
		o[field] = x[0]
		a := s.do("PUT", "/settings/ldap", o)
		if a.Code != 422 || !strings.Contains(a.Raw, `"field":"`+field+`","code":"`+x[1]+`"`) {
			t.Error(field, a.Raw)
		}
	}
	s.want(s.do("PUT", "/settings/ldap", in), 200, "")
	// The stored password never goes to another server.
	delete(in, "password")
	delete(in, "user_group")
	a := s.do("PUT", "/settings/ldap", in)
	s.want(a, 200, "")
	if !strings.Contains(a.Raw, "login_for_everyone") {
		t.Error(a.Raw)
	}
	in["address"] = "ldaps://127.0.0.1:1"
	if a := s.do("PUT", "/settings/ldap", in); a.Code != 422 || !strings.Contains(a.Raw, `"field":"password","code":"required"`) {
		t.Error(a.Raw)
	}
}

func TestLDAPBeforeSetup(t *testing.T) {
	d, _ := startLDAP(t)
	s := newTest(t)
	s.ldap.Store(&directory.Config{Address: d.Address, BindDN: "cn=reader," + ldapBase, Password: "very-secret", BaseDN: ldapBase, LoginField: "uid", CAFile: d.CAFile})
	s.want(s.do("POST", "/auth/login", obj{"name": "bela", "password": ldapPass}), 409, "setup_first")
}
