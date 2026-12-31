// SPDX-License-Identifier: MPL-2.0

package server

import (
	"slices"
	"strings"
	"testing"
	"time"

	"hidvedo/internal/store"
	"hidvedo/internal/vault/vaulttest"
)

// as runs f logged in as another person.
func (d *deviceTest) as(user string, f func()) {
	d.t.Helper()
	old := d.cookie
	token, n := d.newSession(user, store.LevelFull)
	if err := d.Store.CreateSession(d.t.Context(), token, n); err != nil {
		d.t.Fatal(err)
	}
	d.cookie = token
	f()
	d.cookie = old
}

func TestGroupsOwnDevices(t *testing.T) {
	d := newDevices(t)
	bela := d.do("POST", "/users", obj{"name": "Béla", "role": "member"}).Body["user"].(obj)["id"].(string)
	a := d.do("POST", "/groups", obj{"name": "Ops", "member_ids": []string{bela, bela}})
	d.want(a, 201, "")
	g := a.Body["id"].(string)
	if len(a.Body["member_ids"].([]any)) != 1 || a.Body["external"] != false {
		t.Error(a.Raw)
	}
	d.want(d.do("POST", "/groups", obj{"name": "ops2", "member_ids": []string{"nobody"}}), 422, "invalid_input")
	d.want(d.do("POST", "/groups", obj{"name": "", "member_ids": []string{}}), 422, "invalid_input")
	d.want(d.do("POST", "/groups", obj{"name": "Ops", "member_ids": []string{}}), 409, "already_exists")
	d.want(d.do("PUT", "/groups/nothing", obj{"name": "x", "member_ids": []string{}}), 404, "not_found")

	team := func(in obj) { in["owner"] = obj{"type": "group", "id": g} }
	p := d.add(team)
	id := p["id"].(string)
	if p["owner"].(obj)["type"] != "group" || p["owner"].(obj)["id"] != g {
		t.Error(p)
	}
	own := d.add(nil)["id"].(string)
	in := d.input()
	in["owner"] = obj{"type": "group", "id": "nothing"}
	d.want(d.do("POST", "/peers", in), 422, "invalid_input")
	if n := len(list(d.do("GET", "/peers?group_id="+g, nil))); n != 1 {
		t.Error(n)
	}
	d.as(bela, func() {
		if l := list(d.do("GET", "/peers", nil)); len(l) != 1 || l[0].(obj)["id"] != id {
			t.Error("a member doesn't see exactly the device of the group", l)
		}
		d.want(d.do("GET", "/peers/"+id+"/profile", nil), 200, "")
		d.want(d.do("GET", "/changes?record_id="+id, nil), 200, "")
		d.want(d.do("GET", "/peers/"+own, nil), 404, "not_found")
		d.want(d.do("GET", "/changes?record_id="+own, nil), 404, "not_found")
		d.want(d.do("GET", "/groups", nil), 403, "not_allowed")
	})
	d.want(d.do("DELETE", "/groups/"+g, nil), 409, "still_used")
	// Out of the group: gone at once.
	d.want(d.do("PUT", "/groups/"+g, obj{"name": "Ops", "member_ids": []string{}}), 200, "")
	d.as(bela, func() { d.want(d.do("GET", "/peers/"+id, nil), 404, "not_found") })
	d.want(d.do("PATCH", "/peers/"+id, obj{"owner": obj{"type": "user", "id": bela}}), 200, "")
	d.as(bela, func() { d.want(d.do("GET", "/peers/"+id, nil), 200, "") })
	d.want(d.do("DELETE", "/groups/"+g, nil), 204, "")
	d.want(d.do("DELETE", "/groups/"+g, nil), 404, "not_found")

	// Members of a linked group can't be chosen here.
	a = d.do("POST", "/groups", obj{"name": "Team", "external_name": "team", "member_ids": []string{bela}})
	d.want(a, 201, "")
	if len(a.Body["member_ids"].([]any)) != 0 || a.Body["external"] != true {
		t.Error(a.Raw)
	}
	if err := d.Store.SyncGroups(t.Context(), "t1", bela, []string{"team"}, store.Change{ActorType: "system"}); err != nil {
		t.Fatal(err)
	}
	b := d.do("PUT", "/groups/"+a.Body["id"].(string), obj{"name": "Team A", "external_name": "team", "member_ids": []string{}})
	if len(b.Body["member_ids"].([]any)) != 1 {
		t.Error("a new name removed the members", b.Raw)
	}
	d.want(d.do("POST", "/groups", obj{"name": "x", "external_name": strings.Repeat("x", 201), "member_ids": []string{}}), 422, "invalid_input")
	d.offset = 20 * time.Minute
	d.want(d.do("POST", "/groups", obj{"name": "x", "member_ids": []string{}}), 403, "login_again_needed")
}

func TestAreas(t *testing.T) {
	d := newDevices(t)
	f := vaulttest.New(t)
	d.want(d.do("PUT", "/settings/secret-store", obj{"mode": "secret_manager", "address": f.URL, "path": "secret/hidvedo", "role_id": "role", "secret_id": "secret-id"}), 200, "")
	g := d.do("POST", "/groups", obj{"name": "Ops", "member_ids": []string{}}).Body["id"].(string)
	team := d.add(func(in obj) { in["owner"] = obj{"type": "group", "id": g} })["profile"].(obj)["secret_path"].(string)
	if !strings.HasPrefix(team, "secret/hidvedo/t1/groups/"+g+"/") {
		t.Error(team)
	}
	id := d.add(nil)["id"].(string)
	d.want(d.do("PATCH", "/users/"+d.admin, obj{"area_id": "anna-entity"}), 200, "")
	want := "secret/hidvedo/t1/users/anna-entity/" + id
	if p := d.do("GET", "/peers/"+id, nil); p.Body["profile"].(obj)["secret_path"] != want || p.Body["profile"].(obj)["version"] != 1.0 {
		t.Error(p.Raw)
	}
	if ps := f.Paths(); !slices.Contains(ps, want) || len(ps) != 2 {
		t.Error("the old entry is still there, or the new one missing:", ps)
	}
	bela := d.do("POST", "/users", obj{"name": "Béla", "role": "member"}).Body["user"].(obj)["id"].(string)
	for _, bad := range []string{"anna-entity", d.admin, "a/b", "..", "none", strings.Repeat("x", 129)} {
		d.want(d.do("PATCH", "/users/"+bela, obj{"area_id": bad}), 422, "invalid_input")
	}
	// Back to our own ID.
	d.want(d.do("PATCH", "/users/"+d.admin, obj{"area_id": d.admin}), 200, "")
	if a := d.do("GET", "/users/"+d.admin, nil); a.Body["area_id"] != d.admin {
		t.Error(a.Raw)
	}
	if ps := f.Paths(); !slices.Contains(ps, "secret/hidvedo/t1/users/"+d.admin+"/"+id) {
		t.Error(ps)
	}
	// Sealed: the choice stays, the profile follows with the next try.
	f.Set(func(f *vaulttest.Fake) { f.Sealed = true })
	d.want(d.do("PATCH", "/users/"+d.admin, obj{"area_id": "later"}), 503, "secret_store_unavailable")
	f.Set(func(f *vaulttest.Fake) { f.Sealed = false })
	d.want(d.do("PATCH", "/users/"+d.admin, obj{"area_id": "later"}), 200, "")
	if ps := f.Paths(); !slices.Contains(ps, "secret/hidvedo/t1/users/later/"+id) || len(ps) != 2 {
		t.Error(ps)
	}
}
