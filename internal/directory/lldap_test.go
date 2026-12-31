// SPDX-License-Identifier: MPL-2.0

package directory

import (
	"os"
	"slices"
	"testing"
)

// TestRealLLDAP needs the container of test/lldap.sh.
func TestRealLLDAP(t *testing.T) {
	ca := os.Getenv("HIDVEDO_TEST_LLDAP_CA")
	if ca == "" {
		t.Skip("only with test/lldap.sh")
	}
	for _, address := range []string{"ldap://127.0.0.1:" + os.Getenv("HIDVEDO_TEST_LLDAP"), "ldaps://127.0.0.1:" + os.Getenv("HIDVEDO_TEST_LLDAPS")} {
		c := Config{Address: address, CAFile: ca, BindDN: "uid=admin,ou=people," + base, Password: "test-password", BaseDN: "ou=people," + base, LoginField: "uid", UserGroup: "vpn", AdminGroup: "cn=vpn-admins,ou=groups," + base}
		if err := c.Check(t.Context()); err != nil {
			t.Fatal(address, err)
		}
		p, ok, err := c.Login(t.Context(), "Anna", "annas-password")
		if err != nil || !ok || !p.May || !p.Admin || p.Name != "Anna Teszt" || p.Mail != "anna@example.com" || !slices.Contains(p.Groups, "vpn-admins") || len(p.ID) != 36 {
			t.Error(address, p, ok, err)
		}
		if p, ok, err = c.Login(t.Context(), "bela", "belas-password"); err != nil || !ok || p.May || p.Admin {
			t.Error(address, p, ok, err)
		}
		for _, x := range [][2]string{{"anna", "wrong"}, {"anna", ""}, {"nobody", "annas-password"}, {"*", "annas-password"}} {
			if p, ok, err := c.Login(t.Context(), x[0], x[1]); ok || err != nil {
				t.Error(address, x, p, ok, err)
			}
		}
		// Without memberOf: look for the groups.
		c.GroupBaseDN = "ou=groups," + base
		if p, ok, err := c.Login(t.Context(), "anna", "annas-password"); err != nil || !ok || !p.Admin {
			t.Error(address, p, ok, err)
		}
		c.Password = "x"
		if err := c.Check(t.Context()); err == nil {
			t.Error("the wrong password was accepted")
		}
	}
}
