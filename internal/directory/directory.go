// SPDX-License-Identifier: MPL-2.0

// Package directory checks names and passwords with an LDAP server. It only reads.
package directory

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// Config says where the directory is and where people are in it.
type Config struct {
	Address     string `json:"address"`   // ldaps://ldap.example.com, or ldap:// with StartTLS
	StartTLS    bool   `json:"start_tls"` // encrypt the connection of an ldap:// address
	BindDN      string `json:"bind_dn"`   // account that may search
	Password    string `json:"password"`
	BaseDN      string `json:"base_dn"`         // people are below
	LoginField  string `json:"login_attribute"` // usually uid, with Active Directory sAMAccountName
	GroupBaseDN string `json:"group_base_dn"`   // only if people don't have the field memberOf
	AdminGroup  string `json:"admin_group"`     // name or whole DN
	UserGroup   string `json:"user_group"`      // name or whole DN; empty: everyone found
	CAFile      string `json:"ca_file"`         // own certificate authority, only read
}

// Person is somebody whose password was right.
type Person struct {
	ID     string // stays the same if the name changes
	Name   string
	Mail   string
	Groups []string // names
	Admin  bool     // is in AdminGroup
	May    bool     // may log in: UserGroup, AdminGroup, or no limit
}

// What can be wrong, so that the page can say it at the right field.
var (
	ErrAddress     = errors.New("the address must be ldaps://…, or ldap:// with StartTLS")
	ErrCA          = errors.New("the certificate authority can't be read")
	ErrUnreachable = errors.New("the LDAP server doesn't answer")
	ErrBind        = errors.New("the LDAP server refuses the account for searching")
	ErrBase        = errors.New("there is nothing at the base DN, or the account may not read it")
	ErrDN          = errors.New("this isn't a DN")
	ErrField       = errors.New("this isn't the name of an attribute")
)

const wait = 8 * time.Second

var fieldName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,63}$`)

// Issuer tells accounts of different directories apart.
func (c Config) Issuer() string { return strings.ToLower(c.BaseDN) }

// Valid checks the settings without a connection.
func (c Config) Valid() (*tls.Config, error) {
	u, err := url.Parse(c.Address)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
		return nil, ErrAddress
	}
	// All passwords go this way. Without encryption only on the same computer.
	ip, err := netip.ParseAddr(u.Hostname())
	local := u.Hostname() == "localhost" || err == nil && ip.IsLoopback()
	if u.Scheme != "ldaps" && !(u.Scheme == "ldap" && (c.StartTLS || local)) || u.Scheme == "ldaps" && c.StartTLS {
		return nil, ErrAddress
	}
	if c.LoginField == "" || !fieldName.MatchString(c.LoginField) {
		return nil, ErrField
	}
	for _, dn := range []string{c.BindDN, c.BaseDN} {
		if d, err := ldap.ParseDN(dn); err != nil || len(d.RDNs) == 0 {
			return nil, ErrDN
		}
	}
	if _, err := ldap.ParseDN(c.GroupBaseDN); err != nil {
		return nil, ErrDN
	}
	t := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: u.Hostname()}
	if c.CAFile != "" {
		b, err := os.ReadFile(c.CAFile)
		pool := x509.NewCertPool()
		if err != nil || !pool.AppendCertsFromPEM(b) {
			return nil, ErrCA
		}
		t.RootCAs = pool
	}
	return t, nil
}

func (c Config) dial(ctx context.Context) (*ldap.Conn, error) {
	t, err := c.Valid()
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: wait}
	if at, ok := ctx.Deadline(); ok {
		d.Deadline = at
	}
	l, err := ldap.DialURL(c.Address, ldap.DialWithDialer(d), ldap.DialWithTLSConfig(t))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	l.SetTimeout(wait)
	if c.StartTLS {
		if err := l.StartTLS(t); err != nil {
			l.Close()
			return nil, fmt.Errorf("%w: %v", ErrUnreachable, err)
		}
	}
	return l, nil
}

// open is a connection that may search.
func (c Config) open(ctx context.Context) (*ldap.Conn, error) {
	l, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	if err := l.Bind(c.BindDN, c.Password); err != nil {
		l.Close()
		if ldap.IsErrorWithCode(err, ldap.ErrorNetwork) {
			return nil, fmt.Errorf("%w: %v", ErrUnreachable, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrBind, err)
	}
	return l, nil
}

func search(l *ldap.Conn, base string, scope, limit int, filter string, fields ...string) ([]*ldap.Entry, error) {
	r, err := l.Search(ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases, limit, int(wait/time.Second), false, filter, fields, nil))
	if err != nil {
		return nil, err
	}
	return r.Entries, nil
}

// Check tries the settings.
func (c Config) Check(ctx context.Context) error {
	l, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer l.Close()
	for _, base := range []string{c.BaseDN, c.GroupBaseDN} {
		if base == "" {
			continue
		}
		if es, err := search(l, base, ldap.ScopeBaseObject, 1, "(objectClass=*)", "objectClass"); err != nil || len(es) != 1 {
			return fmt.Errorf("%w: %v", ErrBase, err)
		}
	}
	return nil
}

// Login checks a name and a password. ok is false if they don't fit, without
// telling which of them.
func (c Config) Login(ctx context.Context, name, password string) (p Person, ok bool, err error) {
	// Many servers accept an empty password as "nobody" and call that a success.
	if name = strings.TrimSpace(name); name == "" || password == "" || len(name) > 256 {
		return p, false, nil
	}
	l, err := c.open(ctx)
	if err != nil {
		return p, false, err
	}
	defer l.Close()
	// objectClass=person keeps computers and other entries out.
	es, err := search(l, c.BaseDN, ldap.ScopeWholeSubtree, 2, "(&(objectClass=person)("+c.LoginField+"="+ldap.EscapeFilter(name)+"))",
		"cn", "displayName", "mail", "memberOf", "entryUUID", "objectGUID", c.LoginField)
	if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return p, false, nil // more than one person: we don't guess
	}
	if err != nil {
		return p, false, fmt.Errorf("%w: %v", ErrBase, err)
	}
	if len(es) != 1 || es[0].DN == "" {
		return p, false, nil
	}
	e := es[0]
	who, err := c.dial(ctx) // another connection: this one keeps the rights to search
	if err != nil {
		return p, false, err
	}
	defer who.Close()
	if err := who.Bind(e.DN, password); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) || !ldap.IsErrorWithCode(err, ldap.ErrorNetwork) {
			return p, false, nil // also: account locked, password expired
		}
		return p, false, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	groups := e.GetEqualFoldAttributeValues("memberOf")
	if c.GroupBaseDN != "" {
		dn := ldap.EscapeFilter(e.DN)
		gs, err := search(l, c.GroupBaseDN, ldap.ScopeWholeSubtree, 1000, "(|(member="+dn+")(uniqueMember="+dn+"))", "cn")
		if err != nil {
			return p, false, fmt.Errorf("%w: %v", ErrBase, err)
		}
		for _, g := range gs {
			groups = append(groups, g.DN)
		}
	}
	p = Person{ID: identity(e), Mail: e.GetEqualFoldAttributeValue("mail"), Admin: c.AdminGroup != "" && in(groups, c.AdminGroup)}
	p.May = p.Admin || c.UserGroup == "" || in(groups, c.UserGroup)
	for _, n := range []string{e.GetEqualFoldAttributeValue("displayName"), e.GetEqualFoldAttributeValue("cn"), name} {
		if n = strings.TrimSpace(n); p.Name == "" {
			p.Name = n
		}
	}
	if n := []rune(p.Name); len(n) > 100 {
		p.Name = string(n[:100])
	}
	for _, g := range groups {
		if n := cn(g); n != "" && !slices.Contains(p.Groups, n) {
			p.Groups = append(p.Groups, n)
		}
	}
	return p, true, nil
}

// identity prefers what the server never gives twice. A name can go to somebody
// else one day, who then must not get the old devices.
func identity(e *ldap.Entry) string {
	if v := e.GetEqualFoldAttributeValue("entryUUID"); v != "" {
		return strings.ToLower(v)
	}
	if v := e.GetEqualFoldRawAttributeValue("objectGUID"); len(v) > 0 {
		return hex.EncodeToString(v)
	}
	return "dn:" + strings.ToLower(e.DN)
}

// cn is the name of a group: the first part of its DN.
func cn(dn string) string {
	d, err := ldap.ParseDN(dn)
	if err != nil || len(d.RDNs) == 0 || len(d.RDNs[0].Attributes) == 0 {
		return ""
	}
	return d.RDNs[0].Attributes[0].Value
}

// in compares with the whole DN if one is given: only that is unique.
func in(groups []string, want string) bool {
	if strings.Contains(want, "=") {
		w, err := ldap.ParseDN(want)
		return err == nil && slices.ContainsFunc(groups, func(g string) bool { d, err := ldap.ParseDN(g); return err == nil && d.EqualFold(w) })
	}
	return slices.ContainsFunc(groups, func(g string) bool { return strings.EqualFold(cn(g), want) })
}

// IsDN says whether this is a place in a directory.
func IsDN(s string) bool { d, err := ldap.ParseDN(s); return err == nil && len(d.RDNs) > 0 }
