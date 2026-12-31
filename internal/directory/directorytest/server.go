// SPDX-License-Identifier: MPL-2.0

// Package directorytest is a small LDAP server for tests.
package directorytest

import (
	"crypto/tls"
	"encoding/pem"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// Entry is a person, a group or a folder.
type Entry struct {
	DN, Password string
	Fields       map[string][]string
}

// Server answers bind, search and StartTLS.
type Server struct {
	Address string
	CAFile  string
	Lock    sync.Mutex
	Entries []Entry
	Asked   []string // filters of all searches
	tls     *tls.Config
}

// Start runs a server until the test ends. ldaps: encrypted from the start.
func Start(t *testing.T, ldaps bool, entries ...Entry) *Server {
	t.Helper()
	h := httptest.NewTLSServer(nil) // only for its certificate
	defer h.Close()
	s := &Server{Entries: entries, CAFile: filepath.Join(t.TempDir(), "ca.crt"), tls: &tls.Config{Certificates: h.TLS.Certificates}}
	if err := os.WriteFile(s.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.Address = "ldap://" + l.Addr().String()
	if ldaps {
		s.Address = "ldaps://" + l.Addr().String()
	}
	var all sync.WaitGroup
	all.Go(func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if ldaps {
				c = tls.Server(c, s.tls)
			}
			all.Go(func() { s.talk(c) })
		}
	})
	t.Cleanup(func() { l.Close(); all.Wait() })
	return s
}

func (s *Server) talk(c net.Conn) {
	defer func() { c.Close() }()
	bound := ""
	for {
		p, err := ber.ReadPacket(c)
		if err != nil || len(p.Children) < 2 {
			return
		}
		id, op := p.Children[0].Value.(int64), p.Children[1]
		send := func(x *ber.Packet) {
			m := ber.NewSequence("")
			m.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
			m.AppendChild(x)
			c.Write(m.Bytes())
		}
		result := func(tag, code int) {
			x := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(tag), nil, "")
			x.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, ""))
			x.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
			x.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
			send(x)
		}
		switch op.Tag {
		case ldap.ApplicationBindRequest:
			dn, pw := op.Children[1].Data.String(), op.Children[2].Data.String()
			code := ldap.LDAPResultInvalidCredentials
			s.Lock.Lock()
			for _, e := range s.Entries {
				if strings.EqualFold(e.DN, dn) && e.Password != "" && e.Password == pw {
					code, bound = ldap.LDAPResultSuccess, dn
				}
			}
			s.Lock.Unlock()
			result(ldap.ApplicationBindResponse, code)
		case ldap.ApplicationExtendedRequest:
			result(ldap.ApplicationExtendedResponse, ldap.LDAPResultSuccess)
			c = tls.Server(c, s.tls)
		case ldap.ApplicationSearchRequest:
			base, scope, limit := op.Children[0].Data.String(), op.Children[1].Value.(int64), op.Children[3].Value.(int64)
			text, _ := ldap.DecompileFilter(op.Children[6])
			code, n := ldap.LDAPResultSuccess, int64(0)
			var found []Entry
			s.Lock.Lock()
			s.Asked = append(s.Asked, text)
			if bound == "" {
				code = ldap.LDAPResultInsufficientAccessRights
			} else if !slices.ContainsFunc(s.Entries, func(e Entry) bool { return strings.EqualFold(e.DN, base) }) {
				code = ldap.LDAPResultNoSuchObject
			} else {
				for _, e := range s.Entries {
					here := strings.EqualFold(e.DN, base)
					below := strings.HasSuffix(strings.ToLower(e.DN), ","+strings.ToLower(base))
					if (here || scope > 0 && below) && fits(e, op.Children[6]) {
						if n++; limit > 0 && n > limit {
							code = ldap.LDAPResultSizeLimitExceeded
							break
						}
						found = append(found, e)
					}
				}
			}
			s.Lock.Unlock()
			for _, e := range found {
				x := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "")
				x.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, e.DN, ""))
				list := ber.NewSequence("")
				for k, vs := range e.Fields {
					a, set := ber.NewSequence(""), ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
					a.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, k, ""))
					for _, v := range vs {
						set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, ""))
					}
					a.AppendChild(set)
					list.AppendChild(a)
				}
				x.AppendChild(list)
				send(x)
			}
			result(ldap.ApplicationSearchResultDone, code)
		default:
			return
		}
	}
}

func fits(e Entry, f *ber.Packet) bool {
	switch f.Tag {
	case ldap.FilterAnd:
		return !slices.ContainsFunc(f.Children, func(c *ber.Packet) bool { return !fits(e, c) })
	case ldap.FilterOr:
		return slices.ContainsFunc(f.Children, func(c *ber.Packet) bool { return fits(e, c) })
	case ldap.FilterPresent:
		return true
	case ldap.FilterEqualityMatch:
		return slices.ContainsFunc(e.Fields[f.Children[0].Data.String()], func(v string) bool { return strings.EqualFold(v, f.Children[1].Data.String()) })
	}
	return false
}
