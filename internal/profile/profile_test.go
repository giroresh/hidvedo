// SPDX-License-Identifier: MPL-2.0

package profile

import (
	"slices"
	"strings"
	"testing"

	"hidvedo/internal/wgconf"
)

var full = Profile{PrivateKey: "PRIV", PresharedKey: "PSK", Addresses: []string{"10.0.0.7/32"}, ServerPublicKey: "PUB", Endpoint: "vpn.example.com:51820", AllowedIPs: []string{"10.0.0.0/24"}, Keepalive: 25}

func TestText(t *testing.T) {
	want := "[Interface]\nPrivateKey = PRIV\nAddress = 10.0.0.7/32\n\n[Peer]\nPublicKey = PUB\nPresharedKey = PSK\nEndpoint = vpn.example.com:51820\nAllowedIPs = 10.0.0.0/24\nPersistentKeepalive = 25\n"
	if full.Text() != want {
		t.Error(full.Text())
	}
	p := full
	p.PrivateKey, p.PresharedKey = "", ""
	if s := p.Text(); strings.Contains(s, "PrivateKey") || strings.Contains(s, "Preshared") {
		t.Error(s)
	}
	if p.Hash() != full.Hash() {
		t.Error("the fingerprint depends on the keys")
	}
	p.Keepalive = 0
	if p.Hash() == full.Hash() || strings.Contains(p.Text(), "Keepalive") {
		t.Error("keepalive")
	}
	p.DNS = []string{"10.0.0.1", "fd00::1"}
	if !strings.HasPrefix(p.Text(), "[Interface]\nAddress = 10.0.0.7/32\nDNS = 10.0.0.1, fd00::1\n\n[Peer]\n") {
		t.Error(p.Text())
	}
}

func TestValidDNS(t *testing.T) {
	for in, want := range map[string]string{" 10.0.0.1 ": "10.0.0.1", "FD00:0::1": "fd00::1", "::ffff:10.0.0.1": "10.0.0.1", "9.9.9.9": "9.9.9.9",
		"": "", "dns.example.com": "", "10.0.0.1/32": "", "127.0.0.1": "", "0.0.0.0": "", "fe80::1%eth0": "", "224.0.0.1": "", "10.0.0.1\nPostUp = x": ""} {
		if got, ok := ValidDNS(in); got != want || ok != (want != "") {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestCheckAndQR(t *testing.T) {
	svg, err := full.QR()
	if err != nil || !strings.HasPrefix(string(svg), "<svg") || strings.Contains(string(svg), "PRIV") {
		t.Error(err)
	}
	for want, change := range map[string]func(*Profile){
		"address_missing": func(p *Profile) { p.Addresses = nil }, "endpoint_missing": func(p *Profile) { p.Endpoint = ":51820" },
		"server_key_missing": func(p *Profile) { p.ServerPublicKey = "" }, "networks_missing": func(p *Profile) { p.AllowedIPs = nil },
	} {
		p := full
		change(&p)
		if _, err := p.QR(); err == nil || err.Error() != want {
			t.Errorf("%s: %v", want, err)
		}
	}
	p := full
	p.AllowedIPs = slices.Repeat([]string{"10.0.0.0/24"}, 500)
	if _, err := p.QR(); err == nil || strings.Contains(err.Error(), "PRIV") {
		t.Error("too long:", err)
	}
}

func TestKeys(t *testing.T) {
	priv, pub, err := NewKeys()
	if err != nil || !wgconf.ValidKey(priv) || !wgconf.ValidKey(pub) {
		t.Fatal(priv, pub, err)
	}
	if got, ok := PublicKey(priv); !ok || got != pub {
		t.Error("the keys don't belong together")
	}
	// From RFC 7748, 6.1
	if got, _ := PublicKey("dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo="); got != "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=" {
		t.Error(got)
	}
	for _, bad := range []string{"", "x", "AAAA"} {
		if _, ok := PublicKey(bad); ok {
			t.Error(bad)
		}
	}
	if a, b := NewPresharedKey(), NewPresharedKey(); a == b || !wgconf.ValidKey(a) {
		t.Error(a, b)
	}
}

func TestEndpoint(t *testing.T) {
	for s, want := range map[string]bool{
		"vpn.example.com:51820": true, "192.0.2.1:1": true, "[2001:db8::1]:51820": true, "vpn:65535": true,
		"": false, "vpn.example.com": false, ":51820": false, "a:0": false, "a:65536": false, "a:051": false, "2001:db8::1:5": false, "[192.0.2.1]:5": false, "[fe80::1%eth0]:5": false,
		"a.example\nPostUp = evil:51820": false, "a b:1": false, "-a:1": false, "[::1:5": false,
	} {
		if ValidEndpoint(s) != want {
			t.Errorf("%q: want %v", s, want)
		}
	}
}

func TestNetworks(t *testing.T) {
	for s, want := range map[string]string{"10.0.0.7/24": "10.0.0.0/24", " 10.0.0.7 ": "10.0.0.7/32", "10.0.0.0/8": "10.0.0.0/8", "fc00::/7": "fc00::/7", "fd00::1": "fd00::1/128",
		"0.0.0.0/0": "", "::/0": "", "128.0.0.0/1": "", "8000::/1": "", "2000::/3": "", "x": "", "": "", "fe80::1%eth0": "", "::ffff:10.0.0.0/120": ""} {
		if got, ok := ValidNetwork(s); got != want || ok != (want != "") {
			t.Errorf("%q: %q", s, got)
		}
	}
	got := Merge([]string{"fd00::/64", "10.0.1.0/24", "10.0.0.5/32", "10.0.0.0/24", "10.0.0.0/24", "10.0.0.9/32"})
	if !slices.Equal(got, []string{"10.0.0.0/24", "10.0.1.0/24", "fd00::/64"}) {
		t.Error(got)
	}
}

func TestNextFree(t *testing.T) {
	for _, c := range []struct{ own, used, only, want []string }{
		{[]string{"10.0.0.1/24"}, nil, nil, []string{"10.0.0.2/32"}},
		{[]string{"10.0.0.2/24", "fd00::1/64"}, []string{"10.0.0.1/32", "10.0.0.3/32"}, nil, []string{"10.0.0.4/32", "fd00::2/128"}},
		{[]string{"10.0.0.1/24"}, []string{"10.0.0.0/28"}, nil, []string{"10.0.0.16/32"}},
		{[]string{"10.0.0.1/30"}, []string{"10.0.0.2/32"}, nil, nil},
		{[]string{"10.0.0.1/32"}, nil, nil, nil},
		{[]string{"nonsense"}, nil, nil, nil},
		{[]string{"10.0.0.1/8"}, []string{"10.200.0.0/32"}, []string{"10.200.0.0/24"}, []string{"10.200.0.1/32"}}, // far behind the start
		{[]string{"10.0.0.1/24"}, []string{"10.0.0.5/32"}, []string{"10.0.0.5/32", "10.0.0.9/32"}, []string{"10.0.0.9/32"}},
		{[]string{"10.0.0.1/24"}, nil, []string{"10.0.0.0/8"}, []string{"10.0.0.2/32"}},
		{[]string{"10.0.0.1/24", "fd00::1/64"}, nil, []string{"10.0.0.128/25"}, []string{"10.0.0.128/32"}},
		{[]string{"10.0.0.1/24"}, nil, []string{"10.0.0.255/32"}, nil},
		{[]string{"10.0.0.1/24"}, nil, []string{"10.9.0.0/24"}, nil},
	} {
		if got, err := NextFree(c.own, c.used, c.only); !slices.Equal(got, c.want) || (err != nil) != (c.want == nil) {
			t.Errorf("%v: %v %v", c, got, err)
		}
	}
}
