// SPDX-License-Identifier: MPL-2.0

package wgconf

import (
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func key(b byte) string {
	return base64.StdEncoding.EncodeToString([]byte(strings.Repeat(string(b), 32)))
}

func codes(f File) (out []string) {
	for _, n := range f.Notices {
		out = append(out, n.Code)
	}
	return out
}

func TestParse(t *testing.T) {
	f := Parse([]byte(`# head of the file

[Interface]
Address = 10.0.0.1/24, fd00::1/64
PrivateKey = ` + key('s') + `
ListenPort = 51820
PostUp = /bin/true %i # why

# above the section
[Peer]
PublicKey = ` + key('a') + `
AllowedIPs = 10.0.0.2, fd00::2/128
# not a name
PersistentKeepalive = off

# above, not used
[peer]
# laptop (Anna; old one)
publickey=` + key('b') + `
PresharedKey = ` + key('p') + `
AllowedIPs = 10.0.0.3/32
AllowedIPs = 10.9.0.7/16
Endpoint = vpn.example.com:51820
PersistentKeepalive = 25
`))
	if !f.HasPrivateKey || f.ListenPort != 51820 || len(f.Peers) != 2 {
		t.Fatalf("%+v", f)
	}
	if want := []string{"PostUp = /bin/true %i"}; !reflect.DeepEqual(f.Commands, want) {
		t.Errorf("commands %q", f.Commands)
	}
	a, b := f.Peers[0], f.Peers[1]
	if a.Name != "above the section" || a.HasPresharedKey || !reflect.DeepEqual(a.AllowedIPs, []string{"10.0.0.2/32", "fd00::2/128"}) {
		t.Errorf("a: %+v", a)
	}
	if b.Name != "laptop" || b.Comment != "laptop (Anna; old one)" || !b.HasPresharedKey || b.Keepalive != 25 ||
		!reflect.DeepEqual(b.AllowedIPs, []string{"10.0.0.3/32", "10.9.0.0/16"}) {
		t.Errorf("b: %+v", b)
	}
	if got := codes(f); !reflect.DeepEqual(got, []string{"commands_read_only"}) {
		t.Errorf("notices %v", got)
	}
}

func TestNotices(t *testing.T) {
	peer := "[Peer]\nPublicKey = " + key('a') + "\nAllowedIPs = 10.0.0.2/32\n"
	for name, c := range map[string]struct{ in, want string }{
		"save config":    {"[Interface]\nSaveConfig = true\n", "save_config_on"},
		"no private key": {"[Interface]\n", "private_key_not_in_file"},
		"unknown line":   {"[Interface]\nJunkSize = 5\n", "unknown_line"},
		"no section":     {"Address = 10.0.0.1\n", "line_not_understood"},
		"no equals sign": {"[Interface]\nhello\n", "line_not_understood"},
		"section":        {"[Other]\n", "unknown_section"},
		"port":           {"[Interface]\nListenPort = 99999\n", "value_invalid"},
		"range":          {"[Peer]\nAllowedIPs = 10.0.0.300/32\n", "value_invalid"},
		"bad key":        {"[Peer]\nPublicKey = abc\n", "public_key_invalid"},
		"peer twice":     {peer + peer, "peer_twice"},
		"range twice":    {peer + strings.Replace(peer, key('a'), key('b'), 1), "range_twice"},
	} {
		if f := Parse([]byte(c.in)); !strings.Contains(strings.Join(codes(f), " "), c.want) {
			t.Errorf("%s: %v, want %s", name, codes(f), c.want)
		}
	}
}

// Whatever is written where: a key from a secret line must never come out.
func TestSecretsStayInside(t *testing.T) {
	s := key('s')
	for _, in := range []string{
		"[Interface]\nPrivateKey = " + s,
		"[Interface]\nPrivateKey " + s,
		"[Interface]\nPrivatKey = " + s,
		"PrivateKey = " + s,
		"[Peer]\nPresharedKey = " + s,
		"[Peer]\nPresharedKey = x" + s,
		"[Peer]\nPrivateKey = " + s,
		"[Interface]\nPrivateKey = " + s + " # note\r\n",
	} {
		out, err := json.Marshal(Parse([]byte(in)))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(out), s[:12]) {
			t.Errorf("secret came out for %q: %s", in[:20], out)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte("[Interface]\nPrivateKey = x\n[Peer]\n# a (b)\nPublicKey = " + key('a') + "\nAllowedIPs = 10.0.0.2, ::/0\n"))
	f.Add([]byte("[Peer]\nAllowedIPs=::ffff:1.2.3.4/120,,\n#\n[Peer]#x"))
	f.Fuzz(func(t *testing.T, in []byte) {
		if _, err := json.Marshal(Parse(in)); err != nil {
			t.Fatal(err)
		}
	})
}
