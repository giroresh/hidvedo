// SPDX-License-Identifier: MPL-2.0

package wgconf

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

var three = `[Interface]
# our server
Address = 10.0.0.1/24
PostUp = up.sh

# ---- phones ----
[Peer]
# Anna
PublicKey = ` + key('a') + `
# inside
AllowedIPs = 10.0.0.2/32, 10.0.0.3/32

# after Anna

[peer]
PublicKey=` + key('b') + ` # Béla
PresharedKey=` + key('p') + `
AllowedIPs=10.0.0.4/32
PersistentKeepalive=25
Endpoint=192.0.2.1:5
Strange=1

[Peer]
PublicKey = ` + key('c') + `
AllowedIPs = 10.0.0.5
`

func TestRemove(t *testing.T) {
	out, err := Remove([]byte(three), key('a'))
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(three, "[Peer]\n# Anna\nPublicKey = "+key('a')+"\n# inside\nAllowedIPs = 10.0.0.2/32, 10.0.0.3/32\n", "", 1)
	if string(out) != want {
		t.Errorf("%s", out)
	}
	if out, err = Remove(out, key('c')); err != nil || !strings.HasSuffix(string(out), "Strange=1\n") {
		t.Errorf("%q %v", out, err)
	}
	if _, err := Remove(out, key('a')); !errors.Is(err, ErrNoPeer) {
		t.Error(err)
	}
}

// Adding and removing gives exactly the file from before, also when paused.
func TestAddAndRemoveLeavesNothing(t *testing.T) {
	for _, paused := range []bool{false, true} {
		out := Add([]byte(three), "probe", Settings{PublicKey: key('d'), AllowedIPs: []string{"10.0.0.6/32"}})
		var err error
		if paused {
			if out, _, err = Pause(out, key('d')); err != nil {
				t.Fatal(err)
			}
		}
		if out, err = Remove(out, key('d')); err != nil || string(out) != three {
			t.Errorf("paused %v: %v\n%q", paused, err, out)
		}
	}
}

func TestPauseAndResume(t *testing.T) {
	for _, src := range []string{three, strings.ReplaceAll(three, "\n", "\r\n")} {
		for _, k := range []byte("abc") {
			paused, s, err := Pause([]byte(src), key(k))
			if err != nil {
				t.Fatal(err)
			}
			f := Parse(paused)
			if len(f.Peers) != 2 || !slices.Equal(f.Paused, []string{key(k)}) || slices.ContainsFunc(f.Peers, func(p Peer) bool { return p.PublicKey == key(k) }) {
				t.Errorf("%+v", f)
			}
			if k == 'b' && (s.PresharedKey != key('p') || s.Keepalive != 25 || s.Endpoint != "192.0.2.1:5" || !slices.Equal(s.AllowedIPs, []string{"10.0.0.4/32"})) {
				t.Errorf("%+v", s)
			}
			if _, _, err := Pause(paused, key(k)); !errors.Is(err, ErrNoPeer) {
				t.Error(err)
			}
			back, s2, err := Resume(paused, key(k))
			if err != nil || string(back) != src || s2.PresharedKey != s.PresharedKey || !slices.Equal(s.AllowedIPs, s2.AllowedIPs) {
				t.Errorf("not the same after resuming: %v %s", err, back)
			}
			if _, _, err := Resume(back, key(k)); !errors.Is(err, ErrNoPeer) {
				t.Error(err)
			}
			gone, err := Remove(paused, key(k))
			if err != nil || strings.Contains(string(gone), PausedMark) || len(Parse(gone).Peers) != 2 {
				t.Errorf("%v %s", err, gone)
			}
		}
	}
	// Two paused ones next to each other stay apart.
	one, _, _ := Pause([]byte(three), key('b'))
	two, _, _ := Pause(one, key('c'))
	back, _, err := Resume(two, key('b'))
	if f := Parse(back); err != nil || len(f.Peers) != 2 || len(f.Paused) != 1 {
		t.Errorf("%v %s", err, back)
	}
}

func TestAdd(t *testing.T) {
	bad := "x\n[Interface]\nPostUp = evil\r\u2028\x00" + strings.Repeat("y", 200)
	out := Add([]byte(three), bad, Settings{PublicKey: key('d'), PresharedKey: key('q'), AllowedIPs: []string{"10.0.0.6/32", "fd00::6/128"}})
	f := Parse(out)
	if !strings.HasPrefix(string(out), three) || len(f.Peers) != 4 || len(f.Commands) != 1 {
		t.Fatalf("%s", out)
	}
	if p := f.Peers[3]; p.PublicKey != key('d') || !p.HasPresharedKey || len(p.AllowedIPs) != 2 || !strings.HasPrefix(p.Name, "x ") {
		t.Errorf("%+v", p)
	}
	if s := Section("", Settings{PublicKey: key('d')}); strings.Contains(s, "#") || strings.Contains(s, "Preshared") {
		t.Error(s)
	}
}

func TestSetInterface(t *testing.T) {
	const in = "# mine\n[Interface]\n# port\nListenPort = 1 # old\nPostUp = x\nlistenport=2\n\n[Peer]\nListenPort = 7\n"
	for _, c := range []struct{ in, name, value, want string }{
		{in, "ListenPort", "9", "# mine\n[Interface]\n# port\nListenPort = 9\nPostUp = x\n\n[Peer]\nListenPort = 7\n"},
		{in, "Address", "10.0.0.1/24", strings.Replace(in, "[Interface]\n", "[Interface]\nAddress = 10.0.0.1/24\n", 1)},
		{"[Peer]\nA = 1\n", "Address", "x", "[Interface]\nAddress = x\n\n[Peer]\nA = 1\n"},
		{"[Interface]\r\nListenPort = 1\r\n", "ListenPort", "2", "[Interface]\r\nListenPort = 2\r\n"},
	} {
		if got := string(SetInterface([]byte(c.in), c.name, c.value)); got != c.want {
			t.Errorf("%s:\n%q\nwant\n%q", c.name, got, c.want)
		}
	}
}

// Editing by hand can leave a peer in the file twice.
func TestPeerTwice(t *testing.T) {
	twice := Add([]byte(three), "Anna again", Settings{PublicKey: key('a'), AllowedIPs: []string{"10.0.0.9/32"}})
	out, err := Remove(twice, key('a'))
	if err != nil || strings.Contains(string(out), key('a')) || !strings.Contains(string(out), key('b')) || !strings.Contains(string(out), key('c')) {
		t.Errorf("%s %v", out, err)
	}
	if _, _, err := Pause(twice, key('a')); !errors.Is(err, ErrTwice) {
		t.Error(err)
	}
	paused, _, err := Pause([]byte(three), key('a'))
	if err != nil {
		t.Fatal(err)
	}
	if got := PausedIPs(paused, key('a')); !slices.Equal(got, []string{"10.0.0.2/32", "10.0.0.3/32"}) {
		t.Error(got)
	}
	both := Add(paused, "", Settings{PublicKey: key('a'), AllowedIPs: []string{"10.0.0.9/32"}})
	if _, _, err := Resume(both, key('a')); !errors.Is(err, ErrTwice) {
		t.Error(err)
	}
	if out, err := Remove(both, key('a')); err != nil || strings.Contains(string(out), key('a')) {
		t.Errorf("%s %v", out, err)
	}
}

func TestKeyOnOneLine(t *testing.T) {
	k := key('a')
	if !ValidKey(k) || ValidKey(k[:10]+"\n"+k[10:]) || ValidKey(k+"\n") {
		t.Error("line breaks in a key")
	}
}
