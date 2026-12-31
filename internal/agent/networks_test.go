// SPDX-License-Identifier: MPL-2.0

package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// networkAgent also has the routes of the computer.
func networkAgent(t *testing.T) (*Agent, *fakeWG, func() string, map[string]string) {
	t.Helper()
	a, f, file := changeAgent(t)
	routes := map[string]string{"192.168.7.0/24": "wg0", "172.20.0.0/16": "eth0"}
	a.runIP = func(_ context.Context, args ...string) error {
		if len(args) != 5 || args[0] != "route" || args[3] != "dev" {
			return errors.New("unknown: " + strings.Join(args, " "))
		}
		switch r := args[2]; {
		case args[1] == "add" && routes[r] != "":
			return errors.New("RTNETLINK answers: File exists")
		case args[1] == "add":
			routes[r] = args[4]
		case routes[r] != args[4]:
			return errors.New("RTNETLINK answers: No such process")
		default:
			delete(routes, r)
		}
		return nil
	}
	if err := a.Limit("", "", "192.168.0.0/16, 172.16.0.0/12 fd12::/48"); err != nil {
		t.Fatal(err)
	}
	return a, f, file, routes
}

func office(nets ...string) Action {
	return Action{Do: "add", PublicKey: key('c'), AllowedIPs: []string{"10.0.0.9/32"}, Networks: nets, Name: "office 2"}
}

func TestNetworkBehindDevice(t *testing.T) {
	a, f, file, routes := networkAgent(t)
	start := file()
	if err := apply(t, a, start, office("192.168.50.0/24", "fd12:0:0:1::/64")); err != nil {
		t.Fatal(err)
	}
	if routes["192.168.50.0/24"] != "wg0" || routes["fd12:0:0:1::/64"] != "wg0" || !slices.Contains(f.peers[key('c')].AllowedIPs, "192.168.50.0/24") || !strings.Contains(file(), "192.168.50.0/24") {
		t.Fatal(routes, f.peers[key('c')], file())
	}
	for _, do := range []string{"pause", "resume"} { // the route stays, so nothing leaves by another way
		if err := apply(t, a, file(), Action{Do: do, PublicKey: key('c')}); err != nil || routes["192.168.50.0/24"] != "wg0" {
			t.Fatal(do, err, routes)
		}
	}
	// After a restart in the pause, the route is missing.
	if err := apply(t, a, file(), Action{Do: "pause", PublicKey: key('c')}); err != nil {
		t.Fatal(err)
	}
	delete(routes, "192.168.50.0/24")
	if err := apply(t, a, file(), Action{Do: "resume", PublicKey: key('c')}); err != nil || routes["192.168.50.0/24"] != "wg0" {
		t.Fatal(err, routes)
	}
	// A new key in one step, with the same network.
	n := office("192.168.50.0/24")
	n.PublicKey = key('d')
	if err := apply(t, a, file(), Action{Do: "remove", PublicKey: key('c')}, n); err != nil || routes["192.168.50.0/24"] != "wg0" || routes["fd12:0:0:1::/64"] != "" {
		t.Fatal(err, routes)
	}
	if err := apply(t, a, file(), Action{Do: "remove", PublicKey: key('d')}); err != nil || len(routes) != 2 {
		t.Fatal(err, routes)
	}
	if strings.TrimSpace(file()) != strings.TrimSpace(start) {
		t.Error("something is left", file())
	}
}

func TestRefusedNetworks(t *testing.T) {
	a, f, file, routes := networkAgent(t)
	start := file()
	other := "[Interface]\nAddress = 172.30.0.1/24\n[Peer]\nPublicKey = " + key('e') + "\nAllowedIPs = 172.30.0.2/32, 192.168.99.0/24\n"
	if err := os.WriteFile(filepath.Join(a.dir, "wg7.conf"), []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	a.names = append(a.names, "wg7")
	for r, code := range map[string]string{
		"nonsense":         "range_invalid",
		"0.0.0.0/0":        "network_not_private",
		"8.8.8.0/24":       "network_not_private",
		"192.168.50.7/32":  "network_not_private",
		"10.5.0.0/16":      "network_not_permitted",
		"192.168.7.128/25": "address_in_use",
		"192.168.99.0/25":  "range_overlaps",
		"172.20.0.0/16":    "route_exists",
	} {
		t.Run(r, func(t *testing.T) { wantCode(t, apply(t, a, start, office(r)), code) })
	}
	wantCode(t, apply(t, a, start, office("192.168.50.0/24", "192.168.50.0/25")), "range_overlaps")
	wantCode(t, apply(t, a, start, office("192.168.50.0/24", "172.20.0.0/16")), "route_exists") // the first one is taken back
	if file() != start || len(routes) != 2 || routes["172.20.0.0/16"] != "eth0" || f.peers[key('c')] != nil {
		t.Error("a refused change did something", routes)
	}
	// By default, none are allowed.
	if err := a.Limit("", "", ""); err != nil {
		t.Fatal(err)
	}
	wantCode(t, apply(t, a, start, office("192.168.50.0/24")), "network_not_permitted")
}

func TestNetworkUndo(t *testing.T) {
	a, f, file, routes := networkAgent(t)
	start := file()
	f.fail = 3
	wantCode(t, apply(t, a, start, office("192.168.50.0/24"), Action{Do: "remove", PublicKey: key('b')}, Action{Do: "pause", PublicKey: key('a')}), "change_undone")
	if file() != start || len(routes) != 2 || routes["192.168.7.0/24"] != "wg0" {
		t.Error("not as before", routes)
	}
}

func TestRoutesElsewhere(t *testing.T) {
	a, _, file, routes := networkAgent(t)
	path := filepath.Join(a.dir, "wg0.conf")
	text := strings.Replace(file(), "PostUp", "Table = off\nPostUp", 1)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	wantCode(t, apply(t, a, text, office("192.168.50.0/24")), "routes_elsewhere")
	if err := apply(t, a, text, Action{Do: "remove", PublicKey: key('b')}); err != nil || routes["192.168.7.0/24"] != "wg0" {
		t.Error("a route of somebody else was taken away", err, routes)
	}
	if routesElsewhere([]byte("[Interface]\ntable = auto\n# Table = off\n")) {
		t.Error("auto is the normal way")
	}
}

func TestLimitNetworks(t *testing.T) {
	a := &Agent{}
	for _, bad := range []string{"8.8.8.0/24", "192.168.1.1/24", "x", "0.0.0.0/0"} {
		if a.Limit("", "", bad) == nil {
			t.Error("accepted", bad)
		}
	}
	if err := a.Limit("10.0.0.0/24", "", "192.168.0.0/16"); err != nil {
		t.Fatal(err)
	}
	for ips, ok := range map[string]bool{"10.0.0.9/32 192.168.5.0/24": true, "10.0.0.9/32 172.16.0.0/24": false, "192.168.5.1/32": false} {
		if a.limits.Allow(key('a'), strings.Fields(ips)) != ok {
			t.Error(ips, "want", ok)
		}
	}
}
