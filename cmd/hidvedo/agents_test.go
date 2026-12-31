// SPDX-License-Identifier: MPL-2.0

package main

import (
	"net"
	"testing"

	"hidvedo/internal/agentlink"
	"hidvedo/internal/crypt"
)

func TestSettingsAgents(t *testing.T) {
	for _, x := range []struct {
		listen, address string
		ok              bool
	}{{"", "", true}, {"0.0.0.0:8734", "vpn.example.com:8734", true}, {"0.0.0.0:8734", "", false}, {"", "vpn.example.com:8734", false}, {"8734", "vpn.example.com:8734", false}, {":8734", "https://vpn.example.com", false}} {
		c, err := settings(env(map[string]string{"HIDVEDO_AGENTS_LISTEN": x.listen, "HIDVEDO_AGENTS_ADDRESS": x.address}))
		if (err == nil) != x.ok || x.ok && (c.agentsListen != x.listen || c.agentsAddress != x.address) {
			t.Error(x, err)
		}
	}
}

func TestAgentsCall(t *testing.T) {
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := testConfig(t, "none")
	c.agentsListen = free.Addr().String()
	c.agentsAddress = c.agentsListen
	free.Close()
	_, stop := start(t, &c)
	defer stop()
	st, err := prepareStore(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_, key, err := openTenant(t.Context(), st, c.keyDir)
	if err != nil {
		t.Fatal(err)
	}
	// Whoever knows the key of the tenant knows by which key agents recognise us.
	id, err := agentlink.NewIdentity(crypt.Derive(key, "agents"))
	if err != nil {
		t.Fatal(err)
	}
	code, _ := agentlink.NewCode(id)
	if _, _, err := agentlink.Join(t.Context(), c.agentsAddress, code); err != agentlink.CodeInvalid {
		t.Error("nobody made this code:", err)
	}
	h := hub{agentlink.NewHub(id, nil, nil), id}
	if h.Agent("x") != nil {
		t.Error("an agent that isn't there must be nil")
	}
	if a, b := h.NewCode(); a == "" || b == "" {
		t.Error("no code")
	}
}
