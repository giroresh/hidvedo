// SPDX-License-Identifier: MPL-2.0

package client

import "time"

// These are the parts of the answers that the program for the terminal uses.
// api/openapi.yaml describes all of them.
type (
	User struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Role     string `json:"role"`
		State    string `json:"state"`
		Language string `json:"language"`
	}
	Group struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	Owner struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	}
	Access struct {
		Mode       string   `json:"mode"`
		NetworkIDs []string `json:"network_ids,omitempty"`
		ServiceIDs []string `json:"service_ids,omitempty"`
	}
	Peer struct {
		ID            string     `json:"id"`
		InterfaceID   string     `json:"interface_id"`
		Kind          string     `json:"kind"`
		Name          string     `json:"name"`
		Owner         *Owner     `json:"owner"`
		Access        *Access    `json:"access"`
		PublicKey     string     `json:"public_key"`
		KeyOrigin     string     `json:"key_origin"`
		Addresses     []string   `json:"addresses"`
		Behind        []string   `json:"routed_networks"`
		OneWay        bool       `json:"one_way"`
		State         string     `json:"state"`
		HeldBack      *bool      `json:"held_back"`
		ExpiresAt     *time.Time `json:"expires_at"`
		LastHandshake *time.Time `json:"last_handshake"`
		Profile       struct {
			Version     int      `json:"version"`
			Stored      bool     `json:"stored"`
			SecretPath  *string  `json:"secret_path"`
			NeedsImport bool     `json:"needs_import"`
			Reasons     []string `json:"reasons"`
		} `json:"profile"`
	}
	ByHand struct {
		File    string `json:"file"`
		Section string `json:"section"`
		Command string `json:"command"`
	}
	NewPeer struct {
		Peer        Peer    `json:"peer"`
		ProfileOnce string  `json:"profile_once"`
		ByHand      *ByHand `json:"by_hand"`
	}
	NewKey struct {
		Peer
		ProfileOnce string `json:"profile_once"`
	}
	Interface struct {
		ID         string   `json:"id"`
		HostID     string   `json:"host_id"`
		Name       string   `json:"name"`
		PublicKey  string   `json:"public_key"`
		ListenPort int      `json:"listen_port"`
		Endpoint   string   `json:"endpoint"`
		Ranges     []string `json:"ranges"`
		InSync     bool     `json:"in_sync"`
	}
	Host struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	Service struct {
		ID       string `json:"id"`
		HostID   string `json:"host_id"`
		Name     string `json:"name"`
		Address  string `json:"address"`
		Protocol string `json:"protocol"`
		Port     int    `json:"port"`
	}
	Network struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	Connection struct {
		Connected     bool       `json:"connected"`
		LastHandshake *time.Time `json:"last_handshake"`
	}
	Status struct {
		Version string `json:"version"`
		Parts   []Part `json:"parts"`
	}
	Part struct {
		Name   string `json:"name"`
		Server string `json:"server"`
		State  string `json:"state"`
		Notice *struct {
			Code   string         `json:"code"`
			Detail string         `json:"detail"`
			Params map[string]any `json:"params"`
		} `json:"notice"`
	}
	NewLink struct {
		Link struct {
			ExpiresAt time.Time `json:"expires_at"`
		} `json:"link"`
		URL     string `json:"url"`
		Code    string `json:"code"`
		Outside bool   `json:"outside"`
	}
	LoginStep struct {
		Complete     bool     `json:"complete"`
		SecondFactor []string `json:"second_factor"`
		MustEnrol    bool     `json:"must_enrol"`
	}
)
