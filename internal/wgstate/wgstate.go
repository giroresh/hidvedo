// SPDX-License-Identifier: MPL-2.0

// Package wgstate reads the running state of WireGuard through the program "wg".
//
// "wg show ... dump" also prints private and preshared keys. They are dropped
// right after reading and never leave this package.
package wgstate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Interface is the running state of one interface.
type Interface struct {
	PublicKey     string `json:"public_key"`
	HasPrivateKey bool   `json:"has_private_key"`
	ListenPort    int    `json:"listen_port"`
	Peers         []Peer `json:"peers"`
}

// Peer is the running state of one peer.
type Peer struct {
	PublicKey       string     `json:"public_key"`
	HasPresharedKey bool       `json:"has_preshared_key"`
	Endpoint        string     `json:"endpoint,omitempty"`
	AllowedIPs      []string   `json:"allowed_ips"`
	LastHandshake   *time.Time `json:"last_handshake"`
	ReceivedBytes   uint64     `json:"received_bytes"`
	SentBytes       uint64     `json:"sent_bytes"`
	Keepalive       int        `json:"persistent_keepalive,omitempty"`
}

// ErrDown means that the interface doesn't exist at the moment.
var ErrDown = errors.New("interface is down")

// Read asks WireGuard for the state of one interface. The name must already be checked.
func Read(ctx context.Context, name string) (*Interface, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "wg", "show", name, "dump")
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	defer clear(out) // it contains keys
	if err != nil {
		if strings.Contains(stderr.String(), "No such device") {
			return nil, ErrDown
		}
		// Only the error text of wg, never its output.
		return nil, fmt.Errorf("wg show: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return parseDump(out)
}

func parseDump(out []byte) (*Interface, error) {
	lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	head := strings.Split(lines[0], "\t")
	if len(head) != 4 {
		return nil, errors.New("wg show: unexpected output")
	}
	port, err := strconv.Atoi(head[2])
	if err != nil {
		return nil, errors.New("wg show: unexpected port")
	}
	i := &Interface{PublicKey: none(head[1]), HasPrivateKey: none(head[0]) != "", ListenPort: port, Peers: []Peer{}}
	for _, l := range lines[1:] {
		v := strings.Split(l, "\t")
		if len(v) != 8 {
			return nil, errors.New("wg show: unexpected peer line")
		}
		p := Peer{PublicKey: v[0], HasPresharedKey: none(v[1]) != "", Endpoint: none(v[2]), AllowedIPs: []string{}}
		if none(v[3]) != "" {
			p.AllowedIPs = strings.Split(v[3], ",")
		}
		sec, err1 := strconv.ParseInt(v[4], 10, 64)
		rx, err2 := strconv.ParseUint(v[5], 10, 64)
		tx, err3 := strconv.ParseUint(v[6], 10, 64)
		if err := errors.Join(err1, err2, err3); err != nil {
			return nil, errors.New("wg show: unexpected number")
		}
		if sec > 0 {
			t := time.Unix(sec, 0).UTC()
			p.LastHandshake = &t
		}
		p.ReceivedBytes, p.SentBytes = rx, tx
		if v[7] != "off" {
			if p.Keepalive, err = strconv.Atoi(v[7]); err != nil {
				return nil, errors.New("wg show: unexpected number")
			}
		}
		i.Peers = append(i.Peers, p)
	}
	slices.SortFunc(i.Peers, func(a, b Peer) int { return strings.Compare(a.PublicKey, b.PublicKey) })
	return i, nil
}

func none(s string) string {
	if s == "(none)" {
		return ""
	}
	return s
}
