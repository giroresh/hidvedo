// SPDX-License-Identifier: MPL-2.0

// Package wgconf reads WireGuard files as used by wg-quick.
//
// It never keeps secrets: private and preshared keys are only checked for
// presence. Results can therefore be shown and logged.
package wgconf

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// File is the content of a WireGuard file without its secrets.
type File struct {
	Hash          string   `json:"hash"`
	HasPrivateKey bool     `json:"has_private_key"`
	ListenPort    int      `json:"listen_port,omitempty"`
	Addresses     []string `json:"addresses"`
	Commands      []string `json:"commands"`
	Peers         []Peer   `json:"peers"`
	Paused        []string `json:"paused"` // public keys of peers paused by the tool
	Notices       []Notice `json:"notices"`
}

// Peer is one [Peer] section.
type Peer struct {
	Name            string   `json:"name,omitempty"` // suggestion from a comment
	Comment         string   `json:"comment,omitempty"`
	PublicKey       string   `json:"public_key"`
	HasPresharedKey bool     `json:"has_preshared_key"`
	Endpoint        string   `json:"endpoint,omitempty"`
	AllowedIPs      []string `json:"allowed_ips"`
	Keepalive       int      `json:"persistent_keepalive,omitempty"`
	Line            int      `json:"line"`

	above string // comment above the section, used if there is none inside
}

// Notice is something a person should know. Code never changes its meaning.
type Notice struct {
	Code   string            `json:"code"`
	Params map[string]string `json:"params,omitempty"`
}

// plainWord is what a setting can be called. Keys are longer.
var plainWord = regexp.MustCompile(`^[A-Za-z]{1,30}$`)

// ValidKey says whether s is a WireGuard key in its usual form.
func ValidKey(s string) bool {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == 32 && len(s) == 44 // the decoder skips line breaks
}

// NormalizeRange brings an address or range into the form WireGuard shows.
func NormalizeRange(s string) (string, bool) {
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" {
			return "", false
		}
		return netip.PrefixFrom(a, a.BitLen()).String(), true
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return "", false
	}
	return p.Masked().String(), true
}

func splitList(v string) (out []string) {
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// Parse reads a file. It doesn't stop at mistakes but reports them, because an
// existing file must also be shown if something in it is unusual.
func Parse(data []byte) File {
	sum := sha256.Sum256(data)
	f := File{Hash: hex.EncodeToString(sum[:]), Addresses: []string{}, Commands: []string{}, Peers: []Peer{}, Paused: []string{}, Notices: []Notice{}}
	note := func(code string, kv ...string) {
		n := Notice{Code: code}
		if len(kv) > 0 {
			n.Params = map[string]string{}
			for i := 0; i+1 < len(kv); i += 2 {
				n.Params[kv[i]] = kv[i+1]
			}
		}
		f.Notices = append(f.Notices, n)
	}

	section, before := "", "" // before: comment directly above a section
	var peer *Peer
	fresh := false // nothing but comments since the section began

	for i, raw := range strings.Split(strings.TrimPrefix(string(data), "\ufeff"), "\n") {
		line := strconv.Itoa(i + 1)
		if p, ok := strings.CutPrefix(raw, PausedMark); ok {
			k, v, _ := strings.Cut(p, "=")
			if v, _, _ = strings.Cut(v, "#"); strings.EqualFold(strings.TrimSpace(k), "PublicKey") && ValidKey(strings.TrimSpace(v)) {
				f.Paused = append(f.Paused, strings.TrimSpace(v))
			}
			continue
		}
		text, comment, hasComment := strings.Cut(raw, "#")
		text, comment = strings.TrimSpace(text), strings.TrimSpace(comment)
		if text == "" {
			switch {
			case !hasComment:
				before = ""
			case fresh && peer != nil && peer.Comment == "":
				peer.Comment = comment
			default:
				before = comment
			}
			continue
		}

		if strings.HasPrefix(text, "[") {
			section, peer = strings.ToLower(text), nil
			switch section {
			case "[peer]":
				f.Peers = append(f.Peers, Peer{AllowedIPs: []string{}, Line: i + 1})
				peer = &f.Peers[len(f.Peers)-1]
				peer.Comment, peer.above = comment, before
			case "[interface]":
			default:
				section = "[other]"
				note("unknown_section", "line", line)
			}
			fresh, before = true, ""
			continue
		}
		fresh, before = false, ""

		key, value, ok := strings.Cut(text, "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if !ok || section == "" || !plainWord.MatchString(key) {
			// The text itself isn't reported: it could contain a key, for
			// example if the first "=" is missing.
			note("line_not_understood", "line", line)
			continue
		}

		switch section + " " + strings.ToLower(key) {
		case "[interface] privatekey":
			f.HasPrivateKey = true
			if !ValidKey(value) {
				note("private_key_invalid", "line", line)
			}
		case "[interface] listenport":
			if n, err := strconv.Atoi(value); err == nil && n >= 0 && n <= 65535 {
				f.ListenPort = n
			} else {
				note("value_invalid", "line", line, "key", key)
			}
		case "[interface] address":
			f.Addresses = append(f.Addresses, splitList(value)...)
		case "[interface] preup", "[interface] postup", "[interface] predown", "[interface] postdown":
			// wg-quick also cuts commands at "#", so this is what really runs.
			f.Commands = append(f.Commands, text)
		case "[interface] saveconfig":
			if strings.EqualFold(value, "true") {
				note("save_config_on", "line", line)
			}
		case "[interface] dns", "[interface] mtu", "[interface] table", "[interface] fwmark":
		case "[peer] publickey":
			peer.PublicKey = value
			if !ValidKey(value) {
				peer.PublicKey = ""
				note("public_key_invalid", "line", line)
			}
		case "[peer] presharedkey":
			peer.HasPresharedKey = true
			if !ValidKey(value) {
				note("preshared_key_invalid", "line", line)
			}
		case "[peer] endpoint":
			peer.Endpoint = value
		case "[peer] persistentkeepalive":
			if n, err := strconv.Atoi(value); err == nil && n >= 0 && n <= 65535 {
				peer.Keepalive = n
			} else if !strings.EqualFold(value, "off") {
				note("value_invalid", "line", line, "key", key)
			}
		case "[peer] allowedips":
			for _, s := range splitList(value) {
				if r, ok := NormalizeRange(s); ok {
					peer.AllowedIPs = append(peer.AllowedIPs, r)
				} else {
					note("value_invalid", "line", line, "key", key)
				}
			}
		default:
			// Only the name before "=": the value could be a secret.
			note("unknown_line", "line", line, "key", key)
		}
	}

	for i := range f.Peers {
		if f.Peers[i].Comment == "" {
			f.Peers[i].Comment = f.Peers[i].above
		}
		f.Peers[i].Name = nameFrom(f.Peers[i].Comment)
	}
	if len(f.Commands) > 0 {
		note("commands_read_only", "count", strconv.Itoa(len(f.Commands)))
	}
	if !f.HasPrivateKey {
		note("private_key_not_in_file")
	}
	f.checkPeers(note)
	return f
}

// nameFrom suggests a short name: "phone (Anna, old one)" becomes "phone".
func nameFrom(comment string) string {
	s, _, _ := strings.Cut(comment, "(")
	s = strings.Trim(strings.TrimSpace(s), "-=* ")
	if r := []rune(s); len(r) > 100 {
		s = string(r[:100])
	}
	return s
}

func (f *File) checkPeers(note func(string, ...string)) {
	keys := map[string]int{}
	type owned struct {
		p    netip.Prefix
		line int
	}
	var seen []owned
	for _, p := range f.Peers {
		line := strconv.Itoa(p.Line)
		if p.PublicKey == "" {
			note("peer_without_key", "line", line)
			continue
		}
		if first, ok := keys[p.PublicKey]; ok {
			note("peer_twice", "line", line, "first_line", strconv.Itoa(first))
			continue
		}
		keys[p.PublicKey] = p.Line
		for _, a := range p.AllowedIPs {
			r := netip.MustParsePrefix(a)
			if i := slices.IndexFunc(seen, func(o owned) bool { return o.p == r && o.line != p.Line }); i >= 0 {
				// WireGuard gives a range to the last peer that names it.
				note("range_twice", "line", line, "first_line", strconv.Itoa(seen[i].line), "range", a)
			}
			seen = append(seen, owned{r, p.Line})
		}
	}
}
