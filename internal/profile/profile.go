// SPDX-License-Identifier: MPL-2.0

// Package profile makes WireGuard profiles for devices.
package profile

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/boombuler/barcode/qr"
)

// Profile is everything a device needs. The keys may be empty.
type Profile struct {
	PrivateKey, PresharedKey  string
	Addresses, DNS            []string
	ServerPublicKey, Endpoint string
	AllowedIPs                []string
	Keepalive                 int
}

// Hidden is shown in place of a key.
const Hidden = "••••••••"

// Text is the file for wg-quick and all WireGuard apps. It never contains
// commands.
func (p Profile) Text() string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	if p.PrivateKey != "" {
		b.WriteString("PrivateKey = " + p.PrivateKey + "\n")
	}
	b.WriteString("Address = " + strings.Join(p.Addresses, ", ") + "\n")
	if len(p.DNS) > 0 {
		b.WriteString("DNS = " + strings.Join(p.DNS, ", ") + "\n")
	}
	b.WriteString("\n[Peer]\nPublicKey = " + p.ServerPublicKey + "\n")
	if p.PresharedKey != "" {
		b.WriteString("PresharedKey = " + p.PresharedKey + "\n")
	}
	b.WriteString("Endpoint = " + p.Endpoint + "\nAllowedIPs = " + strings.Join(p.AllowedIPs, ", ") + "\n")
	if p.Keepalive > 0 {
		b.WriteString("PersistentKeepalive = " + strconv.Itoa(p.Keepalive) + "\n")
	}
	return b.String()
}

// Check finds missing parts, so that no useless profile is made.
func (p Profile) Check() error {
	switch {
	case len(p.Addresses) == 0:
		return errors.New("address_missing")
	case !ValidEndpoint(p.Endpoint):
		return errors.New("endpoint_missing")
	case p.ServerPublicKey == "":
		return errors.New("server_key_missing")
	case len(p.AllowedIPs) == 0:
		return errors.New("networks_missing")
	}
	return nil
}

// Hash is the fingerprint of everything except the keys of the device.
func (p Profile) Hash() string {
	p.PrivateKey, p.PresharedKey = "", ""
	h := sha256.Sum256([]byte(p.Text()))
	return hex.EncodeToString(h[:])
}

// QR draws the profile as an SVG picture.
func (p Profile) QR() ([]byte, error) {
	if err := p.Check(); err != nil {
		return nil, err
	}
	code, err := qr.Encode(p.Text(), qr.M, qr.Unicode)
	if err != nil {
		return nil, errors.New("this profile is too long for a QR code") // not err: it contains the text
	}
	n := code.Bounds().Dx()
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges"><path fill="#fff" d="M0 0h%dv%dH0z"/><path d="`, n+8, n+8, n+8, n+8)
	for y := range n {
		for x := range n {
			if r, _, _, _ := code.At(x, y).RGBA(); r == 0 {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", x+4, y+4)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return []byte(b.String()), nil
}

// NewKeys makes the keys of a device.
func NewKeys() (private, public string, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	b := k.Bytes()
	// As "wg genkey" does. It changes nothing for WireGuard, but some programs check it.
	b[0] &= 248
	b[31] = b[31]&127 | 64
	return base64.StdEncoding.EncodeToString(b), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

// PublicKey works out the public key that belongs to a private one.
func PublicKey(private string) (string, bool) {
	b, err := base64.StdEncoding.Strict().DecodeString(private)
	if err != nil {
		return "", false
	}
	k, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return "", false
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), true
}

// NewPresharedKey makes one.
func NewPresharedKey() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.StdEncoding.EncodeToString(b[:])
}

var hostName = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// ValidEndpoint checks an address with port. It ends up in files of devices,
// so nothing else may be in it.
func ValidEndpoint(s string) bool {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return false
	}
	host, port := s[:i], s[i+1:]
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return false
	}
	if v6, ok := strings.CutPrefix(host, "["); ok {
		a, err := netip.ParseAddr(strings.TrimSuffix(v6, "]"))
		return err == nil && strings.HasSuffix(v6, "]") && a.Is6() && a.Zone() == ""
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Is4()
	}
	return len(host) <= 253 && hostName.MatchString(host)
}

// ValidDNS brings the address of a DNS server into its usual form. Only addresses:
// the device couldn't look up the name of the server that it needs for that.
func ValidDNS(s string) (string, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || a.Zone() != "" || !a.Unmap().IsGlobalUnicast() {
		return "", false
	}
	return a.Unmap().String(), true
}

// ValidNetwork brings a range into its usual form. All internet traffic, or
// large parts of it, is refused: profiles only add networks.
func ValidNetwork(s string) (string, bool) {
	p, err := netip.ParsePrefix(strings.TrimSpace(s))
	if err != nil {
		a, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil || a.Zone() != "" {
			return "", false
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4In6() || p.Bits() < 8 && !(p.Addr().Is6() && p.Bits() == 7 && p.Masked().Addr() == netip.MustParseAddr("fc00::")) {
		return "", false
	}
	return p.Masked().String(), true
}

// Merge removes ranges that are inside others and sorts the rest.
func Merge(ranges []string) []string {
	var all []netip.Prefix
	for _, r := range ranges {
		all = append(all, netip.MustParsePrefix(r))
	}
	slices.SortFunc(all, func(a, b netip.Prefix) int {
		if a.Addr().Is4() != b.Addr().Is4() {
			return map[bool]int{true: -1, false: 1}[a.Addr().Is4()]
		}
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	out := []string{}
	var last netip.Prefix
	for _, p := range all {
		if last.IsValid() && last.Contains(p.Addr()) && last.Bits() <= p.Bits() {
			continue
		}
		last = p
		out = append(out, p.String())
	}
	return out
}

// ErrFull means that a range has no free address.
var ErrFull = errors.New("range_full")

// NextFree finds one address for each range of the interface. own are the
// addresses of the interface with the size of the range, such as 10.0.0.1/24.
// If only is not empty, the addresses must be inside these ranges.
func NextFree(own, used, only []string) ([]string, error) {
	var taken []netip.Prefix
	for _, u := range used {
		if p, err := netip.ParsePrefix(u); err == nil {
			taken = append(taken, p)
		}
	}
	var out []string
	for _, o := range own {
		p, err := netip.ParsePrefix(o)
		if err != nil {
			continue
		}
		if p.IsSingleIP() {
			continue // no room for others
		}
		from := []netip.Prefix{p.Masked()}
		if len(only) > 0 {
			from = nil
			for _, o := range only {
				if q, err := netip.ParsePrefix(o); err == nil && q.Overlaps(p) {
					if q.Bits() < p.Bits() {
						q = p.Masked() // the smaller one of the two
					}
					from = append(from, q)
				}
			}
			if from == nil {
				continue // the host doesn't want new devices here
			}
		}
		found := false
	search:
		for _, f := range from {
			a := f.Addr()
			for range 1 << 16 {
				if !f.Contains(a) {
					break
				}
				// The first address of the interface's range is its name, the last IPv4 one is for all.
				usable := a != p.Addr() && a != p.Masked().Addr() && (!a.Is4() || p.Contains(a.Next()))
				if usable && !slices.ContainsFunc(taken, func(t netip.Prefix) bool { return t.Contains(a) }) {
					out, found = append(out, netip.PrefixFrom(a, a.BitLen()).String()), true
					break search
				}
				a = a.Next()
			}
		}
		if !found {
			return nil, ErrFull
		}
	}
	if len(out) == 0 {
		return nil, ErrFull
	}
	return out, nil
}
