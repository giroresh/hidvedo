// SPDX-License-Identifier: MPL-2.0

// Package agentlink connects the agent of another computer with HídVédő.
//
// The agent calls, so the WireGuard server needs no open port. Both sides recognise
// each other by the keys of their own certificates; no authority is involved. The
// first time, the agent brings a code that works once and that also names the key
// of HídVédő. After that the roles change: HídVédő asks through the open connection
// and the agent answers, with the same few actions as through the local socket.
package agentlink

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	protocol  = "hidvedo-agent/1"
	maxHello  = 1 << 10
	greetTime = 15 * time.Second // for handshake and hello together
)

// Identity is the key and certificate of one side.
type Identity struct{ cert tls.Certificate }

// NewIdentity makes the certificate for a secret seed of 32 bytes. The same seed
// always gives the same key.
func NewIdentity(seed []byte) (Identity, error) {
	if len(seed) != ed25519.SeedSize {
		return Identity{}, errors.New("the seed of a key has the wrong length")
	}
	k := ed25519.NewKeyFromSeed(seed)
	// Only the key counts. It has no end; to change it, the agent joins again.
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "hidvedo"},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, c, c, k.Public(), k)
	if err != nil {
		return Identity{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	return Identity{tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}}, err
}

// Key names an identity: the SHA-256 hash of its public key.
func (i Identity) Key() string { return keyOf(i.cert.Leaf) }

func keyOf(c *x509.Certificate) string {
	h := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(h[:])
}

func (i Identity) config() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{i.cert}, NextProtos: []string{protocol}, SessionTicketsDisabled: true}
}

const codeHalf = 16

// NewCode makes a code for joining. Only its secret part must be compared later.
func NewCode(server Identity) (code, secret string) {
	b := make([]byte, 2*codeHalf)
	k, _ := hex.DecodeString(server.Key())
	copy(b, k[:codeHalf])
	rand.Read(b[codeHalf:])
	code = base64.RawURLEncoding.EncodeToString(b)
	_, secret, _ = readCode(code)
	return code, secret
}

// readCode returns the start of the key of HídVédő, and the secret.
func readCode(code string) (key, secret string, err error) {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(code))
	if err != nil || len(b) != 2*codeHalf {
		return "", "", errors.New("this isn't a whole code. Copy it again from the page")
	}
	return hex.EncodeToString(b[:codeHalf]), hex.EncodeToString(b[codeHalf:]), nil
}

// hello is the first line of the agent, answer the one of HídVédő.
type hello struct {
	Join string `json:"join,omitempty"`
}

type answer struct {
	Refused string `json:"refused,omitempty"`
	Name    string `json:"name,omitempty"` // of the host, as in the page
}

// Refused is why HídVédő doesn't want this agent.
type Refused string

// Reasons.
const (
	Unknown     Refused = "unknown"      // it never joined, or it was removed
	CodeInvalid Refused = "code_invalid" // wrong, used or too old
)

func (r Refused) Error() string {
	switch r {
	case Unknown:
		return "HídVédő doesn't know this agent (any more). Make a new code in the page and run \"hidvedo-agent join\""
	case CodeInvalid:
		return "HídVédő doesn't accept this code: it is wrong, used or too old. Make a new one in the page"
	}
	return "HídVédő refused the connection: " + string(r)
}

func writeLine(c net.Conn, v any) error {
	b, err := json.Marshal(v)
	if err == nil {
		_, err = c.Write(append(b, '\n'))
	}
	return err
}

// readLine reads byte by byte: what follows belongs to somebody else.
func readLine(c net.Conn, v any) error {
	var line []byte
	b := make([]byte, 1)
	for {
		if _, err := c.Read(b); err != nil {
			return err
		}
		if b[0] == '\n' {
			return json.Unmarshal(line, v)
		}
		if line = append(line, b[0]); len(line) > maxHello {
			return errors.New("the first line is too long")
		}
	}
}

// Both sides notice by themselves when the other one is gone.
var liveness = http.HTTP2Config{SendPingTimeout: 20 * time.Second, PingTimeout: 10 * time.Second, WriteByteTimeout: 20 * time.Second}

func onlyHTTP2() *http.Protocols {
	var p http.Protocols
	p.SetUnencryptedHTTP2(true) // inside of TLS
	return &p
}
