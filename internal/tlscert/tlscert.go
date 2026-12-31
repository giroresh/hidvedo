// SPDX-License-Identifier: MPL-2.0

// Package tlscert provides the certificate of the page: own files or one made here.
package tlscert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Source gives out the certificate and notices when its files are renewed.
type Source struct {
	cert, key string
	mu        sync.Mutex
	loaded    *tls.Certificate
	stamp     string
	checked   time.Time
}

// Files uses existing files. They are only read, never copied.
func Files(cert, key string) (*Source, error) {
	s := &Source{cert: cert, key: key}
	stamp, err := s.fileStamp()
	if err != nil {
		return nil, err
	}
	return s, s.load(stamp)
}

func (s *Source) fileStamp() (string, error) {
	a, err := os.Stat(s.cert)
	if err != nil {
		return "", err
	}
	b, err := os.Stat(s.key)
	if err != nil {
		return "", err
	}
	return fmt.Sprint(a.ModTime().UnixNano(), a.Size(), b.ModTime().UnixNano(), b.Size()), nil
}

func (s *Source) load(stamp string) error {
	c, err := tls.LoadX509KeyPair(s.cert, s.key)
	if err != nil {
		return err
	}
	s.loaded, s.stamp, s.checked = &c, stamp, time.Now()
	return nil
}

const checkEvery = time.Minute

// Get is for tls.Config. If renewed files are broken, the old certificate stays.
func (s *Source) Get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.checked) > checkEvery {
		s.checked = time.Now()
		stamp, err := s.fileStamp()
		if err == nil && stamp != s.stamp {
			if err = s.load(stamp); err == nil {
				slog.Info("certificate was renewed", "fingerprint", Fingerprint(s.loaded.Leaf))
			}
		}
		if err != nil {
			slog.Error("the renewed certificate can't be read, the old one stays", "error", err)
		}
	}
	return s.loaded, nil
}

// Leaf is the certificate itself.
func (s *Source) Leaf() *x509.Certificate {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loaded.Leaf
}

// Fingerprint in the form browsers show.
func Fingerprint(c *x509.Certificate) string {
	h := sha256.Sum256(c.Raw)
	p := make([]string, len(h))
	for i, b := range h {
		p[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(p, ":")
}

const validFor = 365 * 24 * time.Hour

// Generated uses the certificate made at the first start, or makes it. An
// expired one is replaced; its fingerprint then changes.
func Generated(dir string, names []string) (s *Source, isNew bool, err error) {
	cert, key := filepath.Join(dir, "page.crt"), filepath.Join(dir, "page.key")
	s, err = Files(cert, key)
	if err == nil && time.Now().Before(s.Leaf().NotAfter) {
		return s, false, nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	if err := generate(cert, key, names); err != nil {
		return nil, false, err
	}
	s, err = Files(cert, key)
	return s, true, err
}

func generate(cert, key string, names []string) error {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return err
	}
	now := time.Now()
	c := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "HídVédő"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(validFor),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			c.IPAddresses = append(c.IPAddresses, ip)
		} else if n != "" {
			c.DNSNames = append(c.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		return err
	}
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return err
	}
	// The key first: a certificate without its key would stop the next start.
	if err := write(key, "PRIVATE KEY", kd); err != nil {
		return err
	}
	return write(cert, "CERTIFICATE", der)
}

func write(path, kind string, der []byte) error {
	tmp := path + ".new"
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	err = pem.Encode(f, &pem.Block{Type: kind, Bytes: der})
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
