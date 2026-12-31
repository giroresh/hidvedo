// SPDX-License-Identifier: MPL-2.0

// Package client talks to the API of HídVédő, for programs that people use.
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"

	"hidvedo/internal/tlscert"
)

const maxAnswer = 8 << 20

// Error is what the server answered. Code "offline" means: nothing.
type Error struct {
	Status int
	Code   string         `json:"code"`
	Detail string         `json:"detail"`
	Params map[string]any `json:"params"`
	Fields []Field        `json:"fields"`
	Cause  error          `json:"-"`
}

// Field is a wrong value.
type Field struct {
	Field  string `json:"field"`
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

func (e *Error) Error() string {
	if e.Cause != nil {
		return e.Code + ": " + e.Cause.Error()
	}
	return e.Code
}
func (e *Error) Unwrap() error { return e.Cause }

// Code returns the code of an error, or "" if it isn't from the server.
func Code(err error) string {
	if e, ok := errors.AsType[*Error](err); ok {
		return e.Code
	}
	return ""
}

// UnknownCertificate means: nobody vouches for the certificate of the server. A
// person has to compare the fingerprint.
type UnknownCertificate struct {
	Fingerprint string
	Known       string // what was accepted before, if anything
}

func (e *UnknownCertificate) Error() string {
	return "unknown certificate " + e.Fingerprint
}

// Client is the connection to one server.
type Client struct {
	base  *url.URL
	http  *http.Client
	roots *x509.CertPool // nil: those of the system

	mu    sync.Mutex
	token string
	pin   string
}

// New prepares a client. pin is the fingerprint of a certificate that the person
// accepted before, or empty.
func New(address, pin string) (*Client, error) {
	if !strings.Contains(address, "://") {
		address = "https://" + address
	}
	u, err := url.Parse(address)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("the address must look like https://vpn.example.com")
	}
	if u.Scheme == "http" && !local(u.Hostname()) {
		return nil, errors.New("without https, anyone on the way could read passwords and profiles. http is only possible for this computer itself")
	}
	u.Path, u.Fragment = "", ""
	c := &Client{base: u, pin: pin}
	c.Forget()
	t := http.DefaultTransport.(*http.Transport).Clone()
	// Our own check below replaces the usual one. It is stricter or equal in every case
	// except for a certificate that a person compared.
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, VerifyConnection: c.verify}
	c.http.Transport = t
	return c, nil
}

func local(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

// Address of the server, without a path.
func (c *Client) Address() string { return c.base.String() }

// Host is the name under which an accepted certificate is remembered.
func (c *Client) Host() string { return c.base.Host }

// Trust accepts the certificate with this fingerprint from now on.
func (c *Client) Trust(fingerprint string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pin = fingerprint
}

// UseToken works with an API token instead of a login. Empty: no token.
func (c *Client) UseToken(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.token = token
}

// ByToken says whether an API token is in use.
func (c *Client) ByToken() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.token != ""
}

// Forget drops the session on this side.
func (c *Client) Forget() {
	jar, _ := cookiejar.New(nil) // never fails without options
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.http == nil {
		c.http = &http.Client{Timeout: 40 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("the server sent us to another address")
		}}
	}
	h := *c.http
	h.Jar = jar
	c.http = &h
}

func (c *Client) verify(s tls.ConnectionState) error {
	leaf := s.PeerCertificates[0]
	o := x509.VerifyOptions{Roots: c.roots, DNSName: c.base.Hostname(), Intermediates: x509.NewCertPool()}
	for _, x := range s.PeerCertificates[1:] {
		o.Intermediates.AddCert(x)
	}
	if _, err := leaf.Verify(o); err == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if f := tlscert.Fingerprint(leaf); f != c.pin {
		return &UnknownCertificate{Fingerprint: f, Known: c.pin}
	}
	return nil
}

func (c *Client) send(ctx context.Context, method, path, accept string, in any) ([]byte, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(b)
	}
	r, err := http.NewRequestWithContext(ctx, method, c.base.String()+"/api/v1"+path, body)
	if err != nil {
		return nil, err
	}
	r.Header.Set("Accept", accept)
	r.Header.Set("X-Hidvedo-Request", "1")
	if in != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	c.mu.Lock()
	h := c.http
	if c.token != "" {
		r.Header.Set("Authorization", "Bearer "+c.token)
	}
	c.mu.Unlock()
	a, err := h.Do(r)
	if err != nil {
		if u, ok := errors.AsType[*UnknownCertificate](err); ok {
			return nil, u
		}
		return nil, &Error{Code: "offline", Cause: err}
	}
	defer a.Body.Close()
	b, err := io.ReadAll(io.LimitReader(a.Body, maxAnswer+1))
	if err != nil || len(b) > maxAnswer {
		return nil, &Error{Code: "offline", Cause: errors.Join(errors.New("incomplete answer"), err)}
	}
	if a.StatusCode/100 != 2 {
		e := &Error{}
		if decode(b, e) != nil || e.Code == "" {
			// Not from HídVédő, for example from a proxy in front of it.
			e = &Error{Code: "offline", Cause: fmt.Errorf("the address answers with %q", a.Status)}
		}
		e.Status = a.StatusCode
		return nil, e
	}
	return b, nil
}

// Do sends a request. in and out may be nil.
func (c *Client) Do(ctx context.Context, method, path string, in, out any) error {
	b, err := c.send(ctx, method, path, "application/json", in)
	if err != nil || out == nil {
		return err
	}
	if err := decode(b, out); err != nil {
		return &Error{Code: "offline", Cause: errors.New("this isn't an answer of HídVédő")}
	}
	return nil
}

// Text gets something that isn't JSON.
func (c *Client) Text(ctx context.Context, path string) (string, error) {
	b, err := c.send(ctx, http.MethodGet, path, "text/plain", nil)
	return Clean(string(b)), err
}

// decode reads JSON. Texts lose everything that could control a terminal: names come
// from other people.
func decode(b []byte, out any) error {
	var v any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		return err
	}
	b, err := json.Marshal(cleanAll(v))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

func cleanAll(v any) any {
	switch v := v.(type) {
	case string:
		return Clean(v)
	case []any:
		for i := range v {
			v[i] = cleanAll(v[i])
		}
	case map[string]any:
		for k := range v {
			v[k] = cleanAll(v[k])
		}
	}
	return v
}

// Clean removes control characters except the end of a line, and characters that
// turn the direction of writing around.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r != '\n' && (unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) || r == '\u2028' || r == '\u2029') {
			return -1
		}
		return r
	}, s)
}

// All gets every page of a list.
func All[T any](ctx context.Context, c *Client, path string) ([]T, error) {
	out, cursor := []T{}, ""
	for {
		var p struct {
			Items []T     `json:"items"`
			Next  *string `json:"next_cursor"`
		}
		if err := c.Do(ctx, http.MethodGet, path+"?limit=200&cursor="+url.QueryEscape(cursor), nil, &p); err != nil {
			return nil, err
		}
		out = append(out, p.Items...)
		if p.Next == nil || *p.Next == "" || *p.Next == cursor {
			return out, nil
		}
		cursor = *p.Next
	}
}

// Get is Do for reading one thing.
func Get[T any](ctx context.Context, c *Client, path string) (out T, err error) {
	err = c.Do(ctx, http.MethodGet, path, nil, &out)
	return out, err
}
