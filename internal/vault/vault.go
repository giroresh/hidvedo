// SPDX-License-Identifier: MPL-2.0

// Package vault stores secrets in OpenBao or HashiCorp Vault: one dedicated path
// in a KV store, version 2, with an AppRole login. It needs nothing else there.
package vault

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Config says where the secrets are and how to log in.
type Config struct {
	Address  string `json:"address"`
	Path     string `json:"path"` // for example secret/hidvedo: KV store and path in it
	RoleID   string `json:"role_id"`
	SecretID string `json:"secret_id"`
	CAFile   string `json:"ca_file,omitempty"` // own certificate authority, only read
}

// Errors that people can do something about. Their text is a fixed code.
var (
	ErrUnreachable = errors.New("store_unreachable")
	ErrSealed      = errors.New("store_sealed")
	ErrLogin       = errors.New("store_login_failed")
	ErrForbidden   = errors.New("store_no_permission")
	ErrNotFound    = errors.New("store_entry_missing")
	ErrAddress     = errors.New("store_address_invalid")
	ErrPath        = errors.New("store_path_invalid")
	ErrCA          = errors.New("store_ca_unreadable")
	ErrUnexpected  = errors.New("store_answer_unexpected")
)

// Client talks to the secret management tool.
type Client struct {
	c           Config
	mount, path string
	http        *http.Client

	lock  sync.Mutex
	token string
	until time.Time

	down atomic.Int64 // until then it isn't asked again
}

const (
	slow  = 2 * time.Second  // a failure that took longer
	pause = 15 * time.Second // is not repeated for so long
)

var pathPart = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// errOther: the address belongs to another program.
var errOther = fmt.Errorf("%w: another program", ErrUnexpected)

// New checks the settings. It doesn't connect yet.
func New(c Config) (*Client, error) {
	u, err := url.Parse(c.Address)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
		return nil, ErrAddress
	}
	// All keys go this way. Without encryption only on the same computer.
	ip, err := netip.ParseAddr(u.Hostname())
	local := u.Hostname() == "localhost" || err == nil && ip.IsLoopback()
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return nil, ErrAddress
	}
	parts := strings.Split(strings.Trim(c.Path, "/"), "/")
	// The first part is the KV store. Its whole content would be too much.
	if len(parts) < 2 || slices.ContainsFunc(parts, func(p string) bool { return !pathPart.MatchString(p) || p == "." || p == ".." }) {
		return nil, ErrPath
	}
	t := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, IdleConnTimeout: time.Minute}
	if c.CAFile != "" {
		b, err := os.ReadFile(c.CAFile)
		pool := x509.NewCertPool()
		if err != nil || !pool.AppendCertsFromPEM(b) {
			return nil, ErrCA
		}
		t.TLSClientConfig.RootCAs = pool
	}
	c.Address = u.Scheme + "://" + u.Host
	return &Client{c: c, mount: parts[0], path: strings.Join(parts[1:], "/"), http: &http.Client{Timeout: 10 * time.Second, Transport: t,
		// A redirect could send our token to another computer.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// Close ends unused connections.
func (v *Client) Close() { v.http.CloseIdleConnections() }

func (v *Client) call(ctx context.Context, method, path, token string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, v.c.Address+"/v1/"+path, body)
	if err != nil {
		return err
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	req.Header.Set("X-Vault-Request", "true")
	began := time.Now()
	if began.UnixMicro() < v.down.Load() {
		return fmt.Errorf("%w: it didn't answer just now", ErrUnreachable)
	}
	resp, err := v.http.Do(req)
	if err != nil {
		// It hangs. Trying it for each of many devices would take minutes.
		if !errors.Is(ctx.Err(), context.Canceled) && time.Since(began) > slow {
			v.down.Store(time.Now().Add(pause).UnixMicro())
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return ErrUnreachable
	}
	// OpenBao and Vault explain a refusal in JSON, and a deleted secret has data.
	// Anything else is another program, for example a login page at a wrong address.
	var refused struct {
		Errors *[]string        `json:"errors"`
		Data   *json.RawMessage `json:"data"`
	}
	if c := resp.StatusCode; c >= 400 && c < 500 && (json.Unmarshal(b, &refused) != nil || refused.Errors == nil && refused.Data == nil) {
		return errOther
	}
	switch resp.StatusCode {
	case http.StatusOK:
		if out != nil && json.Unmarshal(b, out) != nil {
			return ErrUnexpected
		}
		return nil
	case http.StatusNoContent:
		return nil
	case http.StatusForbidden:
		return ErrForbidden
	case http.StatusNotFound:
		return ErrNotFound
	case http.StatusServiceUnavailable:
		return ErrSealed
	}
	// Never the text of the answer: we don't know what is in it.
	return fmt.Errorf("%w: %d", ErrUnexpected, resp.StatusCode)
}

func (v *Client) login(ctx context.Context) (string, error) {
	v.lock.Lock()
	defer v.lock.Unlock()
	if v.token != "" && time.Now().Before(v.until) {
		return v.token, nil
	}
	var a struct {
		Auth struct {
			Token string `json:"client_token"`
			Lease int    `json:"lease_duration"`
		} `json:"auth"`
	}
	err := v.call(ctx, http.MethodPost, "auth/approle/login", "", map[string]string{"role_id": v.c.RoleID, "secret_id": v.c.SecretID}, &a)
	switch {
	case errors.Is(err, errOther): // it says nothing about the login
		return "", err
	case errors.Is(err, ErrUnexpected), errors.Is(err, ErrForbidden), errors.Is(err, ErrNotFound), err == nil && a.Auth.Token == "":
		return "", ErrLogin // a wrong role gives 400
	case err != nil:
		return "", err
	}
	// Renew early. 0 means that it never ends.
	life := time.Duration(a.Auth.Lease) * time.Second * 2 / 3
	if a.Auth.Lease == 0 {
		life = time.Hour
	}
	v.token, v.until = a.Auth.Token, time.Now().Add(life)
	return v.token, nil
}

func (v *Client) do(ctx context.Context, method, path string, in, out any) error {
	t, err := v.login(ctx)
	if err != nil {
		return err
	}
	if err = v.call(ctx, method, path, t, in, out); !errors.Is(err, ErrForbidden) {
		return err
	}
	// Maybe the login was withdrawn or has expired. Try once with a new one.
	v.lock.Lock()
	if v.token == t {
		v.token = ""
	}
	v.lock.Unlock()
	if t, err = v.login(ctx); err != nil {
		return err
	}
	return v.call(ctx, method, path, t, in, out)
}

func (v *Client) full(kind, path string) (string, error) {
	for p := range strings.SplitSeq(path, "/") {
		if !pathPart.MatchString(p) || p == "." || p == ".." {
			return "", ErrPath
		}
	}
	return v.mount + "/" + kind + "/" + v.path + "/" + path, nil
}

// Show returns the path as people type it.
func (v *Client) Show(path string) string { return v.mount + "/" + v.path + "/" + path }

// Put stores a new version.
func (v *Client) Put(ctx context.Context, path string, data map[string]string) error {
	p, err := v.full("data", path)
	if err != nil {
		return err
	}
	return v.do(ctx, http.MethodPost, p, map[string]any{"data": data}, nil)
}

// Get returns the newest version.
func (v *Client) Get(ctx context.Context, path string) (map[string]string, error) {
	p, err := v.full("data", path)
	if err != nil {
		return nil, err
	}
	var a struct {
		Data struct {
			Data map[string]string `json:"data"`
		} `json:"data"`
	}
	if err := v.do(ctx, http.MethodGet, p, nil, &a); err != nil {
		return nil, err
	}
	if a.Data.Data == nil {
		return nil, ErrNotFound
	}
	return a.Data.Data, nil
}

// Delete removes an entry with all its old versions. It may already be gone.
func (v *Client) Delete(ctx context.Context, path string) error {
	p, err := v.full("metadata", path)
	if err != nil {
		return err
	}
	if err := v.do(ctx, http.MethodDelete, p, nil, nil); !errors.Is(err, ErrNotFound) {
		return err
	}
	return nil
}

// transit is the path for one of the operations with the key. For these, Path in
// the settings is the Transit engine and the name of the key: transit/hidvedo.
func (v *Client) transit(ctx context.Context, op string, in map[string]string) (string, error) {
	var a struct {
		Data struct {
			Ciphertext string `json:"ciphertext"`
			Plaintext  string `json:"plaintext"`
		} `json:"data"`
	}
	if strings.Contains(v.path, "/") {
		return "", ErrPath
	}
	if err := v.do(ctx, http.MethodPost, v.mount+"/"+op+"/"+v.path, in, &a); err != nil {
		return "", err
	}
	if a.Data.Ciphertext+a.Data.Plaintext == "" {
		return "", ErrUnexpected
	}
	return a.Data.Ciphertext + a.Data.Plaintext, nil
}

// Encrypt lets the secret management tool encrypt something small. It can only be decrypted
// with the same purpose.
func (v *Client) Encrypt(ctx context.Context, plain, purpose []byte) (string, error) {
	return v.transit(ctx, "encrypt", map[string]string{"plaintext": base64.StdEncoding.EncodeToString(plain), "associated_data": base64.StdEncoding.EncodeToString(purpose)})
}

// Decrypt is the reverse of Encrypt.
func (v *Client) Decrypt(ctx context.Context, text string, purpose []byte) ([]byte, error) {
	p, err := v.transit(ctx, "decrypt", map[string]string{"ciphertext": text, "associated_data": base64.StdEncoding.EncodeToString(purpose)})
	if err != nil {
		return nil, err
	}
	b, err := base64.StdEncoding.DecodeString(p)
	if err != nil {
		return nil, ErrUnexpected
	}
	return b, nil
}

// KeyRights warns if the login could do more than encrypt and decrypt.
func (v *Client) KeyRights(ctx context.Context) []string {
	return v.rights(ctx, v.mount+"/keys/"+v.path, v.mount+"/export/encryption-key/"+v.path, v.mount+"/encrypt/"+rand.Text(),
		"sys/policies/acl/"+rand.Text(), "auth/approle/role/"+rand.Text())
}

// Ping says whether the login still works.
func (v *Client) Ping(ctx context.Context) error {
	return v.do(ctx, http.MethodGet, "auth/token/lookup-self", nil, nil)
}

// Check writes a test entry, reads it and deletes it. The warnings are codes.
func (v *Client) Check(ctx context.Context) (warnings []string, err error) {
	path, want := "connection-test-"+rand.Text(), rand.Text()
	if err := v.Put(ctx, path, map[string]string{"test": want}); err != nil {
		return nil, err
	}
	got, err := v.Get(ctx, path)
	if err == nil && got["test"] != want {
		err = ErrUnexpected
	}
	if err := errors.Join(err, v.Delete(ctx, path)); err != nil {
		return nil, err
	}
	if _, err := v.Get(ctx, path); !errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("%w: the test entry is still there", ErrUnexpected)
	}
	return v.rights(ctx, v.mount+"/data/"+rand.Text(), "sys/policies/acl/"+rand.Text(), "auth/approle/role/"+rand.Text()), nil
}

// rights asks what else this login could do. We never try it.
func (v *Client) rights(ctx context.Context, others ...string) []string {
	var a struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := v.do(ctx, http.MethodPost, "sys/capabilities-self", map[string]any{"paths": others}, &a); err != nil || len(a.Data) == 0 {
		return []string{"store_rights_unknown"}
	}
	for _, o := range others {
		var can []string
		if json.Unmarshal(a.Data[o], &can) == nil && slices.ContainsFunc(can, func(c string) bool { return c != "deny" }) {
			return []string{"store_too_many_rights"}
		}
	}
	return nil
}
