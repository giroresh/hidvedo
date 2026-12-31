// SPDX-License-Identifier: MPL-2.0

// Package agentapi is how the server talks to an agent, through a local socket or
// through the connection of an agent that called.
package agentapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"hidvedo/internal/agent"
	"hidvedo/internal/wgconf"
)

// ErrOffline means that the agent doesn't answer.
var ErrOffline = errors.New("the agent doesn't answer")

// Refused is a change that the agent didn't do. Everything is as before.
type Refused struct{ wgconf.Notice }

func (r Refused) Error() string { return "the agent refused: " + r.Code }

// Client talks to one agent.
type Client struct{ http http.Client }

// New uses the socket at this path. It may appear later.
func New(socket string) *Client {
	return Over(&http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			return d.DialContext(ctx, "unix", socket)
		},
		MaxIdleConns: 2, IdleConnTimeout: 30 * time.Second,
	})
}

// Over uses another way to the agent.
func Over(t http.RoundTripper) *Client {
	return &Client{http.Client{Timeout: 40 * time.Second, Transport: t,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (c *Client) call(ctx context.Context, method, path string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://agent/v1/"+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrOffline, err)
	}
	defer resp.Body.Close()
	d := json.NewDecoder(io.LimitReader(resp.Body, 32<<20))
	if resp.StatusCode != http.StatusOK {
		var n wgconf.Notice
		if d.Decode(&n) != nil || n.Code == "" {
			return fmt.Errorf("%w: status %d", ErrOffline, resp.StatusCode)
		}
		return Refused{n}
	}
	if err := d.Decode(out); err != nil {
		return fmt.Errorf("%w: %v", ErrOffline, err)
	}
	return nil
}

// State reads all interfaces.
func (c *Client) State(ctx context.Context) (*agent.State, error) {
	var s agent.State
	if err := c.call(ctx, http.MethodGet, "interfaces", nil, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// Change adds, removes, pauses or resumes peers.
func (c *Client) Change(ctx context.Context, name string, x agent.Change) error {
	return c.call(ctx, http.MethodPost, "interfaces/"+url.PathEscape(name)+"/changes", x, &struct{}{})
}

// ChangeInterface changes port, addresses or key. It returns the public key.
func (c *Client) ChangeInterface(ctx context.Context, name string, x agent.InterfaceChange) (string, error) {
	var out struct {
		PublicKey string `json:"public_key"`
	}
	err := c.call(ctx, http.MethodPost, "interfaces/"+url.PathEscape(name)+"/settings", x, &out)
	return out.PublicKey, err
}

// CreateInterface makes a new interface and returns its public key.
func (c *Client) CreateInterface(ctx context.Context, name string, x agent.NewInterface) (string, error) {
	var out struct {
		PublicKey string `json:"public_key"`
	}
	err := c.call(ctx, http.MethodPost, "interfaces/"+url.PathEscape(name), x, &out)
	return out.PublicKey, err
}

// PrivateKey asks for the key of an interface, to store a copy.
func (c *Client) PrivateKey(ctx context.Context, name string) (string, error) {
	var out struct {
		PrivateKey string `json:"private_key"`
	}
	err := c.call(ctx, http.MethodPost, "interfaces/"+url.PathEscape(name)+"/private-key", nil, &out)
	return out.PrivateKey, err
}

// StartSearch switches on detailed messages of WireGuard for a short time.
func (c *Client) StartSearch(ctx context.Context, name string, d time.Duration) (s agent.SearchState, err error) {
	err = c.call(ctx, http.MethodPost, "interfaces/"+url.PathEscape(name)+"/search", map[string]int{"seconds": int(d.Seconds())}, &s)
	return s, err
}

// StopSearch switches them off again.
func (c *Client) StopSearch(ctx context.Context, name string) error {
	return c.call(ctx, http.MethodDelete, "interfaces/"+url.PathEscape(name)+"/search", nil, &struct{}{})
}

// Messages reads what WireGuard reported about an interface.
func (c *Client) Messages(ctx context.Context, name string, since time.Time) (s agent.SearchState, err error) {
	err = c.call(ctx, http.MethodGet, "interfaces/"+url.PathEscape(name)+"/search?since="+strconv.FormatInt(since.Unix(), 10), nil, &s)
	return s, err
}

// Guests says what the guests of an interface may reach. It replaces all of them.
func (c *Client) Guests(ctx context.Context, name string, list []agent.Guest) error {
	return c.call(ctx, http.MethodPut, "interfaces/"+url.PathEscape(name)+"/guests", map[string]any{"guests": list}, &struct{}{})
}
