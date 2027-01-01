// SPDX-License-Identifier: MPL-2.0

package agent

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"hidvedo/internal/wgconf"
	"hidvedo/internal/wgstate"
)

// NewInterface is everything that can be chosen for a new interface. There is no
// field for commands: the file is made here, from a fixed form.
type NewInterface struct {
	ListenPort int      `json:"listen_port"`
	Addresses  []string `json:"addresses"` // own addresses with the size of the range
}

// AllowCreate names the interfaces that may be created. dir is where the agent
// asks systemd to start one, see deploy/systemd/hidvedo-agent-start@.path.
func (a *Agent) AllowCreate(names, dir string) (err error) {
	if a.creatable, err = splitNames(names); err != nil {
		return err
	}
	a.creatable = slices.DeleteFunc(a.creatable, func(n string) bool { return slices.Contains(a.names, n) })
	a.startDir = filepath.Join(dir, "start")
	return nil
}

// Creatable are the interfaces that may be created and don't exist yet.
func (a *Agent) Creatable() []string {
	return slices.DeleteFunc(slices.Clone(a.creatable), a.fileThere)
}

func (a *Agent) fileThere(name string) bool {
	_, err := os.Lstat(filepath.Join(a.dir, name+".conf"))
	return !errors.Is(err, os.ErrNotExist)
}

// CreateInterface writes the file and waits until systemd has started it. The
// private key stays on this computer.
func (a *Agent) CreateInterface(ctx context.Context, name string, c NewInterface) (publicKey string, err error) {
	if !slices.Contains(a.creatable, name) {
		return "", refuse(http.StatusForbidden, "create_not_permitted")
	}
	a.lock.Lock()
	defer a.lock.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()

	if a.fileThere(name) {
		return "", refuse(http.StatusConflict, "interface_exists")
	}
	if _, err := a.state(ctx, name); err == nil {
		return "", refuse(http.StatusConflict, "interface_exists")
	} else if !errors.Is(err, wgstate.ErrDown) {
		return "", err
	}
	if c.ListenPort < 1 || c.ListenPort > 65535 {
		return "", refuse(http.StatusUnprocessableEntity, "port_invalid")
	}
	if len(c.Addresses) == 0 {
		return "", refuse(http.StatusUnprocessableEntity, "address_invalid", "address", "")
	}
	if err := a.checkAddresses(name, c.Addresses, wgconf.File{}, &wgstate.Interface{}); err != nil {
		return "", err
	}
	for _, s := range c.Addresses {
		// Otherwise the server could reach around the limit with an interface of its own.
		// A network that may be behind a device isn't meant for this.
		if r := netip.MustParsePrefix(s).Masked(); len(a.limits.Ranges) > 0 && !within(r, prefixes(a.limits.Ranges)) {
			return "", refuse(http.StatusForbidden, "range_outside_limits", "range", r.String())
		}
	}
	if !a.portFree(c.ListenPort) {
		return "", refuse(http.StatusConflict, "port_in_use")
	}

	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	publicKey = base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
	text := []byte("[Interface]\nAddress = " + strings.Join(c.Addresses, ", ") + "\nListenPort = " + strconv.Itoa(c.ListenPort) +
		"\nPrivateKey = " + base64.StdEncoding.EncodeToString(k.Bytes()) + "\n")
	defer clear(text)
	path, ask := filepath.Join(a.dir, name+".conf"), filepath.Join(a.startDir, name)
	if err := newFile(path, text); err != nil {
		return "", err
	}
	if err = os.MkdirAll(a.startDir, 0o700); err == nil {
		if err = os.WriteFile(ask, nil, 0o600); err == nil {
			err = a.waitFor(ctx, name, publicKey)
		}
	}
	if err != nil {
		os.Remove(ask)
		if _, now := a.state(ctx, name); errors.Is(now, wgstate.ErrDown) {
			err = errors.Join(err, os.Remove(path)) // nothing uses it
		}
		return "", errors.Join(refuse(http.StatusInternalServerError, "start_failed", "name", name), err)
	}
	slog.Info("interface created", "interface", name, "port", c.ListenPort, "addresses", c.Addresses, "public_key", publicKey)
	return publicKey, nil
}

func newFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		os.Remove(path)
	}
	return err
}

func (a *Agent) waitFor(ctx context.Context, name, key string) error {
	ctx, cancel := context.WithTimeout(ctx, a.startWait)
	defer cancel()
	for {
		now, err := a.state(ctx, name)
		if err == nil && now.PublicKey == key {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("the interface didn't start in time. Is hidvedo-agent-start@%s.path enabled?", name)
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// portFree tries the port. That also finds other WireGuard interfaces.
func portFree(port int) bool {
	c, err := net.ListenPacket("udp", ":"+strconv.Itoa(port))
	if err == nil {
		c.Close()
	}
	// Anything else, such as a low port we may not open ourselves, says nothing.
	return !errors.Is(err, syscall.EADDRINUSE)
}

func (a *Agent) create(w http.ResponseWriter, r *http.Request) {
	var c NewInterface
	d := json.NewDecoder(io.LimitReader(r.Body, 1<<16))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		reply(w, http.StatusBadRequest, wgconf.Notice{Code: "invalid_json"})
		return
	}
	key, err := a.CreateInterface(r.Context(), r.PathValue("name"), c)
	a.answer(w, r, "creating the interface", map[string]string{"public_key": key}, err)
}
