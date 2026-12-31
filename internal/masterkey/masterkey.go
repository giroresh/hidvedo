// SPDX-License-Identifier: MPL-2.0

// Package masterkey protects the tenant key, which opens everything encrypted in
// the database. The master key is either a file on this server or a key in the
// secret management tool (Transit). That one never leaves the secret management tool: it only
// encrypts and decrypts for us.
package masterkey

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"hidvedo/internal/crypt"
	"hidvedo/internal/ids"
	"hidvedo/internal/vault"
)

// The tenant key in the database looks like "transit:<number>:<text of the
// secret management tool>", or is base64 if the master key is a file. The number names the
// file with the login. So a change in the database switches everything at once.
const prefix = "transit:"

var number = regexp.MustCompile(`^[0-9a-f-]{36}$`)

// InManager says whether the master key is in the secret management tool.
func InManager(wrapped string) bool { return strings.HasPrefix(wrapped, prefix) }

func parts(wrapped string) (id, text string, err error) {
	id, text, ok := strings.Cut(strings.TrimPrefix(wrapped, prefix), ":")
	if !InManager(wrapped) || !ok || !number.MatchString(id) {
		return "", "", errors.New("the encrypted key in the database is damaged")
	}
	return id, text, nil
}

func loginFile(dir, id string) string { return filepath.Join(dir, "transit-"+id+".json") }

// Login reads how to log in to the secret management tool.
func Login(dir, wrapped string) (c vault.Config, err error) {
	id, _, err := parts(wrapped)
	if err != nil {
		return c, err
	}
	b, err := os.ReadFile(loginFile(dir, id))
	if errors.Is(err, os.ErrNotExist) {
		return c, fmt.Errorf("%s is missing. It has the login for the master key in the secret management tool. Put it back from your backup", loginFile(dir, id))
	}
	if err != nil {
		return c, err
	}
	if json.Unmarshal(b, &c) != nil {
		return c, fmt.Errorf("%s is damaged", loginFile(dir, id)) // never the content
	}
	return c, nil
}

// Open returns the tenant key.
func Open(ctx context.Context, dir, tenant, wrapped string) (k crypt.Key, err error) {
	if !InManager(wrapped) {
		master, err := crypt.LoadMaster(dir)
		if errors.Is(err, os.ErrNotExist) {
			return k, fmt.Errorf("the master key is missing in %s. Put it back from your backup; a new one can't open the stored secrets", dir)
		}
		if err != nil {
			return k, err
		}
		box, err := base64.StdEncoding.DecodeString(wrapped)
		if err != nil {
			return k, err
		}
		if k, err = crypt.UnwrapKey(master, tenant, box); err != nil {
			return k, fmt.Errorf("the master key in %s doesn't belong to this database", dir)
		}
		return k, nil
	}
	c, err := Login(dir, wrapped)
	if err != nil {
		return k, err
	}
	v, err := vault.New(c)
	if err != nil {
		return k, err
	}
	defer v.Close()
	_, text, _ := parts(wrapped)
	return decrypt(ctx, v, tenant, text)
}

func decrypt(ctx context.Context, v *vault.Client, tenant, text string) (k crypt.Key, err error) {
	b, err := v.Decrypt(ctx, text, []byte(tenant))
	if err != nil {
		return k, fmt.Errorf("the master key in the secret management tool can't be used: %w", err)
	}
	defer clear(b)
	if len(b) != len(k) {
		return k, crypt.ErrOpen
	}
	copy(k[:], b)
	return k, nil
}

// ToFile encrypts the tenant key with the file, and makes the file if there is none.
func ToFile(dir, tenant string, k crypt.Key) (wrapped string, isNew bool, err error) {
	master, err := crypt.LoadMaster(dir)
	if errors.Is(err, os.ErrNotExist) {
		master, err = crypt.CreateMaster(dir)
		isNew = true
	}
	if err != nil {
		return "", false, err
	}
	return base64.StdEncoding.EncodeToString(crypt.WrapKey(master, k, tenant)), isNew, nil
}

// ToManager lets the secret management tool encrypt the tenant key. It checks that this can be
// undone. With save, the login is written into its own file.
func ToManager(ctx context.Context, dir, tenant string, k crypt.Key, c vault.Config, save bool) (wrapped string, warnings []string, err error) {
	v, err := vault.New(c)
	if err != nil {
		return "", nil, err
	}
	defer v.Close()
	text, err := v.Encrypt(ctx, k[:], []byte(tenant))
	if err != nil {
		return "", nil, err
	}
	if back, err := decrypt(ctx, v, tenant, text); err != nil {
		return "", nil, err
	} else if back != k {
		return "", nil, vault.ErrUnexpected
	}
	warnings = v.KeyRights(ctx)
	id := ids.New()
	if save {
		b, err := json.Marshal(c)
		if err != nil {
			return "", nil, err
		}
		if err := write(loginFile(dir, id), b); err != nil {
			return "", nil, err
		}
	}
	return prefix + id + ":" + text, warnings, nil
}

func write(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	return errors.Join(err, f.Sync(), f.Close())
}

// Tidy deletes what the current choice doesn't need any more: old logins, and the
// master key file if the secret management tool has the key.
func Tidy(dir, wrapped string) {
	keep := ""
	if InManager(wrapped) {
		id, _, err := parts(wrapped)
		if err != nil {
			return
		}
		keep = loginFile(dir, id)
	}
	old, _ := filepath.Glob(filepath.Join(dir, "transit-*.json"))
	if keep != "" {
		old = append(old, filepath.Join(dir, "master.key"))
	}
	for _, f := range old {
		if f == keep {
			continue
		}
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			slog.Error("an old key file can't be deleted, please delete it", "file", f, "error", err)
		}
	}
}
