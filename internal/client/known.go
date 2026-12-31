// SPDX-License-Identifier: MPL-2.0

package client

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// Known is what the program remembers between two starts. No password, no token.
type Known struct {
	Last         string            `json:"last_address"`
	Certificates map[string]string `json:"certificates"` // server: fingerprint that a person compared
}

// LoadKnown reads the file. Without one, everything is empty.
func LoadKnown(file string) (k Known, err error) {
	b, err := os.ReadFile(file)
	if err == nil {
		err = json.Unmarshal(b, &k)
	} else if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	if k.Certificates == nil {
		k.Certificates = map[string]string{}
	}
	return k, err
}

// Save writes the file. Others can't change it: that would make a wrong server look known.
func (k Known) Save(file string) error {
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(k, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(file), ".servers-*") // mode 600
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	if err := errors.Join(err, f.Close()); err != nil {
		os.Remove(f.Name())
		return err
	}
	return os.Rename(f.Name(), file)
}
