// SPDX-License-Identifier: MPL-2.0

// Command hidvedo-tui is HídVédő in the terminal. It needs no rights on this
// computer and talks to the server like the web page does.
package main

import (
	"cmp"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	tea "charm.land/bubbletea/v2"

	"hidvedo/internal/client"
	"hidvedo/internal/tui"
	"hidvedo/web/locales"
)

const usage = `HídVédő in the terminal.

  hidvedo-tui [options] https://vpn.example.com

The address is remembered, so the next time "hidvedo-tui" is enough.

`

func main() {
	app, err := prepare(os.Args[1:], os.Getenv, os.Stderr)
	if err == nil {
		_, err = tea.NewProgram(app).Run()
	}
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "hidvedo-tui:", err)
		os.Exit(1)
	}
}

func prepare(args []string, env func(string) string, out io.Writer) (*tui.App, error) {
	fs := flag.NewFlagSet("hidvedo-tui", flag.ContinueOnError)
	fs.SetOutput(out)
	tokenFile := fs.String("token-file", env("HIDVEDO_TOKEN_FILE"), "file with an API token, instead of logging in (also HIDVEDO_TOKEN_FILE)")
	lang := fs.String("language", "", "en, de or hu; otherwise the one of your account")
	fs.Usage = func() { fmt.Fprint(out, usage); fs.PrintDefaults() }
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 1 {
		return nil, fmt.Errorf("unknown argument %q", fs.Arg(1))
	}
	if *lang != "" && locales.Names[*lang] == "" {
		return nil, fmt.Errorf("unknown language %q", *lang)
	}
	dir := env("XDG_CONFIG_HOME")
	if dir == "" {
		var err error
		if dir, err = os.UserConfigDir(); err != nil {
			return nil, err
		}
	}
	file := filepath.Join(dir, "hidvedo", "servers.json")
	known, err := client.LoadKnown(file)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	address := cmp.Or(fs.Arg(0), known.Last)
	if address == "" {
		fs.Usage()
		return nil, errors.New("the address of the server is missing")
	}
	c, err := client.New(address, "")
	if err != nil {
		return nil, err
	}
	c.Trust(known.Certificates[c.Host()])
	if *tokenFile != "" {
		token, err := readToken(*tokenFile)
		if err != nil {
			return nil, err
		}
		c.UseToken(token)
	}
	if known.Last != c.Address() {
		known.Last = c.Address()
		if err := known.Save(file); err != nil {
			return nil, err
		}
	}
	folder, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	return tui.New(tui.Options{Client: c, Language: *lang, Folder: folder,
		System: cmp.Or(env("LC_ALL"), env("LC_MESSAGES"), env("LANG")),
		Remember: func(fingerprint string) error {
			known.Certificates[c.Host()] = fingerprint
			return known.Save(file)
		}}), nil
}

// readToken wants a file that only its owner can read, as ssh does with keys.
func readToken(file string) (string, error) {
	i, err := os.Stat(file)
	if err != nil {
		return "", err
	}
	if runtime.GOOS != "windows" && i.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("others can read %s. Please run: chmod 600 %s", file, file)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	t := strings.TrimSpace(string(b))
	if !strings.HasPrefix(t, "hv_") || strings.ContainsAny(t, " \r\n\t") {
		return "", fmt.Errorf("%s doesn't contain an API token", file)
	}
	return t, nil
}
