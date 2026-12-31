// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"hidvedo/internal/agentlink"
	"hidvedo/internal/sdnotify"
)

const (
	linkFolder  = "/var/lib/hidvedo-link"
	agentSocket = "/run/hidvedo-agent/agent.sock"
)

func linkFile(dir string) string { return filepath.Join(dir, "link.json") }

// join introduces this computer to HídVédő. The code is asked for and not given as
// an argument, because every user of the computer can see arguments.
func join(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	fs := flag.NewFlagSet("hidvedo-agent join", flag.ContinueOnError)
	dir := fs.String("dir", linkFolder, "folder for the own key")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: hidvedo-agent join vpn.example.com:8734")
	}
	if !agentlink.ValidAddress(fs.Arg(0)) {
		return errors.New("the address must look like vpn.example.com:8734")
	}
	// Before the code is used up.
	if i, err := os.Stat(*dir); err != nil {
		return err
	} else if !i.IsDir() {
		return fmt.Errorf("%s isn't a folder", *dir)
	}
	probe, err := os.CreateTemp(*dir, ".link-*")
	if err != nil {
		return err
	}
	probe.Close()
	os.Remove(probe.Name())
	fmt.Fprint(out, "Code from the page: ")
	line, err := bufio.NewReader(io.LimitReader(in, 1<<10)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	m, name, err := agentlink.Join(ctx, fs.Arg(0), strings.TrimSpace(line))
	if err != nil {
		return err
	}
	if err := m.Save(linkFile(*dir)); err != nil {
		return err
	}
	fmt.Fprintf(out, "\nThis server joined as %q. Now start the connection:\n  systemctl enable hidvedo-agent-link.service\n  systemctl restart hidvedo-agent-link.service\n", clean(name))
	return nil
}

// link keeps the connection and passes the questions on to the agent. It runs as
// its own user, so that the agent with root rights needs no network.
func link(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("hidvedo-agent link", flag.ContinueOnError)
	dir := fs.String("dir", linkFolder, "folder of the own key")
	socket := fs.String("socket", agentSocket, "socket of the agent")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unknown argument %q", fs.Arg(0))
	}
	m, err := agentlink.Load(linkFile(*dir))
	if err != nil {
		return err
	}
	sdnotify.Send("READY=1")
	agentlink.Stay(ctx, m, agentlink.Proxy(*socket))
	sdnotify.Send("STOPPING=1")
	return nil
}
