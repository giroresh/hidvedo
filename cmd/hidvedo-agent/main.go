// SPDX-License-Identifier: MPL-2.0

// hidvedo-agent is the only part of HídVédő with root rights.
//
//	hidvedo-agent                 serve on the socket handed over by systemd
//	hidvedo-agent show [-json]    show the interfaces in the terminal
//	hidvedo-agent join ADDRESS    join HídVédő on another computer; asks for the code from the page
//	hidvedo-agent link            keep the connection to it; needs no root, see hidvedo-agent-link.service
//	hidvedo-agent guests          set the saved firewall rules of guests, at the start of the computer
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"hidvedo/internal/agent"
	"hidvedo/internal/sdnotify"
	"hidvedo/internal/wgconf"
	"hidvedo/internal/wgstate"
)

func main() {
	if err := start(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "hidvedo-agent:", err)
		os.Exit(1)
	}
}

func start(args []string) error {
	if len(args) > 0 && (args[0] == "join" || args[0] == "link") {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if args[0] == "join" {
			return join(ctx, args[1:], os.Stdin, os.Stdout)
		}
		return link(ctx, args[1:])
	}
	return run(args, os.Stdout)
}

func run(args []string, out io.Writer) error {
	show := len(args) > 0 && args[0] == "show"
	guests := len(args) > 0 && args[0] == "guests"
	if show || guests {
		args = args[1:]
	}
	fs := flag.NewFlagSet("hidvedo-agent", flag.ContinueOnError)
	names := fs.String("interfaces", os.Getenv("HIDVEDO_AGENT_INTERFACES"), "interfaces to read, for example wg0,wg1")
	dir := fs.String("dir", "/etc/wireguard", "folder of the WireGuard files")
	asJSON := false
	if show {
		fs.BoolVar(&asJSON, "json", false, "print everything as JSON")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unknown argument %q", fs.Arg(0))
	}
	a, err := agent.New(*names, *dir)
	if err != nil {
		return err
	}
	if os.Getenv("HIDVEDO_AGENT_ALLOW_CREATE") == "yes" {
		if err := a.AllowCreate(os.Getenv("HIDVEDO_AGENT_CREATE"), os.Getenv("HIDVEDO_AGENT_STATE_DIR")); err != nil {
			return err
		}
	}
	if err := a.Check(); err != nil && !guests { // the saved rules name their interfaces themselves
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if show {
		return showAll(ctx, a, out, asJSON)
	}
	if err := permissions(a, os.Getenv); err != nil {
		return err
	}
	defer func() {
		if err := a.StopSearch(); err != nil {
			slog.Error("detailed messages of WireGuard can't be switched off", "error", err)
		}
	}()
	if guests {
		return a.ApplyGuests(ctx)
	}
	l, err := systemdListener()
	if err != nil {
		return err
	}
	return serve(ctx, a, l)
}

// permissions reads what the admin of the host allows.
func permissions(a *agent.Agent, env func(string) string) error {
	change, guests := env("HIDVEDO_AGENT_ALLOW_CHANGE") == "yes", env("HIDVEDO_AGENT_ALLOW_GUESTS") == "yes"
	iface := env("HIDVEDO_AGENT_ALLOW_INTERFACE") == "yes"
	if env("HIDVEDO_AGENT_ALLOW_KEY_COPY") == "yes" {
		a.AllowKeyCopy()
	}
	if env("HIDVEDO_AGENT_ALLOW_LOGS") == "yes" {
		a.AllowLogs()
	}
	debug := env("HIDVEDO_AGENT_ALLOW_DEBUG") == "yes"
	if !change && !guests && !iface && !debug && env("HIDVEDO_AGENT_ALLOW_CREATE") != "yes" {
		return nil
	}
	state := env("HIDVEDO_AGENT_STATE_DIR")
	if state == "" {
		return errors.New("HIDVEDO_AGENT_STATE_DIR is missing: earlier versions of the files and the rules for guests are kept there")
	}
	if err := os.MkdirAll(state, 0o700); err != nil {
		return err
	}
	if err := a.Limit(env("HIDVEDO_AGENT_RANGE"), env("HIDVEDO_AGENT_PROTECTED"), env("HIDVEDO_AGENT_NETWORKS")); err != nil {
		return err
	}
	if debug {
		if err := a.AllowDebug(state); err != nil {
			return err
		}
	}
	if change {
		a.AllowChange(state)
	}
	if iface {
		a.AllowInterface(state)
	}
	if guests {
		a.AllowGuests(state)
	}
	return nil
}

func serve(ctx context.Context, a *agent.Agent, l net.Listener) error {
	srv := &http.Server{Handler: a.Handler(), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	failed := make(chan error, 1)
	go func() { failed <- srv.Serve(l) }()
	slog.Info("ready", "interfaces", a.Names(), "may_change", a.MayChange())
	sdnotify.Send("READY=1")
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	sdnotify.Send("STOPPING=1")
	end, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return srv.Shutdown(end)
}

// systemdListener takes over the socket. The agent never opens one itself, so
// it can't be started with a wrong and too open one by mistake.
func systemdListener() (net.Listener, error) {
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" {
		return nil, errors.New(`no socket from systemd. To look at your interfaces, use "hidvedo-agent show"`)
	}
	syscall.CloseOnExec(3)
	return localListener(os.NewFile(3, "systemd"))
}

func localListener(f *os.File) (net.Listener, error) {
	defer f.Close()
	l, err := net.FileListener(f)
	if err != nil {
		return nil, err
	}
	if l.Addr().Network() != "unix" {
		l.Close()
		return nil, errors.New("the socket must be a local one, not a network port")
	}
	return l, nil
}

func showAll(ctx context.Context, a *agent.Agent, out io.Writer, asJSON bool) error {
	var list []*agent.Report
	for _, n := range a.Names() {
		r, _ := a.Report(ctx, n)
		list = append(list, r)
	}
	if asJSON {
		e := json.NewEncoder(out)
		e.SetIndent("", "  ")
		return e.Encode(list)
	}
	for i, r := range list {
		if i > 0 {
			fmt.Fprintln(out)
		}
		printReport(out, r, time.Now())
	}
	return nil
}

func printReport(out io.Writer, r *agent.Report, now time.Time) {
	state := "down or unknown"
	if r.Running != nil {
		state = fmt.Sprintf("running, port %d", r.Running.ListenPort)
	}
	fmt.Fprintf(out, "%s: %s\n", r.Name, state)

	running := map[string]wgstate.Peer{}
	if r.Running != nil {
		for _, p := range r.Running.Peers {
			running[p.PublicKey] = p
		}
	}
	w := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "\n  NAME\tADDRESSES\tLAST HEARD\tKEY")
	row := func(name, key string, ips []string) {
		if name == "" {
			name = "(no name)"
		}
		heard := "not running"
		if r.Running == nil {
			heard = "unknown"
		}
		if q, ok := running[key]; ok {
			heard = ago(q.LastHandshake, now)
		}
		short := key
		if len(short) > 8 {
			short = short[:8] + "…"
		}
		fmt.Fprintf(w, "  %s\t%s\t%s\t%s\n", clean(name), strings.Join(ips, ", "), heard, short)
	}
	inFile := map[string]bool{}
	if r.File != nil {
		for _, p := range r.File.Peers {
			inFile[p.PublicKey] = true
			row(p.Name, p.PublicKey, p.AllowedIPs)
		}
	}
	if r.Running != nil {
		for _, p := range r.Running.Peers {
			if !inFile[p.PublicKey] {
				row("(not in the file)", p.PublicKey, p.AllowedIPs)
			}
		}
	}
	w.Flush()

	notes := append([]wgconf.Notice{}, r.Notices...)
	if r.File != nil {
		notes = append(notes, r.File.Notices...)
	}
	printNotes(out, "Good to know", notes)
	printNotes(out, "Differences between file and running state", r.Differences)
}

func printNotes(out io.Writer, title string, notes []wgconf.Notice) {
	if len(notes) == 0 {
		return
	}
	fmt.Fprintf(out, "\n  %s:\n", title)
	for _, n := range notes {
		fmt.Fprintf(out, "  - %s\n", clean(agent.Text(n)))
	}
}

func ago(t *time.Time, now time.Time) string {
	if t == nil {
		return "never"
	}
	switch d := now.Sub(*t); {
	case d < 2*time.Minute:
		return "just now"
	case d < 2*time.Hour:
		return fmt.Sprintf("%d minutes ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d hours ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%d days ago", int(d.Hours()/24))
	}
}

// clean removes control characters, so that a comment can't change the terminal.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r >= 127 && r < 160 {
			return -1
		}
		return r
	}, s)
}
