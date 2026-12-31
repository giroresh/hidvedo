// SPDX-License-Identifier: MPL-2.0

// Package sdnotify tells systemd the state of a program.
package sdnotify

import (
	"log/slog"
	"net"
	"os"
)

// Send passes on a message such as "READY=1". Without systemd it does nothing.
func Send(msg string) {
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" {
		return
	}
	c, err := net.Dial("unixgram", path)
	if err != nil {
		slog.Warn("systemd can't be told the state", "error", err)
		return
	}
	defer c.Close()
	if _, err := c.Write([]byte(msg)); err != nil {
		slog.Warn("systemd can't be told the state", "error", err)
	}
}
