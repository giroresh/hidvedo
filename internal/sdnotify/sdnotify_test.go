// SPDX-License-Identifier: MPL-2.0

package sdnotify

import (
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestSend(t *testing.T) {
	path := filepath.Join(t.TempDir(), "n")
	c, err := net.ListenPacket("unixgram", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	t.Setenv("NOTIFY_SOCKET", path)
	Send("READY=1")
	b := make([]byte, 20)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, _, err := c.ReadFrom(b); err != nil || string(b[:n]) != "READY=1" {
		t.Errorf("%q %v", b[:n], err)
	}
	// Neither a missing systemd nor a broken socket may stop the program.
	t.Setenv("NOTIFY_SOCKET", "")
	Send("x")
	t.Setenv("NOTIFY_SOCKET", path+"-missing")
	Send("x")
}
