// SPDX-License-Identifier: MPL-2.0

//go:build unix

package agentlink

import (
	"os"
	"syscall"
)

// giveTo makes the owner of the folder the owner of the file: root joins, but
// another user keeps the connection.
func giveTo(f *os.File, dir os.FileInfo) error {
	if s, ok := dir.Sys().(*syscall.Stat_t); ok && os.Geteuid() == 0 {
		return f.Chown(int(s.Uid), int(s.Gid))
	}
	return nil
}
