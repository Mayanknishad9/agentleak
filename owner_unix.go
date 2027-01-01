//go:build unix

package main

import (
	"io/fs"
	"os"
	"syscall"
)

// chownFile is os.Chown, and a variable so a test can make it fail.
var chownFile = os.Chown

// keepOwner gives path the owner and group of the file it replaces. Without it
// a redaction run with sudo leaves root's file where the agent that owns the
// log can no longer write.
func keepOwner(path string, info fs.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	return chownFile(path, int(st.Uid), int(st.Gid))
}
