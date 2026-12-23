//go:build !windows

package syslog

import (
	"os"
	"syscall"
)

type fileID struct {
	Dev   uint64 `json:"dev"`
	Inode uint64 `json:"inode"`
}

func fileIdentity(fi os.FileInfo) (fileID, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return fileID{}, false
	}
	return fileID{Dev: uint64(st.Dev), Inode: uint64(st.Ino)}, true
}
