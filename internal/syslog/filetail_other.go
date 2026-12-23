//go:build windows

package syslog

import "os"

type fileID struct {
	Dev   uint64 `json:"dev"`
	Inode uint64 `json:"inode"`
}

func fileIdentity(os.FileInfo) (fileID, bool) {
	return fileID{}, false
}
