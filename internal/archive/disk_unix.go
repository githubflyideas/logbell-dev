//go:build !windows

package archive

import "syscall"

// diskFree returns the space available to an ordinary user and the total space (bytes) of the disk holding a directory. Standard library only, no added dependency.
func diskFree(dir string) (free, total uint64, err error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(dir, &s); err != nil {
		return 0, 0, err
	}
	return uint64(s.Bavail) * uint64(s.Bsize), uint64(s.Blocks) * uint64(s.Bsize), nil
}
