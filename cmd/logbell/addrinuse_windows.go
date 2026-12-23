package main

import (
	"errors"
	"syscall"
)

// Windows reports a taken port with its own code WSAEADDRINUSE (10048), not syscall.EADDRINUSE.
func addrInUse(err error) bool {
	return errors.Is(err, syscall.Errno(10048)) || errors.Is(err, syscall.EADDRINUSE)
}
