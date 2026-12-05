//go:build linux

package client

import "golang.org/x/sys/unix"

// isTerminal reports whether fd is a terminal (TCGETS succeeds only on one).
func isTerminal(fd int) bool {
	_, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	return err == nil
}
