//go:build darwin

package client

import "golang.org/x/sys/unix"

// isTerminal reports whether fd is a terminal (TIOCGETA succeeds only on one).
func isTerminal(fd int) bool {
	_, err := unix.IoctlGetTermios(fd, unix.TIOCGETA)
	return err == nil
}
