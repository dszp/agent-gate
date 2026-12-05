//go:build darwin

package peer

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// VerifyServer checks that the process listening on c runs as expectedUID.
// Darwin has no SO_PEERCRED; LOCAL_PEERCRED returns the credentials the peer
// held when it called listen or connect.
func VerifyServer(c *net.UnixConn, expectedUID int) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var cred *unix.Xucred
	var serr error
	if err := rc.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return err
	}
	if serr != nil {
		return fmt.Errorf("LOCAL_PEERCRED: %v", serr)
	}
	if int(cred.Uid) != expectedUID {
		return fmt.Errorf("listener runs as uid %d, want uid %d", cred.Uid, expectedUID)
	}
	return nil
}
