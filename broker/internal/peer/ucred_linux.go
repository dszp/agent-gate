//go:build linux

package peer

import (
	"fmt"
	"net"
	"os"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/dszp/agent-gate/broker/internal/audit"
)

// FromConn returns the peer's kernel-attested UID and PID (SO_PEERCRED).
// cwdLabel is client-supplied and recorded as-is; opgate cannot read another
// UID's /proc/<pid>/cwd, so the cwd is never taken from /proc.
func FromConn(c *net.UnixConn, cwdLabel string) (audit.Caller, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return audit.Caller{}, err
	}
	var cred *unix.Ucred
	var serr error
	if err := rc.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return audit.Caller{}, err
	}
	if serr != nil {
		return audit.Caller{}, fmt.Errorf("SO_PEERCRED: %w", serr)
	}
	return audit.Caller{
		UID:     int(cred.Uid),
		PID:     int(cred.Pid),
		Cwd:     cwdLabel,
		Cmdline: readCmdline(int(cred.Pid)),
	}, nil
}

// VerifyServer checks that the process listening on c runs as expectedUID
// (SO_PEERCRED). The client calls it before sending anything, so a request
// never reaches an impostor that bound the socket path.
func VerifyServer(c *net.UnixConn, expectedUID int) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var cred *unix.Ucred
	var serr error
	if err := rc.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if serr != nil {
		return fmt.Errorf("SO_PEERCRED: %v", serr)
	}
	if int(cred.Uid) != expectedUID {
		return fmt.Errorf("listener runs as uid %d, want uid %d", cred.Uid, expectedUID)
	}
	return nil
}

func readCmdline(pid int) string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil {
		return "?"
	}
	return truncateCmdline(cleanCmdline(b))
}
