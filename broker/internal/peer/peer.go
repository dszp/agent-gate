// Package peer identifies who connected to opgate's Unix socket and passes
// the client's open manifest file descriptor across it.
//
// Wire ordering (relied on by the daemon's connection handler): the client
// sends the descriptor message first (SendFD: one SCM_RIGHTS fd with a
// single "F" payload byte), then the JSON request line on the same
// connection. RecvFD reads exactly that one payload byte, so the request
// line stays unread in the connection for the caller.
//
// opgate's daemon always sends one leading message so it knows whether a
// descriptor is coming: SendFD ("F" plus the fd) or SendNoFD ("N"); it reads
// it with RecvFirst.
//
// RecvFD and RecvFirst never time out: it blocks until the peer sends. The caller must set
// a read deadline on the connection before calling it.
package peer

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/dszp/agent-gate/broker/internal/audit"
)

const maxCmdline = 512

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

func readCmdline(pid int) string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil {
		return "?"
	}
	return truncateCmdline(cleanCmdline(b))
}

func cleanCmdline(b []byte) string {
	s := strings.ReplaceAll(string(b), "\x00", " ")
	return strings.TrimRight(s, " ")
}

// truncateCmdline cuts s to at most maxCmdline bytes without splitting a
// UTF-8 sequence.
func truncateCmdline(s string) string {
	if len(s) <= maxCmdline {
		return s
	}
	n := maxCmdline
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// SendFD sends f's descriptor to the peer as a single SCM_RIGHTS message
// with a one-byte payload.
func SendFD(c *net.UnixConn, f *os.File) error {
	rc, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var werr error
	if err := rc.Control(func(fd uintptr) {
		_, _, werr = c.WriteMsgUnix([]byte("F"), unix.UnixRights(int(fd)), nil)
	}); err != nil {
		return err
	}
	return werr
}

// SendNoFD tells the peer that no descriptor follows: a single "N" byte. The
// daemon's framing needs one leading byte per connection either way.
func SendNoFD(c *net.UnixConn) error {
	_, err := c.Write([]byte("N"))
	return err
}

// RecvFD receives exactly one descriptor. Blocks until the peer sends; the
// caller must set a read deadline on c first.
//
// It accepts exactly one descriptor. Anything other than one fd is an
// error and every received fd is closed. The fd is close-on-exec.
func RecvFD(c *net.UnixConn) (*os.File, error) {
	f, err := recvFirst(c, false)
	return f, err
}

// RecvFirst reads the connection's leading message: either SendFD's (returns
// the descriptor) or SendNoFD's (returns nil, nil). Same blocking and
// one-fd rules as RecvFD; the caller must set a read deadline first.
func RecvFirst(c *net.UnixConn) (*os.File, error) {
	return recvFirst(c, true)
}

func recvFirst(c *net.UnixConn, allowNone bool) (*os.File, error) {
	buf := make([]byte, 1)
	oob := make([]byte, unix.CmsgSpace(4))
	n, oobn, flags, _, err := c.ReadMsgUnix(buf, oob)
	if err != nil {
		return nil, err
	}
	var fds []int
	msgs, perr := unix.ParseSocketControlMessage(oob[:oobn])
	for _, m := range msgs {
		if got, e := unix.ParseUnixRights(&m); e == nil {
			fds = append(fds, got...)
		}
	}
	closeAll := func() {
		for _, fd := range fds {
			unix.Close(fd)
		}
	}
	switch {
	case perr != nil:
		closeAll()
		return nil, fmt.Errorf("parse control message: %w", perr)
	case flags&unix.MSG_CTRUNC != 0:
		// More fds than the buffer holds; the kernel already closed the
		// excess, but close what did arrive.
		closeAll()
		return nil, errors.New("more than one fd received")
	case len(fds) > 1:
		closeAll()
		return nil, fmt.Errorf("expected 1 fd, got %d", len(fds))
	case allowNone && len(fds) == 0 && n == 1 && buf[0] == 'N':
		return nil, nil
	case len(fds) == 0:
		return nil, errors.New("no fd received")
	case n != 1:
		closeAll()
		return nil, errors.New("empty fd message")
	case allowNone && buf[0] != 'F':
		closeAll()
		return nil, errors.New("bad leading message")
	}
	// Go's recvmsg already passes MSG_CMSG_CLOEXEC; set it again so the
	// guarantee does not depend on the runtime.
	unix.CloseOnExec(fds[0])
	return os.NewFile(uintptr(fds[0]), "manifest-fd"), nil
}
