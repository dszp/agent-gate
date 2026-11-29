package peer

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// pair returns two connected UnixConns backed by a socketpair.
func pair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(fd int) *net.UnixConn {
		f := os.NewFile(uintptr(fd), "sock")
		defer f.Close()
		c, err := net.FileConn(f)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c.(*net.UnixConn)
	}
	return mk(fds[0]), mk(fds[1])
}

func fdCount(t *testing.T) int {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(ents)
}

func TestFromConnSelf(t *testing.T) {
	a, _ := pair(t)
	got, err := FromConn(a, "/work/dir")
	if err != nil {
		t.Fatal(err)
	}
	if got.UID != os.Getuid() {
		t.Errorf("UID = %d, want %d", got.UID, os.Getuid())
	}
	if got.PID != os.Getpid() {
		t.Errorf("PID = %d, want %d", got.PID, os.Getpid())
	}
	if got.Cwd != "/work/dir" {
		t.Errorf("Cwd = %q", got.Cwd)
	}
	if got.Cmdline == "" || got.Cmdline == "?" {
		t.Errorf("Cmdline = %q, want self cmdline", got.Cmdline)
	}
}

func TestFDPassing(t *testing.T) {
	a, b := pair(t)
	p := filepath.Join(t.TempDir(), "m")
	if err := os.WriteFile(p, []byte("hello manifest"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := SendFD(a, f); err != nil {
		t.Fatal(err)
	}
	// A following line on the same connection must not be consumed by RecvFD.
	if _, err := a.Write([]byte("REQ\n")); err != nil {
		t.Fatal(err)
	}
	r, err := RecvFD(b)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if r.Name() != "manifest-fd" {
		t.Errorf("name = %q", r.Name())
	}
	buf := make([]byte, 64)
	n, _ := r.Read(buf)
	if string(buf[:n]) != "hello manifest" {
		t.Errorf("content = %q", buf[:n])
	}
	line := make([]byte, 4)
	if _, err := b.Read(line); err != nil || string(line) != "REQ\n" {
		t.Errorf("follow-on bytes = %q, %v", line, err)
	}
	// Close-on-exec must be set on the received fd.
	fl, err := unix.FcntlInt(r.Fd(), unix.F_GETFD, 0)
	if err != nil || fl&unix.FD_CLOEXEC == 0 {
		t.Errorf("FD_CLOEXEC not set (flags=%d, err=%v)", fl, err)
	}
}

func TestRecvFDRejectsTwoFDsWithoutLeak(t *testing.T) {
	a, b := pair(t)
	f1, _ := os.Open("/dev/null")
	f2, _ := os.Open("/dev/null")
	defer f1.Close()
	defer f2.Close()
	oob := unix.UnixRights(int(f1.Fd()), int(f2.Fd()))
	if _, _, err := a.WriteMsgUnix([]byte("F"), oob, nil); err != nil {
		t.Fatal(err)
	}
	before := fdCount(t)
	r, err := RecvFD(b)
	if err == nil {
		r.Close()
		t.Fatal("expected error for two fds")
	}
	if after := fdCount(t); after != before {
		t.Errorf("fd leak: before=%d after=%d", before, after)
	}
}

func TestRecvFDNoFD(t *testing.T) {
	a, b := pair(t)
	if _, err := a.Write([]byte("F")); err != nil {
		t.Fatal(err)
	}
	if r, err := RecvFD(b); err == nil {
		r.Close()
		t.Fatal("expected error when no fd attached")
	}
}

func TestTruncateCmdlineUTF8(t *testing.T) {
	// "é" is 2 bytes; 511 ASCII + "é" straddles the 512 boundary.
	in := strings.Repeat("a", 511) + "é" + "tail"
	out := truncateCmdline(in)
	if len(out) > maxCmdline {
		t.Errorf("len = %d", len(out))
	}
	if !utf8.ValidString(out) {
		t.Errorf("invalid UTF-8 after truncation")
	}
	if got := truncateCmdline("short"); got != "short" {
		t.Errorf("short = %q", got)
	}
}

func TestCleanCmdline(t *testing.T) {
	if got := cleanCmdline([]byte("op\x00read\x00x\x00")); got != "op read x" {
		t.Errorf("got %q", got)
	}
}

func TestRecvFirstNoFD(t *testing.T) {
	a, b := pair(t)
	if err := SendNoFD(a); err != nil {
		t.Fatal(err)
	}
	f, err := RecvFirst(b)
	if err != nil || f != nil {
		t.Fatalf("RecvFirst = %v, %v; want nil, nil", f, err)
	}
}

func TestRecvFirstWithFD(t *testing.T) {
	a, b := pair(t)
	src, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if err := SendFD(a, src); err != nil {
		t.Fatal(err)
	}
	f, err := RecvFirst(b)
	if err != nil || f == nil {
		t.Fatalf("RecvFirst = %v, %v; want fd", f, err)
	}
	f.Close()
}

func TestRecvFirstRejectsJunk(t *testing.T) {
	a, b := pair(t)
	if _, err := a.Write([]byte("X")); err != nil {
		t.Fatal(err)
	}
	if f, err := RecvFirst(b); err == nil {
		f.Close()
		t.Fatal("junk leading byte accepted")
	}
}

func TestRecvFirstRejectsNWithFD(t *testing.T) {
	a, b := pair(t)
	src, _ := os.Open("/dev/null")
	defer src.Close()
	rc, _ := src.SyscallConn()
	rc.Control(func(fd uintptr) {
		a.WriteMsgUnix([]byte("N"), unix.UnixRights(int(fd)), nil)
	})
	before := fdCount(t)
	if f, err := RecvFirst(b); err == nil {
		f.Close()
		t.Fatal("N with fd accepted")
	}
	if got := fdCount(t); got != before {
		t.Errorf("fd leak: %d -> %d", before, got)
	}
}
