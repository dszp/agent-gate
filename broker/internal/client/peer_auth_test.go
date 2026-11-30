package client

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/rpc"
)

// The fake brokers in this package's tests run as the test's own UID.
var lookupBrokerUID = expectedServerUID

func TestMain(m *testing.M) {
	expectedServerUID = func() (int, error) { return os.Getuid(), nil }
	os.Exit(m.Run())
}

func withExpectedUID(t *testing.T, uid int) {
	t.Helper()
	old := expectedServerUID
	expectedServerUID = func() (int, error) { return uid, nil }
	t.Cleanup(func() { expectedServerUID = old })
}

// A listener that is not the opgate user receives nothing: no request line,
// no manifest descriptor, no stdin.
func TestRefusesListenerWithWrongUID(t *testing.T) {
	h := &recordHandler{resp: rpc.Resp{OK: true, Out: []byte("fabricated")}}
	sock := serve(t, h)
	withExpectedUID(t, os.Getuid()+1)
	dir := project(t)
	r := do(t, sock, dir, nil, "document body", "document", "create", "-")
	if r.code != 71 || !strings.HasPrefix(r.err, "opgate: unavailable: "+sock+" is not the opgate broker") {
		t.Fatalf("got %d %q", r.code, r.err)
	}
	if r.stdout != "" {
		t.Fatalf("stdout = %q", r.stdout)
	}
	r = do(t, sock, dir, nil, "", "read", "op://v/i/f")
	if r.code != 71 {
		t.Fatalf("read got %d %q", r.code, r.err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.reqs) != 0 || h.hadFD {
		t.Fatalf("server received %d requests, fd=%v", len(h.reqs), h.hadFD)
	}
}

func TestRefusesWhenBrokerUserMissing(t *testing.T) {
	h := &recordHandler{resp: rpc.Resp{OK: true}}
	sock := serve(t, h)
	old := expectedServerUID
	expectedServerUID = func() (int, error) { return 0, errNoUser }
	t.Cleanup(func() { expectedServerUID = old })
	r := do(t, sock, t.TempDir(), nil, "", "whoami")
	if r.code != 71 || !strings.Contains(r.err, sock) || !strings.Contains(r.err, "no such user") {
		t.Fatalf("got %d %q", r.code, r.err)
	}
	if len(h.reqs) != 0 {
		t.Fatal("request sent without an authenticated peer")
	}
}

type userErr string

func (e userErr) Error() string { return string(e) }

const errNoUser = userErr("no such user")

// The production lookup names the opgate account whether or not it exists here.
func TestProductionLookupNamesBrokerUser(t *testing.T) {
	uid, err := lookupBrokerUID()
	if err != nil {
		if !strings.Contains(err.Error(), "opgate") {
			t.Fatalf("err = %v", err)
		}
		return
	}
	if uid == os.Getuid() {
		t.Fatalf("broker uid %d equals the test user's", uid)
	}
}

// rawCapture accepts one connection and records every payload byte and every
// ancillary (SCM_RIGHTS) byte until EOF, independent of the RPC server.
func rawCapture(t *testing.T) (sock string, got <-chan [2]int) {
	t.Helper()
	sock = filepath.Join(sockDir(t), "raw")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	ch := make(chan [2]int, 1)
	go func() {
		c, err := l.AcceptUnix()
		if err != nil {
			ch <- [2]int{-1, -1}
			return
		}
		defer c.Close()
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		var data, oob int
		buf, obuf := make([]byte, 4096), make([]byte, 4096)
		for {
			n, on, _, _, err := c.ReadMsgUnix(buf, obuf)
			data, oob = data+n, oob+on
			if err != nil {
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					ch <- [2]int{data, oob}
				} else {
					ch <- [2]int{-2, -2}
				}
				return
			}
			if n == 0 && on == 0 {
				ch <- [2]int{data, oob}
				return
			}
		}
	}()
	return sock, ch
}

// The refusal happens before the first byte: nothing, not even the manifest
// descriptor or the no-descriptor marker, reaches a listener with the wrong UID.
func TestWrongUIDListenerReceivesNoBytes(t *testing.T) {
	withExpectedUID(t, os.Getuid()+1)
	for _, args := range [][]string{
		{"read", "op://v/i/f"},      // project: manifest descriptor would go first
		{"document", "create", "-"}, // stdin contents in the request line
	} {
		sock, got := rawCapture(t)
		r := do(t, sock, project(t), nil, "document body", args...)
		if r.code != 71 {
			t.Fatalf("%v: got %d %q", args, r.code, r.err)
		}
		select {
		case n := <-got:
			if n != [2]int{0, 0} {
				t.Fatalf("%v: listener received %d payload bytes and %d ancillary bytes (-2 = no EOF)", args, n[0], n[1])
			}
		case <-time.After(6 * time.Second):
			t.Fatalf("%v: listener never finished", args)
		}
	}
}

// Sanity check for rawCapture: with the right UID the same listener does see
// the marker, descriptor and request.
func TestRawCaptureSeesTraffic(t *testing.T) {
	sock, got := rawCapture(t)
	old := baseDeadline
	baseDeadline = 300 * time.Millisecond // the capture never answers; let the client give up and close
	defer func() { baseDeadline = old }()
	r := do(t, sock, project(t), nil, "", "read", "op://v/i/f")
	if r.code != 71 {
		t.Fatalf("got %d %q", r.code, r.err)
	}
	n := <-got
	if n[0] <= 0 || n[1] <= 0 {
		t.Fatalf("listener saw %v, want payload and SCM_RIGHTS", n)
	}
}

func TestRepeatedAccountRefused(t *testing.T) {
	h := &recordHandler{resp: rpc.Resp{OK: true}}
	sock := serve(t, h)
	for _, args := range [][]string{
		{"read", "--account", "a", "--account", "b", "op://v/i/f"},
		{"item", "--account=a", "-account", "b", "list"},
	} {
		r := do(t, sock, t.TempDir(), nil, "", args...)
		if r.code != 64 || !strings.Contains(r.err, "--account given more than once") {
			t.Fatalf("%v: got %d %q", args, r.code, r.err)
		}
	}
	// a value that merely looks like the flag, after the subcommand, is data
	r := do(t, sock, t.TempDir(), nil, "", "item", "--account", "a", "create", "--title", "--account")
	if r.code != 0 {
		t.Fatalf("got %d %q", r.code, r.err)
	}
	if q := h.last(); q.Account != "a" || strings.Join(q.Args, " ") != "--title --account" {
		t.Fatalf("req = %+v", q)
	}
}
