package rpc

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/peer"
)

type fakeHandler struct {
	got chan struct {
		Req      Req
		Manifest []byte
		HadFD    bool
		Deadline time.Time
	}
	fd *os.File
}

func (h *fakeHandler) Handle(ctx context.Context, c audit.Caller, r Req, m *os.File) Resp {
	if h.got != nil {
		var b []byte
		if m != nil {
			h.fd = m
			b = make([]byte, 64)
			n, _ := m.ReadAt(b, 0)
			b = b[:n]
		}
		dl, _ := ctx.Deadline()
		h.got <- struct {
			Req      Req
			Manifest []byte
			HadFD    bool
			Deadline time.Time
		}{r, b, m != nil, dl}
	}
	return Resp{OK: true, Out: []byte(strings.Repeat("u", 0) + itoa(c.UID) + ":" + c.Cwd)}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func start(t *testing.T, h Handler) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "rpc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s.sock")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, l, h) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("Serve did not return after cancel")
		}
	})
	return sock
}

func dial(t *testing.T, sock string) *net.UnixConn {
	t.Helper()
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second))
	return c
}

func readResp(t *testing.T, c net.Conn) Resp {
	t.Helper()
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	var r Resp
	if err := json.Unmarshal(line, &r); err != nil {
		t.Fatalf("bad response %q: %v", line, err)
	}
	return r
}

func TestServerRoundTrip(t *testing.T) {
	h := &fakeHandler{}
	c := dial(t, start(t, h))
	if err := peer.SendNoFD(c); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(Req{Op: "whoami", CwdLabel: "/w"})
	c.Write(append(b, '\n'))
	r := readResp(t, c)
	want := itoa(os.Getuid()) + ":/w"
	if !r.OK || string(r.Out) != want {
		t.Fatalf("resp = %+v, want out %q", r, want)
	}
}

func TestManifestFDSent(t *testing.T) {
	h := &fakeHandler{got: make(chan struct {
		Req      Req
		Manifest []byte
		HadFD    bool
		Deadline time.Time
	}, 1)}
	c := dial(t, start(t, h))
	mf := filepath.Join(t.TempDir(), "vault.json")
	os.WriteFile(mf, []byte(`{"secrets":[]}`), 0o600)
	f, _ := os.Open(mf)
	defer f.Close()
	if err := peer.SendFD(c, f); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(Req{Op: "read", Args: []string{"x"}})
	c.Write(append(b, '\n'))
	got := <-h.got
	if !got.HadFD || string(got.Manifest) != `{"secrets":[]}` {
		t.Fatalf("manifest fd not usable: %+v", got)
	}
	readResp(t, c)
	// Serve owns the fd and closes it after Handle returns.
	if _, err := h.fd.Stat(); err == nil {
		t.Error("manifest fd still open after Handle returned")
	}
}

func TestHandlerCtxDeadlineForWait(t *testing.T) {
	h := &fakeHandler{got: make(chan struct {
		Req      Req
		Manifest []byte
		HadFD    bool
		Deadline time.Time
	}, 1)}
	c := dial(t, start(t, h))
	peer.SendNoFD(c)
	b, _ := json.Marshal(Req{Op: "read", Wait: time.Minute})
	c.Write(append(b, '\n'))
	got := <-h.got
	if d := time.Until(got.Deadline); d < 80*time.Second || d > 95*time.Second {
		t.Fatalf("ctx deadline in %v, want ~Wait+30s", d)
	}
	readResp(t, c)
}

func TestOversizeRequestRejected(t *testing.T) {
	h := &fakeHandler{}
	c := dial(t, start(t, h))
	peer.SendNoFD(c)
	go func() {
		c.Write([]byte(`{"Op":"read","Stdin":"`))
		c.Write([]byte(strings.Repeat("A", 70<<10)))
		c.Write([]byte("\"}\n"))
	}()
	r := readResp(t, c)
	if r.OK || r.Word != "unsupported" {
		t.Fatalf("resp = %+v, want unsupported", r)
	}
}

func TestBadJSONRejected(t *testing.T) {
	c := dial(t, start(t, &fakeHandler{}))
	peer.SendNoFD(c)
	c.Write([]byte("not json\n"))
	if r := readResp(t, c); r.OK || r.Word != "unsupported" {
		t.Fatalf("resp = %+v", r)
	}
}

func TestSilentClientDropped(t *testing.T) {
	old := readTimeout
	readTimeout = 200 * time.Millisecond
	defer func() { readTimeout = old }()
	c := dial(t, start(t, &fakeHandler{}))
	// Send nothing: the server must give up and close within the deadline.
	buf := make([]byte, 1)
	start := time.Now()
	if _, err := c.Read(buf); err == nil {
		t.Fatal("expected EOF/close")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("server held a silent connection for %v", time.Since(start))
	}
}

type panicHandler struct{}

func (panicHandler) Handle(context.Context, audit.Caller, Req, *os.File) Resp { panic("boom") }

func TestHandlerPanicIsInternal(t *testing.T) {
	c := dial(t, start(t, panicHandler{}))
	peer.SendNoFD(c)
	c.Write([]byte(`{"Op":"read"}` + "\n"))
	if r := readResp(t, c); r.OK || r.Word != "internal" {
		t.Fatalf("resp = %+v", r)
	}
}

func TestExitCodes(t *testing.T) {
	table := map[string]int{
		"unsupported": 64, "no_reason": 65, "no_manifest": 66, "not_found": 67,
		"name_ref": 68, "locked": 69, "internal": 70, "unavailable": 71,
		"ambiguous": 72, "expired": 75, "not_approved": 77, "denied": 78,
	}
	for w, want := range table {
		if got := ExitCode(w); got != want {
			t.Errorf("ExitCode(%q) = %d, want %d", w, got, want)
		}
	}
	for _, w := range []string{"", "bogus"} {
		if got := ExitCode(w); got != 70 {
			t.Errorf("ExitCode(%q) = %d, want 70", w, got)
		}
	}
}
