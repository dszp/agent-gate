package rpc

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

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

func (h *fakeHandler) Handle(ctx context.Context, c audit.Caller, r Req, m *os.File) (Resp, func(bool)) {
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
	return Resp{OK: true, Out: []byte(itoa(c.UID) + ":" + c.Cwd)}, nil
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func start(t *testing.T, h Handler) string {
	t.Helper()
	return startLim(t, h, Limits{})
}

func startLim(t *testing.T, h Handler, lim Limits) string {
	t.Helper()
	return startWith(t, h, lim, nil)
}

// startWith optionally wraps accept so tests can inject listener errors.
func startWith(t *testing.T, h Handler, lim Limits, wrap func(func() (*net.UnixConn, error)) func() (*net.UnixConn, error)) string {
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
	accept := l.AcceptUnix
	if wrap != nil {
		accept = wrap(accept)
	}
	go func() { done <- serve(ctx, accept, l.Close, h, lim) }()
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
	if d := time.Until(got.Deadline); d < 78*time.Second || d > 86*time.Second {
		t.Fatalf("ctx deadline in %v, want ~Wait+25s", d)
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

func TestProjectLabelIntakeLimit(t *testing.T) {
	sock := start(t, &fakeHandler{})
	for _, n := range []int{ProjectLabelMax, ProjectLabelMax + 1} {
		c := dial(t, sock)
		if err := peer.SendNoFD(c); err != nil {
			t.Fatal(err)
		}
		if err := json.NewEncoder(c).Encode(Req{Op: "whoami", ProjectLabel: strings.Repeat("é", n)}); err != nil {
			t.Fatal(err)
		}
		r := readResp(t, c)
		if n == ProjectLabelMax && !r.OK || n > ProjectLabelMax && (r.OK || r.Word != "bad_request" || r.Detail != "project label exceeds 256 runes") {
			t.Fatalf("%d runes: %+v", n, r)
		}
	}
}

func TestSilentClientDropped(t *testing.T) {
	defer readTimeout.Override(200 * time.Millisecond)()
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

func (panicHandler) Handle(context.Context, audit.Caller, Req, *os.File) (Resp, func(bool)) {
	panic("boom")
}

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
		"unsupported": 64, "no_reason": 65, "no_manifest": 66, "not_found": 67, "bad_request": 67,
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

func TestWaitSentinelResolvesToCap(t *testing.T) {
	type got = struct {
		Req      Req
		Manifest []byte
		HadFD    bool
		Deadline time.Time
	}
	for _, tc := range []struct{ in, want time.Duration }{
		{WaitServerMax, 2 * time.Minute}, {time.Hour, 2 * time.Minute}, {-5, 0}, {time.Second, time.Second},
	} {
		h := &fakeHandler{got: make(chan got, 1)}
		c := dial(t, startLim(t, h, Limits{WaitMax: 2 * time.Minute}))
		peer.SendNoFD(c)
		b, _ := json.Marshal(Req{Op: "read", Wait: tc.in})
		c.Write(append(b, '\n'))
		g := <-h.got
		if g.Req.Wait != tc.want {
			t.Errorf("Wait %v resolved to %v, want %v", tc.in, g.Req.Wait, tc.want)
		}
		readResp(t, c)
	}
}

// ctxHandler blocks until its context ends or release closes.
type ctxHandler struct {
	started   chan struct{}
	release   chan struct{}
	cancelled chan struct{}
	commit    chan bool
}

func newCtxHandler() *ctxHandler {
	return &ctxHandler{make(chan struct{}, 16), make(chan struct{}), make(chan struct{}), make(chan bool, 16)}
}

func (h *ctxHandler) Handle(ctx context.Context, _ audit.Caller, _ Req, _ *os.File) (Resp, func(bool)) {
	h.started <- struct{}{}
	select {
	case <-ctx.Done():
		close(h.cancelled)
	case <-h.release:
	}
	return Resp{OK: true}, func(d bool) { h.commit <- d }
}

func sendWaitReq(t *testing.T, c *net.UnixConn) {
	t.Helper()
	peer.SendNoFD(c)
	b, _ := json.Marshal(Req{Op: "read", Wait: time.Minute})
	c.Write(append(b, '\n'))
}

func TestClientHangupCancelsHandler(t *testing.T) {
	h := newCtxHandler()
	c := dial(t, start(t, h))
	sendWaitReq(t, c)
	<-h.started
	c.Close()
	select {
	case <-h.cancelled:
	case <-time.After(3 * time.Second):
		t.Fatal("handler ctx not cancelled after client hung up")
	}
	if d := <-h.commit; d {
		t.Fatal("commit(true) after hangup")
	}
}

func TestCommitFalseOnFailedWrite(t *testing.T) {
	h := newCtxHandler()
	c := dial(t, start(t, h))
	sendWaitReq(t, c)
	<-h.started
	c.Close()
	close(h.release)
	select {
	case d := <-h.commit:
		if d {
			t.Fatal("commit(true) though the client was gone")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("commit never called")
	}
}

func TestCommitTrueOnDelivery(t *testing.T) {
	h := newCtxHandler()
	close(h.release)
	c := dial(t, start(t, h))
	sendWaitReq(t, c)
	readResp(t, c)
	if d := <-h.commit; !d {
		t.Fatal("commit(false) after a successful write")
	}
}

func TestAcceptErrorsAreRetried(t *testing.T) {
	fails := 3
	wrap := func(real func() (*net.UnixConn, error)) func() (*net.UnixConn, error) {
		return func() (*net.UnixConn, error) {
			if fails > 0 {
				fails--
				return nil, &net.OpError{Op: "accept", Err: syscall.EMFILE}
			}
			return real()
		}
	}
	c := dial(t, startWith(t, &fakeHandler{}, Limits{}, wrap))
	peer.SendNoFD(c)
	c.Write([]byte(`{"Op":"whoami"}` + "\n"))
	if r := readResp(t, c); !r.OK {
		t.Fatalf("resp = %+v", r)
	}
	if fails != 0 {
		t.Fatalf("injected failures left: %d", fails)
	}
}

func TestConnectionCaps(t *testing.T) {
	for name, lim := range map[string]Limits{
		"global":  {MaxConns: 1, MaxPerUID: 10},
		"per-uid": {MaxConns: 10, MaxPerUID: 1},
	} {
		t.Run(name, func(t *testing.T) {
			h := newCtxHandler()
			sock := startLim(t, h, lim)
			c1 := dial(t, sock)
			sendWaitReq(t, c1)
			<-h.started
			c2 := dial(t, sock)
			peer.SendNoFD(c2)
			c2.Write([]byte(`{"Op":"whoami"}` + "\n"))
			r := readResp(t, c2)
			if r.OK || r.Word != "unavailable" || r.Detail != "too many connections" {
				t.Fatalf("resp = %+v", r)
			}
			// Freeing the slot lets a new client in.
			close(h.release)
			readResp(t, c1)
			deadline := time.Now().Add(2 * time.Second)
			for {
				c3 := dial(t, sock)
				peer.SendNoFD(c3)
				c3.Write([]byte(`{"Op":"whoami"}` + "\n"))
				if r := readResp(t, c3); r.OK || r.Detail != "too many connections" {
					return
				}
				if time.Now().After(deadline) {
					t.Fatal("slot never freed")
				}
				time.Sleep(20 * time.Millisecond)
			}
		})
	}
}

func TestStuckManifestFstatBounded(t *testing.T) {
	defer admitTimeout.Override(100 * time.Millisecond)()
	block := make(chan struct{})
	defer close(block)
	defer statFD.Override(func(*os.File) error { <-block; return nil })()

	h := &fakeHandler{got: make(chan struct {
		Req      Req
		Manifest []byte
		HadFD    bool
		Deadline time.Time
	}, 1)}
	c := dial(t, start(t, h))
	f, _ := os.Open("/dev/null")
	defer f.Close()
	peer.SendFD(c, f)
	c.Write([]byte(`{"Op":"read"}` + "\n"))
	r := readResp(t, c)
	if r.OK || r.Word != "unsupported" || r.Detail != "manifest unreadable" {
		t.Fatalf("resp = %+v", r)
	}
	select {
	case <-h.got:
		t.Fatal("handler ran despite stuck fd")
	default:
	}
}

// The stat goroutine, not the connection, owns an abandoned descriptor; the
// connection's slots free up while the stat is still stuck.
func TestStuckStatReleasesSlotAndClosesLater(t *testing.T) {
	defer admitTimeout.Override(100 * time.Millisecond)()
	block := make(chan struct{})
	seen := make(chan *os.File, 1)
	defer statFD.Override(func(f *os.File) error { seen <- f; <-block; return nil })()

	sock := startLim(t, &fakeHandler{}, Limits{MaxPerUID: 1})
	c := dial(t, sock)
	f, _ := os.Open("/dev/null")
	defer f.Close()
	peer.SendFD(c, f)
	c.Write([]byte(`{"Op":"read"}` + "\n"))
	if r := readResp(t, c); r.Detail != "manifest unreadable" {
		t.Fatalf("resp = %+v", r)
	}
	got := <-seen
	// Slot is free although the stat is still stuck. The reply is written
	// before the slot is released, so allow the release a moment.
	for deadline := time.Now().Add(2 * time.Second); ; {
		c2 := dial(t, sock)
		peer.SendNoFD(c2)
		c2.Write([]byte(`{"Op":"whoami"}` + "\n"))
		r := readResp(t, c2)
		if r.OK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("slot not released: %+v", r)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// The abandoned fd stays open until the stat returns, then is closed.
	if _, err := got.Stat(); err != nil {
		t.Fatalf("fd closed while stat still running: %v", err)
	}
	close(block)
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := got.Stat(); err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("abandoned fd never closed")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestAdmitInFlightCap(t *testing.T) {
	defer admitTimeout.Override(600 * time.Millisecond)()
	block := make(chan struct{})
	defer statFD.Override(func(*os.File) error { <-block; return nil })()

	sock := startLim(t, &fakeHandler{}, Limits{})
	f, _ := os.Open("/dev/null")
	defer f.Close()
	var held []*net.UnixConn
	for i := 0; i < maxAdmitInFlight; i++ {
		c := dial(t, sock)
		peer.SendFD(c, f)
		held = append(held, c)
	}
	deadline := time.Now().Add(2 * time.Second)
	for admitInFlight.Load() < maxAdmitInFlight {
		if time.Now().After(deadline) {
			t.Fatal("stats never reached the cap")
		}
		time.Sleep(5 * time.Millisecond)
	}
	c := dial(t, sock)
	peer.SendFD(c, f)
	start := time.Now()
	if r := readResp(t, c); r.Word != "unsupported" || r.Detail != "manifest unreadable" {
		t.Fatalf("resp = %+v", r)
	}
	if time.Since(start) > 300*time.Millisecond {
		t.Fatalf("over-cap request waited %v instead of being refused at once", time.Since(start))
	}
	close(block)
	_ = held
	for admitInFlight.Load() != 0 {
		time.Sleep(5 * time.Millisecond)
	}
}

// Final review I5: the caller's cwd label reaches the audit event capped,
// so a 60 KiB label cannot fill the log.
func TestCwdLabelCappedForAudit(t *testing.T) {
	c := dial(t, start(t, &fakeHandler{}))
	if err := peer.SendNoFD(c); err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(c).Encode(Req{Op: "whoami", CwdLabel: "/" + strings.Repeat("é", 30000)}); err != nil {
		t.Fatal(err)
	}
	r := readResp(t, c)
	_, cwd, _ := strings.Cut(string(r.Out), ":")
	if !r.OK || len(cwd) > cwdMax+len("…") || !strings.HasSuffix(cwd, "…") || !utf8.ValidString(cwd) {
		t.Fatalf("cwd label %d bytes: %q", len(cwd), cwd)
	}
}

func TestCFExitCodes(t *testing.T) {
	for word, want := range map[string]int{"scope_changed": 79, "scope_denied": 80, "scope_unsupported": 81, "mint_failed": 82} {
		if got := ExitCode(word); got != want {
			t.Errorf("ExitCode(%q) = %d, want %d", word, got, want)
		}
	}
	// not_approved keeps its meaning.
	if got := ExitCode("not_approved"); got != 77 {
		t.Errorf("ExitCode(not_approved) = %d, want 77", got)
	}
}

// A UID that holds every per-UID slot can still send a lock: agents run as
// the owner's UID and must not be able to shut the owner out of locking,
// with other requests or with silent connections in the reserve.
func TestLockPastPerUIDCap(t *testing.T) {
	h := newCtxHandler()
	sock := startLim(t, h, Limits{MaxConns: 32, MaxPerUID: 1})
	c1 := dial(t, sock)
	sendWaitReq(t, c1)
	<-h.started
	defer close(h.release)

	// Silent connections fill the reserve; once they have had their
	// minimum read window, a lock still gets through.
	for range lockReserve {
		peer.SendNoFD(dial(t, sock))
	}
	time.Sleep(lockMinRead + 20*time.Millisecond)
	c := dial(t, sock)
	peer.SendNoFD(c)
	c.Write([]byte(`{"Op":"lock"}` + "\n"))
	select {
	case <-h.started:
	case <-time.After(2 * time.Second):
		t.Fatal("lock past the per-UID cap never reached the handler")
	}

	// Anything but a lock is refused once its request arrives.
	other := dial(t, sock)
	peer.SendNoFD(other)
	other.Write([]byte(`{"Op":"whoami"}` + "\n"))
	if r := readResp(t, other); r.Detail != "too many connections" {
		t.Fatalf("non-lock request past the cap = %+v", r)
	}
}

// Locks past the per-UID cap are capped too, so one UID cannot take every
// connection with locks that are running.
func TestRunningLocksPastCapBounded(t *testing.T) {
	h := newCtxHandler()
	sock := startLim(t, h, Limits{MaxConns: 32, MaxPerUID: 1})
	c1 := dial(t, sock)
	sendWaitReq(t, c1)
	<-h.started
	defer close(h.release)
	for i := range lockRunMax {
		c := dial(t, sock)
		peer.SendNoFD(c)
		c.Write([]byte(`{"Op":"lock"}` + "\n"))
		select {
		case <-h.started:
		case <-time.After(2 * time.Second):
			t.Fatalf("lock %d never reached the handler", i)
		}
	}
	c := dial(t, sock)
	peer.SendNoFD(c)
	c.Write([]byte(`{"Op":"lock"}` + "\n"))
	if r := readResp(t, c); r.Detail != "too many connections" {
		t.Fatalf("lock past lockRunMax = %+v", r)
	}
}
