package rpc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/knob"
	"github.com/dszp/agent-gate/broker/internal/peer"
)

// MaxRequest caps the encoded request line, newline included.
const MaxRequest = 64 << 10

// cwdMax caps the client's working-directory label in audit events. The
// request line may be 64 KiB; an uncapped label would let a caller fill the
// log with a few hundred requests.
const cwdMax = 256

// ProjectLabelMax caps the project label, which is the project root's
// absolute path. It is refused rather than cut because the label is the
// project's key and is signed on approval; the web page sizes its display
// limit from it so every accepted label can be shown in full.
const ProjectLabelMax = 256

// capLabel cuts s to at most max bytes without splitting a UTF-8 sequence
// and marks the cut.
func capLabel(s string, max int) string {
	if len(s) <= max {
		return s
	}
	n := max
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

const (
	// handleBase is the handler's budget beyond Wait. It is deliberately
	// shorter than the client's (30s + Wait) so the server always answers, or
	// gives up, before the client's own deadline fires.
	handleBase   = 25 * time.Second
	writeTimeout = 10 * time.Second

	defaultWaitMax   = 10 * time.Minute
	defaultMaxConns  = 64
	defaultMaxPerUID = 16
	// lockReserve is how many connections past MaxPerUID one UID may have
	// open while their request is read, to send a lock. Agents run as the
	// owner's UID, so without it an agent holding every slot in waits would
	// also refuse the owner's opgate lock.
	lockReserve = 4
	// lockReadTimeout bounds the read of a connection past MaxPerUID. The
	// client sends its request at once, so a connection still silent after
	// it is not a lock worth keeping a reserve slot for.
	lockReadTimeout = 250 * time.Millisecond
	// lockMinRead is how long a reserve connection is safe from eviction, so
	// a burst of new connections cannot close a lock before it is sent.
	lockMinRead = 50 * time.Millisecond
	// lockRunMax bounds the locks one UID can have running past MaxPerUID,
	// so a UID cannot take the whole MaxConns with them.
	lockRunMax = 4
)

// Test hooks. Knobs, not plain vars: an abandoned admission stat outlives its
// connection, and tests override these while it may still read them.
var (
	// readTimeout bounds the leading message and the request line.
	readTimeout = knob.New(5 * time.Second)
	// admitTimeout bounds the manifest descriptor admission check.
	admitTimeout = knob.New(2 * time.Second)
	// statFD is the admission check on the client-chosen descriptor.
	statFD = knob.New(func(f *os.File) error { _, err := f.Stat(); return err })
)

// Limits configures Serve. Zero fields take defaults.
type Limits struct {
	WaitMax   time.Duration // cap on Req.Wait and the meaning of WaitServerMax (10m)
	MaxConns  int           // concurrent connections overall (64)
	MaxPerUID int           // concurrent connections per caller UID (16)
}

func (l Limits) withDefaults() Limits {
	if l.WaitMax <= 0 {
		l.WaitMax = defaultWaitMax
	}
	if l.MaxConns <= 0 {
		l.MaxConns = defaultMaxConns
	}
	if l.MaxPerUID <= 0 {
		l.MaxPerUID = defaultMaxPerUID
	}
	return l
}

// Handler serves one decoded request. manifest is the client's open manifest
// descriptor, or nil when none was sent; Serve closes it after Handle returns,
// so a handler must not keep it. Serve has already checked that fstat on it
// completes within 2s, but the descriptor is client-chosen (for instance a
// file on a FUSE mount), so the handler's own read of it (manifest.LoadFD) can
// still block forever: run it in a goroutine with a timeout, as Serve does for
// fstat. req.Wait arrives resolved (never WaitServerMax, never above WaitMax).
//
// The returned commit func, when non-nil, is called after the response write
// with whether the write succeeded, so a one-time grant can be released if the
// answer never reached the client. "Delivered" means accepted by the kernel for
// a still-connected peer; it cannot prove the client read it.
//
// ctx is cancelled when the client disconnects, when Serve's ctx ends, or at
// Wait+25s.
type Handler interface {
	Handle(ctx context.Context, caller audit.Caller, req Req, manifest *os.File) (Resp, func(mayHaveDelivered bool))
}

// Serve accepts connections on l until ctx is cancelled, handling each in its
// own goroutine. It returns nil on cancellation, after in-flight connections
// finish. Accept errors other than listener-closed (EMFILE and the like) are
// retried with backoff. Connections beyond the limits get an immediate
// "unavailable" reply.
func Serve(ctx context.Context, l *net.UnixListener, h Handler, lim Limits) error {
	return serve(ctx, l.AcceptUnix, l.Close, h, lim)
}

// reserved is a connection in the lock reserve and when it was admitted.
type reserved struct {
	c     *net.UnixConn
	since time.Time
}

type server struct {
	h     Handler
	lim   Limits
	sem   chan struct{}
	mu    sync.Mutex
	perID map[int]int
	// reserve holds, per UID, the connections admitted past MaxPerUID whose
	// request is still being read, oldest first. Such a connection may carry
	// only a lock. When the reserve is full the oldest is closed, so silent
	// connections cannot keep a lock out.
	reserve map[int][]reserved
	// lockRun counts, per UID, the locks admitted past MaxPerUID that are
	// running.
	lockRun map[int]int
}

func serve(ctx context.Context, accept func() (*net.UnixConn, error), closeL func() error, h Handler, lim Limits) error {
	lim = lim.withDefaults()
	s := &server{h: h, lim: lim, sem: make(chan struct{}, lim.MaxConns), perID: map[int]int{}, reserve: map[int][]reserved{}, lockRun: map[int]int{}}
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			closeL()
		case <-stop:
		}
	}()
	var wg sync.WaitGroup
	defer wg.Wait()
	var delay time.Duration
	for {
		c, err := accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// Transient (EMFILE, ECONNABORTED...): back off like net/http.
			if delay == 0 {
				delay = 5 * time.Millisecond
			} else if delay *= 2; delay > time.Second {
				delay = time.Second
			}
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return nil
			}
			continue
		}
		delay = 0
		select {
		case s.sem <- struct{}{}:
		default:
			tooMany(c)
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-s.sem }()
			defer c.Close()
			s.serveConn(ctx, c)
		}()
	}
}

func tooMany(c *net.UnixConn) {
	reply(c, Resp{Word: "unavailable", Detail: "too many connections"})
	c.Close()
}

func (s *server) serveConn(ctx context.Context, c *net.UnixConn) {
	caller, err := peer.FromConn(c, "")
	if err != nil {
		return
	}
	// Past MaxPerUID a connection is still read, briefly, but served only
	// if it asks for a lock.
	s.mu.Lock()
	lockOnly := s.perID[caller.UID] >= s.lim.MaxPerUID
	var evict *net.UnixConn
	full := false
	if lockOnly {
		r := s.reserve[caller.UID]
		if len(r) >= lockReserve {
			// Evict the oldest only once it has had lockMinRead to send.
			if time.Since(r[0].since) < lockMinRead {
				full = true
			} else {
				evict, r = r[0].c, r[1:]
			}
		}
		if !full {
			s.reserve[caller.UID] = append(r, reserved{c, time.Now()})
		}
	} else {
		s.perID[caller.UID]++
	}
	s.mu.Unlock()
	if evict != nil {
		evict.Close()
	}
	if full {
		reply(c, Resp{Word: "unavailable", Detail: "too many connections"})
		return
	}
	leaveReserve := func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		r := s.reserve[caller.UID]
		if i := slices.IndexFunc(r, func(x reserved) bool { return x.c == c }); i >= 0 {
			r = slices.Delete(r, i, i+1)
		}
		if len(r) == 0 {
			delete(s.reserve, caller.UID)
		} else {
			s.reserve[caller.UID] = r
		}
	}
	if lockOnly {
		defer leaveReserve()
	} else {
		defer func() {
			s.mu.Lock()
			if s.perID[caller.UID]--; s.perID[caller.UID] == 0 {
				delete(s.perID, caller.UID)
			}
			s.mu.Unlock()
		}()
	}

	if lockOnly {
		c.SetReadDeadline(time.Now().Add(lockReadTimeout))
	} else {
		c.SetReadDeadline(time.Now().Add(readTimeout.Get()))
	}
	mf, err := peer.RecvFirst(c)
	if err != nil {
		return // protocol violation or silent client: nothing worth answering
	}
	if mf != nil {
		if !admit(mf) { // admit owns mf on failure
			reply(c, Resp{Word: "unsupported", Detail: "manifest unreadable"})
			return
		}
		defer mf.Close()
	}
	line, err := readLine(bufio.NewReader(c))
	if err != nil {
		reply(c, Resp{Word: "unsupported", Detail: err.Error()})
		// Closing with unread request bytes would send RST and could discard
		// the reply; swallow a bounded amount first.
		c.CloseWrite()
		c.SetReadDeadline(time.Now().Add(time.Second))
		io.Copy(io.Discard, io.LimitReader(c, 1<<20))
		return
	}
	var req Req
	if err := json.Unmarshal(line, &req); err != nil {
		reply(c, Resp{Word: "unsupported", Detail: "request is not valid JSON"})
		return
	}
	if lockOnly {
		if req.Op != "lock" {
			reply(c, Resp{Word: "unavailable", Detail: "too many connections"})
			return
		}
		// Read in full: a running lock holds no reserve slot, but counts
		// toward lockRunMax.
		leaveReserve()
		s.mu.Lock()
		busy := s.lockRun[caller.UID] >= lockRunMax
		if !busy {
			s.lockRun[caller.UID]++
		}
		s.mu.Unlock()
		if busy {
			reply(c, Resp{Word: "unavailable", Detail: "too many connections"})
			return
		}
		defer func() {
			s.mu.Lock()
			if s.lockRun[caller.UID]--; s.lockRun[caller.UID] == 0 {
				delete(s.lockRun, caller.UID)
			}
			s.mu.Unlock()
		}()
	}
	if utf8.RuneCountInString(req.ProjectLabel) > ProjectLabelMax {
		reply(c, Resp{Word: WordBadRequest, Detail: fmt.Sprintf("project label exceeds %d runes", ProjectLabelMax)})
		return
	}
	caller.Cwd = capLabel(req.CwdLabel, cwdMax)
	c.SetReadDeadline(time.Time{})

	switch {
	case req.Wait == WaitServerMax:
		req.Wait = s.lim.WaitMax
	case req.Wait < 0:
		req.Wait = 0
	case req.Wait > s.lim.WaitMax:
		req.Wait = s.lim.WaitMax
	}
	hctx, cancel := context.WithTimeout(ctx, handleBase+req.Wait)
	defer cancel()

	// The client sends nothing after the request, so a read that returns
	// (EOF, error, or stray data) means it went away or misbehaved: stop the
	// handler instead of holding an approval for nobody.
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		var b [1]byte
		c.Read(b[:])
		cancel()
	}()

	resp, commit := handle(hctx, s.h, caller, req, mf)
	if mf != nil {
		mf.Close() // before the reply, so the client sees it closed
	}
	c.SetReadDeadline(time.Now()) // release the watcher
	<-watched
	ok := reply(c, resp)
	if commit != nil {
		commit(ok)
	}
}

// maxAdmitInFlight caps fstat calls that are still running, abandoned ones
// included. Each holds a descriptor open until the stat returns, so without a
// cap a hostile client could accumulate them up to RLIMIT_NOFILE.
const maxAdmitInFlight = 8

var admitInFlight atomic.Int32

// admit reports whether fstat on the client-supplied descriptor completes
// promptly. It takes ownership of f: on false, f is (or will be) closed and
// the caller must not touch it; on true the caller owns and closes it.
//
// On timeout the stat goroutine inherits f and closes it when the stat
// finally returns. Closing inline instead could block forever: a pollable fd
// (O_NONBLOCK on FUSE, say) makes os.File.Close wait for the stuck Fstat's
// reference, which would pin the connection, its slots and shutdown.
func admit(f *os.File) bool {
	if admitInFlight.Add(1) > maxAdmitInFlight {
		admitInFlight.Add(-1)
		f.Close() // no goroutine holds a reference, so this cannot block
		return false
	}
	var mu sync.Mutex
	abandoned := false
	done := make(chan error, 1)
	go func() {
		err := statFD.Get()(f)
		admitInFlight.Add(-1)
		mu.Lock()
		defer mu.Unlock()
		if abandoned {
			f.Close()
			return
		}
		done <- err
	}()
	select {
	case err := <-done:
		return finishAdmit(f, err)
	case <-time.After(admitTimeout.Get()):
		mu.Lock()
		defer mu.Unlock()
		select {
		case err := <-done: // finished in the instant before we took the lock
			return finishAdmit(f, err)
		default:
		}
		abandoned = true
		return false
	}
}

func finishAdmit(f *os.File, err error) bool {
	if err != nil {
		f.Close()
		return false
	}
	return true
}

func handle(ctx context.Context, h Handler, caller audit.Caller, req Req, mf *os.File) (resp Resp, commit func(bool)) {
	defer func() {
		// A panic must not take the daemon down or leak detail to the client.
		if recover() != nil {
			resp, commit = Resp{Word: "internal", Detail: "internal error"}, nil
		}
	}()
	return h.Handle(ctx, caller, req, mf)
}

// readLine reads one newline-terminated line of at most MaxRequest bytes.
func readLine(br *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := br.ReadSlice('\n')
		buf = append(buf, chunk...)
		if len(buf) > MaxRequest+1 {
			return nil, errors.New("request too large")
		}
		switch {
		case err == nil:
			return buf, nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		default:
			return nil, errors.New("incomplete request")
		}
	}
}

// reply reports whether any response bytes may have reached the client.
// A short write can expose part of a secret, so it settles as spent.
func reply(c *net.UnixConn, r Resp) bool {
	b, err := json.Marshal(r)
	if err != nil {
		b = []byte(`{"OK":false,"Word":"internal","Detail":"cannot encode response"}`)
	}
	c.SetWriteDeadline(time.Now().Add(writeTimeout))
	n, writeErr := c.Write(append(b, '\n'))
	return err == nil && (writeErr == nil || n > 0)
}
