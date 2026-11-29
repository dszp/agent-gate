package rpc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/peer"
)

// MaxRequest caps the encoded request line, newline included.
const MaxRequest = 64 << 10

const (
	// handleBase is the handler's budget beyond Wait. It is deliberately
	// shorter than the client's (30s + Wait) so the server always answers, or
	// gives up, before the client's own deadline fires.
	handleBase   = 25 * time.Second
	writeTimeout = 10 * time.Second

	defaultWaitMax   = 10 * time.Minute
	defaultMaxConns  = 64
	defaultMaxPerUID = 16
)

// Test hooks.
var (
	// readTimeout bounds the leading message and the request line.
	readTimeout = 5 * time.Second
	// admitTimeout bounds the manifest descriptor admission check.
	admitTimeout = 2 * time.Second
	// statFD is the admission check on the client-chosen descriptor.
	statFD = func(f *os.File) error { _, err := f.Stat(); return err }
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
	Handle(ctx context.Context, caller audit.Caller, req Req, manifest *os.File) (Resp, func(delivered bool))
}

// Serve accepts connections on l until ctx is cancelled, handling each in its
// own goroutine. It returns nil on cancellation, after in-flight connections
// finish. Accept errors other than listener-closed (EMFILE and the like) are
// retried with backoff. Connections beyond the limits get an immediate
// "unavailable" reply.
func Serve(ctx context.Context, l *net.UnixListener, h Handler, lim Limits) error {
	return serve(ctx, l.AcceptUnix, l.Close, h, lim)
}

type server struct {
	h     Handler
	lim   Limits
	sem   chan struct{}
	mu    sync.Mutex
	perID map[int]int
}

func serve(ctx context.Context, accept func() (*net.UnixConn, error), closeL func() error, h Handler, lim Limits) error {
	lim = lim.withDefaults()
	s := &server{h: h, lim: lim, sem: make(chan struct{}, lim.MaxConns), perID: map[int]int{}}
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
	s.mu.Lock()
	over := s.perID[caller.UID] >= s.lim.MaxPerUID
	if !over {
		s.perID[caller.UID]++
	}
	s.mu.Unlock()
	if over {
		reply(c, Resp{Word: "unavailable", Detail: "too many connections"})
		return
	}
	defer func() {
		s.mu.Lock()
		if s.perID[caller.UID]--; s.perID[caller.UID] == 0 {
			delete(s.perID, caller.UID)
		}
		s.mu.Unlock()
	}()

	c.SetReadDeadline(time.Now().Add(readTimeout))
	mf, err := peer.RecvFirst(c)
	if err != nil {
		return // protocol violation or silent client: nothing worth answering
	}
	if mf != nil {
		defer mf.Close()
		if !admit(mf) {
			reply(c, Resp{Word: "unsupported", Detail: "manifest unreadable"})
			return
		}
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
	caller.Cwd = req.CwdLabel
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

// admit reports whether fstat on the client-supplied descriptor completes
// promptly. A stuck fstat is abandoned in its goroutine; the connection cap
// bounds how many can pile up.
func admit(f *os.File) bool {
	done := make(chan error, 1)
	go func() { done <- statFD(f) }()
	select {
	case err := <-done:
		return err == nil
	case <-time.After(admitTimeout):
		return false
	}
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

// reply writes one response line and reports whether the write succeeded.
func reply(c *net.UnixConn, r Resp) bool {
	b, err := json.Marshal(r)
	if err != nil {
		b = []byte(`{"OK":false,"Word":"internal","Detail":"cannot encode response"}`)
	}
	c.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err = c.Write(append(b, '\n'))
	return err == nil
}
