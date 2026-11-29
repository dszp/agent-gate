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
	baseHandle   = 30 * time.Second
	maxWait      = time.Hour
	writeTimeout = 10 * time.Second
)

// readTimeout bounds the leading message and the request line. A variable so
// tests can shorten it.
var readTimeout = 5 * time.Second

// Handler serves one decoded request. manifest is the client's open manifest
// descriptor, or nil when none was sent; Serve closes it after Handle returns,
// so a handler must not keep it.
type Handler interface {
	Handle(ctx context.Context, caller audit.Caller, req Req, manifest *os.File) Resp
}

// Serve accepts connections on l until ctx is cancelled, handling each in its
// own goroutine. It closes l and returns nil on cancellation, after in-flight
// connections finish (their handler contexts derive from ctx).
func Serve(ctx context.Context, l *net.UnixListener, h Handler) error {
	go func() {
		<-ctx.Done()
		l.Close()
	}()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer c.Close()
			serveConn(ctx, c, h)
		}()
	}
}

func serveConn(ctx context.Context, c *net.UnixConn, h Handler) {
	c.SetReadDeadline(time.Now().Add(readTimeout))
	mf, err := peer.RecvFirst(c)
	if err != nil {
		return // protocol violation or silent client: nothing worth answering
	}
	if mf != nil {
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
	caller, err := peer.FromConn(c, req.CwdLabel)
	if err != nil {
		reply(c, Resp{Word: "internal", Detail: "cannot identify caller"})
		return
	}
	c.SetReadDeadline(time.Time{})

	wait := req.Wait
	if wait < 0 {
		wait = 0
	}
	if wait > maxWait {
		wait = maxWait
	}
	req.Wait = wait
	hctx, cancel := context.WithTimeout(ctx, baseHandle+wait)
	defer cancel()
	reply(c, handle(hctx, h, caller, req, mf))
}

func handle(ctx context.Context, h Handler, caller audit.Caller, req Req, mf *os.File) (resp Resp) {
	defer func() {
		// A panic must not take the daemon down or leak detail to the client.
		if recover() != nil {
			resp = Resp{Word: "internal", Detail: "internal error"}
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

func reply(c *net.UnixConn, r Resp) {
	b, err := json.Marshal(r)
	if err != nil {
		b = []byte(`{"OK":false,"Word":"internal","Detail":"cannot encode response"}`)
	}
	c.SetWriteDeadline(time.Now().Add(writeTimeout))
	c.Write(append(b, '\n'))
}
