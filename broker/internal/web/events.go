package web

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"
)

const (
	eventsMax     = 8 // open event streams in total
	eventsPerNode = 2 // open event streams per approval device
	eventWrite    = 10 * time.Second
	eventGap      = 250 * time.Millisecond // pings closer than this are merged
)

// eventHeartbeat is how often an idle stream sends a comment, so a dead
// connection is noticed and its slot freed. A variable for tests.
var eventHeartbeat = 25 * time.Second

// Events tells open pages that broker state changed. A stream carries no
// state, only a "changed" ping; the page then reads /api/state through the
// usual checks. One Events is shared by every origin's page and survives
// page rebuilds on reload, so its stream caps hold across them.
type Events struct {
	mu      sync.Mutex
	subs    map[*subscriber]struct{}
	perNode map[string]int
	closed  bool
	// epoch counts Reset and Close calls. A stream admitted under an older
	// epoch was checked by a page that has since been replaced.
	epoch uint64
	seq   uint64
}

type subscriber struct {
	node string
	seq  uint64        // admission order
	ping chan struct{} // buffered 1: pings that arrive together merge
	end  chan struct{} // closed by Reset, Close or a replacing stream
	// why is the event the page receives when end closes: "reset" (a
	// reload or shutdown; prefetched challenges are gone) or "replaced"
	// (a newer stream from the same device took this slot). Set before
	// end is closed.
	why string
}

func NewEvents() *Events {
	return &Events{subs: map[*subscriber]struct{}{}, perNode: map[string]int{}}
}

// Notify pings every open stream. It never blocks, so it may be called with
// any broker lock held.
func (e *Events) Notify() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for s := range e.subs {
		select {
		case s.ping <- struct{}{}:
		default:
		}
	}
}

// Reset ends every open stream. Pages reconnect and pass the node check of
// the current configuration again.
func (e *Events) Reset() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.epoch++
	e.endLocked()
}

// Epoch is the current epoch. Read it while the page that will check the
// request is still the current one, and pass it with WithEventsEpoch.
func (e *Events) Epoch() uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.epoch
}

type epochKey struct{}

// WithEventsEpoch records the Events epoch under which the page serving r
// was current. A stream request whose epoch is stale by the time it
// subscribes is refused, so no stream outlives the authorization it was
// checked against.
func WithEventsEpoch(r *http.Request, epoch uint64) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), epochKey{}, epoch))
}

// Close ends every open stream and refuses new ones (shutdown).
func (e *Events) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.closed = true
	e.epoch++
	e.endLocked()
}

func (e *Events) endLocked() {
	for s := range e.subs {
		e.endOneLocked(s, "reset")
	}
}

func (e *Events) endOneLocked(s *subscriber, why string) {
	s.why = why
	close(s.end)
	delete(e.subs, s)
	e.perNode[s.node]--
	if e.perNode[s.node] <= 0 {
		delete(e.perNode, s.node)
	}
}

// errStale refuses a stream whose page was replaced or which arrived during
// shutdown; errFull one past the stream caps.
var (
	errStale = errors.New("the page changed; reconnect")
	errFull  = errors.New("too many open pages; this page refreshes every 30 seconds instead")
)

func (e *Events) subscribe(r *http.Request) (*subscriber, error) {
	node := nodeOf(r)
	e.mu.Lock()
	defer e.mu.Unlock()
	if epoch, ok := r.Context().Value(epochKey{}).(uint64); e.closed || (ok && epoch != e.epoch) {
		return nil, errStale
	}
	// A device at its cap gets the new stream and its oldest one ends: a
	// phone that slept may hold streams nobody reads until a heartbeat
	// write fails.
	if e.perNode[node] >= eventsPerNode {
		var oldest *subscriber
		for s := range e.subs {
			if s.node == node && (oldest == nil || s.seq < oldest.seq) {
				oldest = s
			}
		}
		e.endOneLocked(oldest, "replaced")
	} else if len(e.subs) >= eventsMax {
		return nil, errFull
	}
	e.seq++
	s := &subscriber{node: node, seq: e.seq, ping: make(chan struct{}, 1), end: make(chan struct{})}
	e.subs[s] = struct{}{}
	e.perNode[node]++
	return s, nil
}

func (e *Events) unsubscribe(s *subscriber) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.subs[s]; !ok {
		return // already ended by Reset or Close
	}
	delete(e.subs, s)
	e.perNode[s.node]--
	if e.perNode[s.node] <= 0 {
		delete(e.perNode, s.node)
	}
}

// events streams change pings to one page until the client goes away, the
// stream is reset, or the broker shuts down.
func (s *server) events(w http.ResponseWriter, r *http.Request) {
	sub, err := s.d.Events.subscribe(r)
	if err != nil {
		code := http.StatusTooManyRequests
		if err == errStale {
			code = http.StatusServiceUnavailable
		}
		apiError(w, code, err.Error())
		return
	}
	defer s.d.Events.unsubscribe(sub)
	rc := http.NewResponseController(w)
	// The server's read and write timeouts are sized for one request; a
	// stream lives as long as the page. Clear the read deadline the server
	// set on the connection and give each write its own.
	_ = rc.SetReadDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	send := func(block string) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(eventWrite))
		if _, err := io.WriteString(w, block); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	if !send("retry: 5000\n\n") {
		return
	}
	beat := time.NewTicker(eventHeartbeat)
	defer beat.Stop()
	// ended tells the page why the stream is closing (best effort).
	ended := func() { send("event: " + sub.why + "\ndata: \n\n") }
	for {
		select {
		case <-r.Context().Done():
			return
		case <-sub.end:
			ended()
			return
		case <-sub.ping:
			if !send("data: changed\n\n") {
				return
			}
			select { // let a burst of changes settle into one more ping
			case <-time.After(eventGap):
			case <-sub.end:
				ended()
				return
			case <-r.Context().Done():
				return
			}
		case <-beat.C:
			if !send(": ping\n\n") {
				return
			}
		}
	}
}
