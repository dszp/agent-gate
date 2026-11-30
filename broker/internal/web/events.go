package web

import (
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
}

type subscriber struct {
	node string
	ping chan struct{} // buffered 1: pings that arrive together merge
	end  chan struct{} // closed by Reset or Close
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
	e.endLocked()
}

// Close ends every open stream and refuses new ones (shutdown).
func (e *Events) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.closed = true
	e.endLocked()
}

func (e *Events) endLocked() {
	for s := range e.subs {
		close(s.end)
		delete(e.subs, s)
		e.perNode[s.node]--
		if e.perNode[s.node] <= 0 {
			delete(e.perNode, s.node)
		}
	}
}

func (e *Events) subscribe(node string) (*subscriber, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || len(e.subs) >= eventsMax || e.perNode[node] >= eventsPerNode {
		return nil, false
	}
	s := &subscriber{node: node, ping: make(chan struct{}, 1), end: make(chan struct{})}
	e.subs[s] = struct{}{}
	e.perNode[node]++
	return s, true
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
	sub, ok := s.d.Events.subscribe(nodeOf(r))
	if !ok {
		apiError(w, http.StatusTooManyRequests, "too many open pages; this page refreshes every 30 seconds instead")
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
	for {
		select {
		case <-r.Context().Done():
			return
		case <-sub.end:
			return
		case <-sub.ping:
			if !send("data: changed\n\n") {
				return
			}
			select { // let a burst of changes settle into one more ping
			case <-time.After(eventGap):
			case <-sub.end:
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
