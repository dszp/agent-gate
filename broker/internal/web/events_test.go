package web

import (
	"bufio"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// stream opens /api/events on srv as the page would and returns its reader
// once the response headers arrived.
func (e *env) stream(srv *httptest.Server) (*http.Response, *bufio.Reader) {
	e.t.Helper()
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/api/events", nil)
	if err != nil {
		e.t.Fatal(err)
	}
	req.Host = testRP
	resp, err := srv.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { resp.Body.Close() })
	return resp, bufio.NewReader(resp.Body)
}

// next reads one server-sent event block (up to the blank line).
func next(t *testing.T, r *bufio.Reader) string {
	t.Helper()
	got := make(chan string, 1)
	go func() {
		var b strings.Builder
		for {
			line, err := r.ReadString('\n')
			b.WriteString(line)
			if err != nil || line == "\n" {
				got <- b.String()
				return
			}
		}
	}()
	select {
	case s := <-got:
		return s
	case <-time.After(3 * time.Second):
		t.Fatal("no event within 3s")
		return ""
	}
}

func newEventsEnv(t *testing.T) (*env, *Events, *httptest.Server) {
	t.Helper()
	ev := NewEvents()
	e := newEnvWith(t, func(d *Deps) { d.Events = ev })
	srv := httptest.NewServer(e.h)
	t.Cleanup(srv.Close)
	return e, ev, srv
}

func TestEventsRefuseNodeNotAllowed(t *testing.T) {
	e, _, srv := newEventsEnv(t)
	e.node = "nodeSomeoneElse"
	resp, _ := e.stream(srv)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d, want 403", resp.StatusCode)
	}
}

func TestEventsPingOnChangeWithoutState(t *testing.T) {
	e, ev, srv := newEventsEnv(t)
	e.addPending(refPending("example", ref(itemID, "password"), "secret-looking reason"))
	resp, r := e.stream(srv)
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("status %d, type %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if first := next(t, r); !strings.HasPrefix(first, "retry: ") {
		t.Fatalf("first block %q", first)
	}
	ev.Notify()
	got := next(t, r)
	if got != "data: changed\n\n" {
		t.Fatalf("ping %q", got)
	}
	if strings.Contains(got, "example") || strings.Contains(got, "reason") {
		t.Fatal("event carried state")
	}
}

func TestEventsHeartbeat(t *testing.T) {
	old := eventHeartbeat
	eventHeartbeat = 50 * time.Millisecond
	t.Cleanup(func() { eventHeartbeat = old })
	e, _, srv := newEventsEnv(t)
	_, r := e.stream(srv)
	next(t, r) // retry
	if got := next(t, r); got != ": ping\n\n" {
		t.Fatalf("heartbeat %q", got)
	}
}

func TestEventsCapPerNodeAndTotal(t *testing.T) {
	e, _, srv := newEventsEnv(t)
	open := func(node string) int {
		t.Helper()
		e.node = node
		resp, r := e.stream(srv)
		if resp.StatusCode == http.StatusOK {
			next(t, r) // the stream is registered once its first block arrives
		}
		return resp.StatusCode
	}
	e.h.(*server).allowed["n2"], e.h.(*server).allowed["n3"], e.h.(*server).allowed["n4"], e.h.(*server).allowed["n5"] = true, true, true, true
	for i := 0; i < eventsPerNode; i++ {
		if code := open(goodNode); code != http.StatusOK {
			t.Fatalf("stream %d: %d", i, code)
		}
	}
	if code := open(goodNode); code != http.StatusOK {
		t.Fatalf("third stream from one node (replaces its oldest): %d", code)
	}
	for _, n := range []string{"n2", "n3", "n4"} {
		for i := 0; i < eventsPerNode; i++ {
			if code := open(n); code != http.StatusOK {
				t.Fatalf("%s stream %d: %d", n, i, code)
			}
		}
	}
	if code := open("n5"); code != http.StatusTooManyRequests {
		t.Fatalf("stream past the total cap: %d", code)
	}
}

func TestEventsCloseEndsStreamsAndRefusesNew(t *testing.T) {
	e, ev, srv := newEventsEnv(t)
	_, r := e.stream(srv)
	next(t, r)
	ev.Close()
	next(t, r) // the reset event
	ended := make(chan error, 1)
	go func() {
		_, err := r.ReadString('\n')
		ended <- err
	}()
	select {
	case err := <-ended:
		if err == nil {
			t.Fatal("stream still open after Close")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stream not closed")
	}
	if resp, _ := e.stream(srv); resp.StatusCode == http.StatusOK {
		t.Fatal("new stream accepted after Close")
	}
}

func TestEventsResetFreesSlots(t *testing.T) {
	e, ev, srv := newEventsEnv(t)
	for i := 0; i < eventsPerNode; i++ {
		_, r := e.stream(srv)
		next(t, r)
	}
	ev.Reset()
	deadline := time.Now().Add(3 * time.Second)
	for {
		resp, _ := e.stream(srv)
		if resp.StatusCode == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("slots not freed after Reset: %d", resp.StatusCode)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The daemon's http.Server has read and write timeouts far shorter than a
// page stays open; the stream must outlive both.
func TestEventsOutliveServerTimeouts(t *testing.T) {
	ev := NewEvents()
	e := newEnvWith(t, func(d *Deps) { d.Events = ev })
	srv := httptest.NewUnstartedServer(e.h)
	srv.Config.ReadTimeout = 150 * time.Millisecond
	srv.Config.WriteTimeout = 150 * time.Millisecond
	srv.Start()
	t.Cleanup(srv.Close)
	_, r := e.stream(srv)
	next(t, r)
	time.Sleep(500 * time.Millisecond)
	ev.Notify()
	if got := next(t, r); got != "data: changed\n\n" {
		t.Fatalf("after the server timeouts: %q", got)
	}
}

// A stream request checked by a page that a reload has since replaced is
// refused, even though it subscribes after the reload's Reset.
func TestEventsRefuseStaleEpoch(t *testing.T) {
	ev := NewEvents()
	e := newEnvWith(t, func(d *Deps) { d.Events = ev })
	stale := ev.Epoch()
	ev.Reset() // the reload swapped the page
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.h.ServeHTTP(w, WithEventsEpoch(r, stale))
	}))
	t.Cleanup(srv.Close)
	if resp, _ := e.stream(srv); resp.StatusCode == http.StatusOK {
		t.Fatal("stream admitted under a stale epoch")
	}
	current := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.h.ServeHTTP(w, WithEventsEpoch(r, ev.Epoch()))
	}))
	t.Cleanup(current.Close)
	if resp, _ := e.stream(current); resp.StatusCode != http.StatusOK {
		t.Fatalf("current epoch refused: %d", resp.StatusCode)
	}
}

// A device at its stream cap gets the new stream; its oldest one ends (a
// sleeping phone's dead streams must not lock the page out of pushes).
func TestEventsReplaceOldestStreamAtNodeCap(t *testing.T) {
	e, _, srv := newEventsEnv(t)
	_, oldest := e.stream(srv)
	next(t, oldest)
	for i := 1; i < eventsPerNode; i++ {
		_, r := e.stream(srv)
		next(t, r)
	}
	resp, r := e.stream(srv)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("new stream at the node cap: %d", resp.StatusCode)
	}
	next(t, r)
	if got := next(t, oldest); got != "event: replaced\ndata: \n\n" {
		t.Fatalf("evicted stream got %q, want a replaced event", got)
	}
	ended := make(chan error, 1)
	go func() { _, err := oldest.ReadString('\n'); ended <- err }()
	select {
	case err := <-ended:
		if err == nil {
			t.Fatal("oldest stream still open")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("oldest stream not ended")
	}
}

// Reset and Close tell the page why its stream ended, so only a reload
// discards prefetched challenges.
func TestEventsResetAndCloseSendResetEvent(t *testing.T) {
	for name, end := range map[string]func(*Events){"Reset": (*Events).Reset, "Close": (*Events).Close} {
		t.Run(name, func(t *testing.T) {
			e, ev, srv := newEventsEnv(t)
			_, r := e.stream(srv)
			next(t, r)
			end(ev)
			if got := next(t, r); got != "event: reset\ndata: \n\n" {
				t.Fatalf("got %q", got)
			}
		})
	}
}
