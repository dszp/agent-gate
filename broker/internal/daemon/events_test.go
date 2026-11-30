package daemon

import (
	"bufio"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/web"
)

func readBlock(t *testing.T, r *bufio.Reader) (string, error) {
	t.Helper()
	type res struct {
		s   string
		err error
	}
	got := make(chan res, 1)
	go func() {
		var b strings.Builder
		for {
			line, err := r.ReadString('\n')
			b.WriteString(line)
			if err != nil || line == "\n" {
				got <- res{b.String(), err}
				return
			}
		}
	}()
	select {
	case x := <-got:
		return x.s, x.err
	case <-time.After(5 * time.Second):
		t.Fatal("no event block within 5s")
		return "", nil
	}
}

// A new pending request pings an open page; an open stream holds no lock a
// reload needs, and the reload ends it so the page reconnects under the new
// configuration.
func TestEventStreamPingsAndDoesNotBlockReload(t *testing.T) {
	f := newFixture(t)
	f.b.whoIs = func(string) (string, error) { return "example-node", nil }
	page, err := f.b.makePage(f.b.cfg, f.b.items)
	if err != nil {
		t.Fatal(err)
	}
	f.b.page = page
	srv := httptest.NewServer(http.HandlerFunc(f.b.servePage))
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/events", nil)
	req.Host = testHost
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("events: %d", resp.StatusCode)
	}
	r := bufio.NewReader(resp.Body)
	if b, _ := readBlock(t, r); !strings.HasPrefix(b, "retry:") {
		t.Fatalf("first block %q", b)
	}
	wantWord(t, <-f.request(testRef, 0), "not_approved")
	if b, _ := readBlock(t, r); b != "data: changed\n\n" {
		t.Fatalf("ping %q", b)
	}
	oldPage, oldEpoch := f.b.page, f.b.events.Epoch()
	done := make(chan AdminResponse, 1)
	go func() { done <- f.adminRPC(0, AdminRequest{Op: "reload"}) }()
	select {
	case res := <-done:
		if res.Code != 0 {
			t.Fatalf("reload: %+v", res)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reload blocked by an open event stream")
	}
	for {
		if _, err := readBlock(t, r); err != nil {
			break // the reload ended the stream
		}
	}
	// A stream request that read the page before the reload and subscribes
	// after it is refused, not left running under the old configuration.
	late := httptest.NewRequest(http.MethodGet, "https://"+testHost+"/api/events", nil)
	late.RemoteAddr = "100.64.0.9:41000"
	w := httptest.NewRecorder()
	oldPage.ServeHTTP(w, web.WithEventsEpoch(late, oldEpoch))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("stale stream: %d %s", w.Code, w.Body.String())
	}
}
