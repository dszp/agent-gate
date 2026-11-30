package notify

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

var t0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

const testToken = "tok-TEST-0000"

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type server struct {
	*httptest.Server
	mu    sync.Mutex
	posts []url.Values
	reply func(w http.ResponseWriter)
}

func newServer(t *testing.T) *server {
	s := &server{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		v, _ := url.ParseQuery(string(b))
		s.mu.Lock()
		s.posts = append(s.posts, v)
		reply := s.reply
		s.mu.Unlock()
		if r.Method != http.MethodPost {
			t.Errorf("method = %s", r.Method)
		}
		if reply != nil {
			reply(w)
			return
		}
		w.Write([]byte(`{"status":1,"request":"x"}`))
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *server) got() []url.Values {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]url.Values(nil), s.posts...)
}

func newP(t *testing.T) (*Pushover, *server, *fakeClock) {
	s := newServer(t)
	c := &fakeClock{t: t0}
	return &Pushover{
		Endpoint: s.URL,
		Token:    func() ([]byte, error) { return []byte(testToken), nil },
		User:     "user-TEST",
		Clock:    c,
	}, s, c
}

func TestPendingPostsFields(t *testing.T) {
	p, s, _ := newP(t)
	if err := p.Pending("/work/demo-proj", "op://vault/item", "needs db creds", "https://gate.example/a", false); err != nil {
		t.Fatal(err)
	}
	g := s.got()
	if len(g) != 1 {
		t.Fatalf("posts = %d", len(g))
	}
	v := g[0]
	if v.Get("token") != testToken || v.Get("user") != "user-TEST" {
		t.Errorf("auth fields wrong: %v", v)
	}
	if v.Get("title") != "opgate: demo-proj" {
		t.Errorf("title = %q", v.Get("title"))
	}
	if v.Get("message") != "op://vault/item\nReason: needs db creds" {
		t.Errorf("message = %q", v.Get("message"))
	}
	if v.Get("url") != "https://gate.example/a" || v.Get("url_title") != "Open opgate" {
		t.Errorf("url fields = %q %q", v.Get("url"), v.Get("url_title"))
	}
	if v.Get("priority") != "0" {
		t.Errorf("priority = %q", v.Get("priority"))
	}
}

func TestCoalescePerProject(t *testing.T) {
	p, s, c := newP(t)
	call := func(proj string) {
		t.Helper()
		if err := p.Pending(proj, "w", "r", "u", false); err != nil {
			t.Fatal(err)
		}
	}
	call("/a/one")
	c.Advance(30 * time.Second)
	call("/a/one")
	if n := len(s.got()); n != 1 {
		t.Fatalf("same project within 60s: posts = %d, want 1", n)
	}
	call("/a/two")
	if n := len(s.got()); n != 2 {
		t.Fatalf("other project: posts = %d, want 2", n)
	}
	c.Advance(31 * time.Second) // 61s since one's first send
	call("/a/one")
	g := s.got()
	if len(g) != 3 {
		t.Fatalf("after 60s: posts = %d, want 3", len(g))
	}
	// the counter is global: the next allowed send (project two) reports it
	if !strings.Contains(g[1].Get("message"), "(+1 more)") {
		t.Errorf("coalesced call not summarized: %q", g[1].Get("message"))
	}
	if strings.Contains(g[2].Get("message"), "more)") {
		t.Errorf("summary repeated: %q", g[2].Get("message"))
	}
}

func TestWaitingHighPriority(t *testing.T) {
	p, s, _ := newP(t)
	p.Pending("/a/one", "w", "r", "u", false)
	if err := p.Pending("/a/one", "w2", "r2", "u", true); err != nil {
		t.Fatal(err)
	}
	g := s.got()
	if len(g) != 2 {
		t.Fatalf("waiting must bypass coalescing: posts = %d", len(g))
	}
	if g[1].Get("priority") != "1" {
		t.Errorf("priority = %q", g[1].Get("priority"))
	}
	for _, k := range []string{"retry", "expire"} {
		if g[1].Has(k) {
			t.Errorf("unexpected %s on priority 1", k)
		}
	}
}

func TestNoTokenNoop(t *testing.T) {
	for name, fn := range map[string]func() ([]byte, error){
		"error": func() ([]byte, error) { return nil, errors.New("sealed") },
		"empty": func() ([]byte, error) { return []byte{}, nil },
	} {
		t.Run(name, func(t *testing.T) {
			p, s, _ := newP(t)
			p.Token = fn
			if err := p.Pending("/a/one", "w", "r", "u", true); !errors.Is(err, ErrNoToken) {
				t.Fatalf("err = %v, want ErrNoToken", err)
			}
			if n := len(s.got()); n != 0 {
				t.Fatalf("posts = %d", n)
			}
		})
	}
}

func TestGlobalRateLimit(t *testing.T) {
	p, s, c := newP(t)
	for i := 0; i < 15; i++ {
		if err := p.Pending(fmt.Sprintf("/w/proj%d", i), "w", "r", "u", false); err != nil {
			t.Fatal(err)
		}
		c.Advance(3 * time.Second)
	}
	if n := len(s.got()); n != 10 {
		t.Fatalf("posts = %d, want 10", n)
	}
	c.Advance(10 * time.Minute)
	if err := p.Pending("/w/later", "w", "r", "u", false); err != nil {
		t.Fatal(err)
	}
	g := s.got()
	if len(g) != 11 {
		t.Fatalf("posts = %d, want 11", len(g))
	}
	if !strings.Contains(g[10].Get("message"), "(+5 more)") {
		t.Errorf("message = %q", g[10].Get("message"))
	}
	// counter resets after being reported
	c.Advance(2 * time.Minute)
	p.Pending("/w/again", "w", "r", "u", false)
	if m := s.got()[11].Get("message"); strings.Contains(m, "more)") {
		t.Errorf("stale summary: %q", m)
	}
}

func TestWaitingCountsAgainstGlobalLimit(t *testing.T) {
	p, s, _ := newP(t)
	for i := 0; i < 12; i++ {
		p.Pending("/w/same", "w", "r", "u", true)
	}
	if n := len(s.got()); n != 10 {
		t.Fatalf("posts = %d, want 10", n)
	}
}

func TestTokenAbsentFromErrors(t *testing.T) {
	p, s, _ := newP(t)
	s.reply = func(w http.ResponseWriter) {
		w.WriteHeader(400)
		w.Write([]byte(`{"status":0,"errors":["user identifier is invalid","application token is invalid"],"token":"` + testToken + `"}`))
	}
	err := p.Pending("/a/one", "w", "r", "u", false)
	if err == nil {
		t.Fatal("want error")
	}
	if strings.Contains(err.Error(), testToken) {
		t.Errorf("token leaked: %v", err)
	}
	for _, want := range []string{"400", "user identifier is invalid", "application token is invalid"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
}

func TestStatusZeroOn200IsError(t *testing.T) {
	p, s, _ := newP(t)
	s.reply = func(w http.ResponseWriter) { w.Write([]byte(`{"status":0,"errors":["nope"]}`)) }
	if err := p.Pending("/a/one", "w", "r", "u", false); err == nil {
		t.Fatal("want error")
	}
}

func TestFailedSendKeepsDroppedCount(t *testing.T) {
	p, s, c := newP(t)
	p.Pending("/a/one", "w", "r", "u", false)
	p.Pending("/a/one", "w", "r", "u", false) // coalesced, counted
	c.Advance(61 * time.Second)
	s.mu.Lock()
	s.reply = func(w http.ResponseWriter) { w.WriteHeader(500) }
	s.mu.Unlock()
	if err := p.Pending("/a/one", "w", "r", "u", false); err == nil {
		t.Fatal("want error")
	}
	s.mu.Lock()
	s.reply = nil
	s.mu.Unlock()
	c.Advance(61 * time.Second)
	p.Pending("/a/one", "w", "r", "u", false)
	g := s.got()
	if m := g[len(g)-1].Get("message"); !strings.Contains(m, "(+1 more)") {
		t.Errorf("count lost after failure: %q", m)
	}
}

func TestRedirectNotFollowed(t *testing.T) {
	var hits int32
	var mu sync.Mutex
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		w.Write([]byte(`{"status":1}`))
	}))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	p, _, _ := newP(t)
	p.Endpoint = redir.URL
	if err := p.Pending("/a/one", "w", "r", "u", false); err == nil {
		t.Error("redirect response must be an error")
	}
	mu.Lock()
	defer mu.Unlock()
	if hits != 0 {
		t.Errorf("redirect target hit %d times", hits)
	}
}

func TestBidiAndControlStripped(t *testing.T) {
	p, s, _ := newP(t)
	p.Pending("/w/pro‮ject\x07", "wh⁦at\x00", "re‏ason\nline2", "u", false)
	v := s.got()[0]
	for _, f := range []string{"title", "message"} {
		for _, r := range v.Get(f) {
			if r == '‮' || r == '⁦' || r == '‏' || r == 0 || r == 7 {
				t.Errorf("%s contains %U", f, r)
			}
		}
	}
	if v.Get("title") != "opgate: project" {
		t.Errorf("title = %q", v.Get("title"))
	}
	if v.Get("message") != "what\nReason: reason line2" {
		t.Errorf("message = %q", v.Get("message"))
	}
}

func TestTruncation(t *testing.T) {
	p, s, _ := newP(t)
	long := strings.Repeat("é", 3000)
	p.Pending("/w/"+long, long, long, "u", false)
	v := s.got()[0]
	if n := utf8.RuneCountInString(v.Get("title")); n > 100 {
		t.Errorf("title runes = %d", n)
	}
	if n := utf8.RuneCountInString(v.Get("message")); n > 1024 || n < 1000 {
		t.Errorf("message runes = %d", n)
	}
	if !utf8.ValidString(v.Get("title")) || !utf8.ValidString(v.Get("message")) {
		t.Error("invalid utf8")
	}
	if !strings.Contains(v.Get("message"), "Reason: ") {
		// reason may be cut entirely only if 'what' fills the budget; both are long, so allow
		t.Log("reason truncated away (acceptable)")
	}
}

func TestSummaryFitsWithinLimit(t *testing.T) {
	p, s, c := newP(t)
	p.Pending("/a/one", "w", "r", "u", false)
	p.Pending("/a/one", "w", "r", "u", false)
	c.Advance(61 * time.Second)
	long := strings.Repeat("x", 2000)
	p.Pending("/a/one", long, long, "u", false)
	m := s.got()[1].Get("message")
	if utf8.RuneCountInString(m) > 1024 || !strings.HasSuffix(m, "(+1 more)") {
		t.Errorf("len=%d suffix=%q", utf8.RuneCountInString(m), m[len(m)-12:])
	}
}

func TestExpiring(t *testing.T) {
	p, s, _ := newP(t)
	at := t0.Add(5 * time.Minute)
	if err := p.Expiring("demo grant", at, "https://gate.example/g"); err != nil {
		t.Fatal(err)
	}
	v := s.got()[0]
	if !strings.Contains(v.Get("message"), "demo grant") || !strings.Contains(v.Get("message"), "2026-01-02T03:09:05Z") {
		t.Errorf("message = %q", v.Get("message"))
	}
	if v.Get("priority") != "0" || v.Get("url") != "https://gate.example/g" {
		t.Errorf("fields = %v", v)
	}
}

func TestConcurrentSafe(t *testing.T) {
	p, _, _ := newP(t)
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			p.Pending(fmt.Sprintf("/w/p%d", i%5), "w", "r", "u", i%7 == 0)
		}(i)
	}
	wg.Wait()
}
