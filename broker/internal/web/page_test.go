package web

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/ghmint"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// page drives static/app.js in Node (testdata/page.mjs) against this env's
// handler over real HTTP. Tests skip when node is not installed.
type page struct {
	t      *testing.T
	in     io.WriteCloser
	out    *bufio.Scanner
	begins atomic.Int32
}

type barView struct {
	Shown           bool     `json:"shown"`
	List            string   `json:"list"`
	ApproveDisabled bool     `json:"approveDisabled"`
	ApproveText     string   `json:"approveText"`
	Notice          string   `json:"notice"`
	Msg             string   `json:"msg"`
	Errors          []string `json:"errors"`
}

func (e *env) page() *page {
	e.t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		e.t.Skip("node is not installed")
	}
	p := &page{t: e.t}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The page's checks expect the tailnet host, a tailnet peer and
		// the configured origin; Node's fetch cannot set Host itself.
		r.Host = testRP
		r.RemoteAddr = "100.64.0.9:41000"
		r.Header.Set("User-Agent", iPhoneUA)
		if r.Method == http.MethodPost {
			r.Header.Set("Origin", testOrigin)
		}
		if r.URL.Path == "/api/begin" {
			p.begins.Add(1)
		}
		e.h.ServeHTTP(w, r)
	}))
	e.t.Cleanup(srv.Close)
	cmd := exec.Command(node, "testdata/page.mjs", "static/app.js", srv.URL)
	if p.in, err = cmd.StdinPipe(); err != nil {
		e.t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		e.t.Fatal(err)
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() {
		p.in.Close()
		done := make(chan struct{})
		go func() { cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			cmd.Process.Kill()
		}
		if s := stderr.String(); s != "" {
			e.t.Logf("node stderr: %s", s)
		}
	})
	p.out = bufio.NewScanner(stdout)
	p.out.Buffer(make([]byte, 1<<20), 1<<20)
	return p
}

func (p *page) send(cmd string) []byte {
	p.t.Helper()
	if _, err := io.WriteString(p.in, cmd+"\n"); err != nil {
		p.t.Fatal(err)
	}
	if !p.out.Scan() {
		p.t.Fatalf("page exited during %q: %v", cmd, p.out.Err())
	}
	return p.out.Bytes()
}

func (p *page) bar() barView {
	p.t.Helper()
	var b barView
	if err := json.Unmarshal(p.send("bar"), &b); err != nil {
		p.t.Fatal(err)
	}
	if !p.out.Scan() { // the "done" line after bar
		p.t.Fatal("page exited after bar")
	}
	if len(b.Errors) > 0 {
		p.t.Fatalf("page errors: %s", strings.Join(b.Errors, "\n"))
	}
	return b
}

// The sticky bar's summary comes from /api/begin, while the card is redrawn
// from every /api/state. A label that reaches the names cache after the
// page prefetched its approval (the display worker fills labels in the
// background; an item just moved into a vault resolves later) must reach
// the summary too, and the settle wait must run again over the new text.
func TestSummaryFollowsLateLabel(t *testing.T) {
	e := newEnvWith(t, func(d *Deps) { d.Config.ApproveSettle = time.Second })
	e.withPasskey()
	e.addPending(refPending("/home/example/proj", ref(itemID, "password"), "deploy"))
	p := e.page()

	p.send("wait 1500")
	first := p.bar()
	if !first.Shown || !strings.Contains(first.List, unresolved) {
		t.Fatalf("first summary: %+v", first)
	}
	if n := p.begins.Load(); n != 1 {
		t.Fatalf("begins before the label: %d", n)
	}

	if err := e.st.SetNames(store.NameCache{
		Vaults: map[string]string{vaultID: "Example Vault"},
		Items:  map[string]string{vaultID + "/" + itemID + "/password": "Example Item / password"},
	}); err != nil {
		t.Fatal(err)
	}
	p.send("refresh")
	p.send("wait 700")
	second := p.bar()
	if !strings.Contains(second.List, "Example Vault / Example Item / password") || strings.Contains(second.List, unresolved) {
		t.Fatalf("summary after the label arrived: %q", second.List)
	}
	if n := p.begins.Load(); n != 2 {
		t.Fatalf("begins after the label: %d", n)
	}
	if !second.ApproveDisabled {
		t.Fatal("Approve was live at once over a changed summary")
	}
	p.send("wait 1200")
	if b := p.bar(); b.ApproveDisabled {
		t.Fatalf("Approve still held after the settle wait: %+v", b)
	}

	// A refresh that changes nothing displayed keeps the prepared approval.
	p.send("refresh")
	p.send("wait 700")
	if b := p.bar(); b.ApproveDisabled {
		t.Fatalf("an unchanged refresh held Approve: %+v", b)
	}
	if n := p.begins.Load(); n != 2 {
		t.Fatalf("an unchanged refresh asked for a new approval: %d begins", n)
	}
}

// app.js renders the GitHub rows and sections and sends the owner's choice.
func TestPageGitHub(t *testing.T) {
	sent := make(chan string, 16)
	l := newGHLive(t)
	l.withPasskey()
	l.seedState()
	l.cfg.HelperFallback = "askpass"
	row := l.ghRow("devhost:user", ghChangeScope, 3*time.Hour, true)
	inner := l.h
	l.h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/begin" {
			body, _ := io.ReadAll(r.Body)
			sent <- string(body)
			r.Body = io.NopCloser(strings.NewReader(string(body)))
		}
		inner.ServeHTTP(w, r)
	})
	p := l.page()
	p.send("wait 1500")

	section := func(id string, want ...string) {
		t.Helper()
		var v struct {
			Hidden bool     `json:"hidden"`
			Text   string   `json:"text"`
			Errors []string `json:"errors"`
		}
		if err := json.Unmarshal(p.send("section "+id), &v); err != nil {
			t.Fatal(err)
		}
		p.out.Scan() // the "done" line
		if len(v.Errors) > 0 || v.Hidden {
			t.Fatalf("%s: %+v", id, v)
		}
		for _, w := range want {
			if !strings.Contains(v.Text, w) {
				t.Errorf("%s lacks %q: %s", id, w, v.Text)
			}
		}
	}
	section("pending", "GitHub change token", "fix the workflow", "No project", "example-org", "per-change", "many-repos", "repository k", "3h")
	section("status", "askpass", "GitHub", "Change chg-1", "Change chg-2", "awaiting revoke")
	section("gh-scopes", "/work/site", "contents: write", "Revoke")
	section("gh-minters", "GitHub: example", "verified", "Repositories: selected", "Permissions: contents: write", "Last mint failure")
	if b := p.bar(); !strings.Contains(b.List, "Window 3h") {
		t.Fatalf("summary = %q", b.List)
	}

	p.send("click pending 1h")
	p.send("wait 1500")
	if b := p.bar(); !strings.Contains(b.List, "Window 1h") {
		t.Fatalf("summary after picking 1h = %q", b.List)
	}
	var last string
	for len(sent) > 0 {
		last = <-sent
	}
	var got struct {
		GH map[string]ghSel `json:"gh"`
	}
	if err := json.Unmarshal([]byte(last), &got); err != nil || got.GH[row.ID] != (ghSel{Hours: 1, Digest: row.Digest}) {
		t.Fatalf("begin body %q: %v", last, err)
	}
	b := l.begin(json.RawMessage(last))
	if !strings.Contains(b.Payload, `"window_ns":3600000000000`) || !strings.Contains(b.Payload, `"id":"`+row.ID+`"`) {
		t.Fatalf("payload = %s", b.Payload)
	}
}

// A busy Status folds its GitHub tokens behind one line, and the approved
// GitHub scopes heading carries the count while the section is folded.
func TestPageFoldsLongGitHubLists(t *testing.T) {
	l := newGHLive(t)
	l.withPasskey()
	l.seedState()
	end := t0.Add(5 * time.Hour)
	for i := 0; i < 6; i++ {
		l.snap.Tokens = append(l.snap.Tokens, store.GHToken{ID: fmt.Sprintf("ght_x%d", i), Minter: "main",
			Project: fmt.Sprintf("/work/p%d", i), Mode: ghmint.ModeDaily, WindowEnd: end})
	}
	p := l.page()
	p.send("wait 1500")

	read := func(cmd string) string {
		t.Helper()
		var v struct {
			Text   string   `json:"text"`
			Errors []string `json:"errors"`
		}
		if err := json.Unmarshal(p.send(cmd), &v); err != nil {
			t.Fatal(err)
		}
		p.out.Scan() // the "done" line
		if len(v.Errors) > 0 {
			t.Fatalf("%s: %v", cmd, v.Errors)
		}
		return v.Text
	}
	if got := read("section status"); !strings.Contains(got, "8 live tokens, 1 change without one · 1 needs attention") || !strings.Contains(got, "/work/p5") {
		t.Errorf("status: %s", got)
	}
	if got := read("text gh-scopes-title"); got != "Approved GitHub scopes — 1" {
		t.Errorf("gh-scopes heading: %q", got)
	}
}
