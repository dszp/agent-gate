package web

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/approve"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/ghmint"
	"github.com/dszp/agent-gate/broker/internal/ghscope"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// ghLive is a GitHub-aware page whose snapshot and lock calls the test
// controls.
type ghLive struct {
	*env
	snap                  ghmint.Snapshot
	locked, changesLocked []string
	lockErr               error
	cfg                   *config.GitHub
}

func newGHLive(t *testing.T) *ghLive {
	t.Helper()
	l := &ghLive{cfg: &config.GitHub{ChangeDefault: 2 * time.Hour, ChangeMax: 12 * time.Hour, HelperFallback: "quit",
		Minters: map[string]config.GHMinter{"main": {Name: "main", Label: "GitHub: example", ClientID: "client-1", InstallationID: 12345678,
			Account: "example-org", AccountType: "Organization"}}}}
	l.env = newEnvWith(t, func(d *Deps) {
		d.Items.GitHub = l.cfg
		d.GitHub = func() ghmint.Snapshot { return l.snap }
		d.GHLock = func(id string) error { l.locked = append(l.locked, id); return l.lockErr }
		d.GHLockChange = func(id string) error { l.changesLocked = append(l.changesLocked, id); return l.lockErr }
	})
	return l
}

// ghRow adds a pending GitHub row as the broker builds it: a change request
// when window is set.
func (l *ghLive) ghRow(project, scope string, window time.Duration, noProject bool) store.Pending {
	l.t.Helper()
	sc, err := ghscope.Parse([]byte(scope))
	if err != nil {
		l.t.Fatal(err)
	}
	p := store.Pending{Kind: store.KindGHScope, Project: project, GHMinter: sc.Minter, GHScope: sc.Canonical(), Digest: sc.Digest(),
		Reason: "fix the workflow", Sensitive: true}
	if window > 0 {
		p.Kind, p.GHWindow, p.GHNoProject = store.KindGHChange, window, noProject
		p.Digest = ghscope.ChangeDigest(sc.Canonical(), sc.Minter, window)
	}
	return l.addPending(p)
}

const (
	ghProjectScope = `{"minter":"main","repositories":["site"],"permissions":{"contents":"write","pull_requests":"write"}}`
	ghChangeScope  = `{"minter":"main","repositories":["a","b","c","d","e","f","g","h","i","j","k"],"permissions":{"workflows":"write","contents":"write"}}`
)

type ghStateJSON struct {
	GitHub  *GHStateView `json:"github"`
	Pending []struct {
		ID    string         `json:"id"`
		Title string         `json:"title"`
		GH    *ghPendingView `json:"gh"`
	} `json:"pending"`
}

func (l *ghLive) ghState() ghStateJSON {
	l.t.Helper()
	var st ghStateJSON
	l.json(l.do(http.MethodGet, "/api/state", nil), http.StatusOK, &st)
	return st
}

func TestGHPendingView(t *testing.T) {
	l := newGHLive(t)
	row := l.ghRow("devhost:user", ghChangeScope, 3*time.Hour, true)
	st := l.ghState()
	if len(st.Pending) != 1 || st.Pending[0].GH == nil || st.Pending[0].Title != "No project" {
		t.Fatalf("pending = %+v", st.Pending)
	}
	g := st.Pending[0].GH
	if !g.Change || !g.NoProject || g.Digest != row.Digest || g.Problem != "" || g.Window != "3h" ||
		g.Minter != "main" || g.MinterLabel != "GitHub: example" || g.Account != "example-org" {
		t.Fatalf("gh = %+v", g)
	}
	want := []ghLine{{"11 repositories", ghscope.MarkManyRepos}, {"contents: write", ""}, {"workflows: write", ghscope.MarkPerChange}}
	for _, r := range strings.Split("abcdefghijk", "") {
		want = append(want, ghLine{Text: "repository " + r})
	}
	if !slices.Equal(g.Lines, want) {
		t.Fatalf("lines = %+v", g.Lines)
	}
	if last := g.Hours[len(g.Hours)-1]; last.Hours != 3 || !last.Default || slices.ContainsFunc(g.Hours, func(c hourChip) bool { return c.Hours > 3 }) {
		t.Fatalf("hours = %+v", g.Hours)
	}
	// change_max lowered since the request: the window offered follows it.
	l.cfg.ChangeMax = 2 * time.Hour
	if g = l.ghState().Pending[0].GH; g.Hours[len(g.Hours)-1].Hours != 2 {
		t.Fatalf("hours under a lower change_max = %+v", g.Hours)
	}
	// A removed minter leaves the row unapprovable.
	delete(l.cfg.Minters, "main")
	if g = l.ghState().Pending[0].GH; g.Problem == "" {
		t.Fatal("a row with no configured minter is approvable")
	}
}

func ghBegin(id, digest string, hours int) map[string]any {
	return map[string]any{"gh": map[string]any{id: map[string]any{"digest": digest, "hours": hours}}}
}

func TestGHBuildRejectsLongerWindow(t *testing.T) {
	l := newGHLive(t)
	l.withPasskey()
	row := l.ghRow("/work/site", ghChangeScope, 2*time.Hour, false)
	refused := func(sel map[string]any) {
		t.Helper()
		if w := l.do(http.MethodPost, "/api/begin", sel); w.Code != http.StatusBadRequest {
			t.Errorf("%v: status %d: %s", sel, w.Code, w.Body.String())
		}
	}
	refused(ghBegin(row.ID, row.Digest, 3))
	refused(ghBegin(row.ID, row.Digest, 0))
	refused(ghBegin(row.ID, "stale", 1))
	refused(map[string]any{"approve": []string{row.ID}})
	l.begin(ghBegin(row.ID, row.Digest, 1))
}

func TestGHApproveScopeAndRevoke(t *testing.T) {
	l := newGHLive(t)
	a := l.withPasskey()
	row := l.ghRow("/work/site", ghProjectScope, 0, false)
	if w := l.do(http.MethodPost, "/api/begin", ghBegin(row.ID, row.Digest, 1)); w.Code != http.StatusBadRequest {
		t.Fatalf("a scope took hours: %d", w.Code)
	}
	b := l.begin(ghBegin(row.ID, row.Digest, 0))
	if len(b.Summary) != 1 || b.Summary[0].Kind != "Approve" || !b.Summary[0].Sensitive || b.PRFSalt == "" {
		t.Fatalf("begin = %+v", b)
	}
	l.json(l.do(http.MethodPost, "/api/finish", a.finishBody(b.Challenge)), http.StatusOK, nil)
	p := l.applied[0].p
	want := approve.GHDecision{ID: row.ID, Kind: "scope", Project: "/work/site", Minter: "main", Digest: row.Digest}
	if p.Action != "approve" || len(p.GH) != 1 || p.GH[0] != want || !slices.Equal(p.Pending, []string{row.ID}) {
		t.Fatalf("payload = %+v", p)
	}

	if err := l.st.UpdateGH(func(s *store.GHState) error {
		s.Scopes = []store.GHScopeApproval{{Project: "/work/site", Minter: "main", Scope: row.GHScope, Digest: row.Digest}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	b = l.begin(map[string]any{"ghRevoke": []string{"/work/site"}})
	if len(b.Summary) != 1 || b.Summary[0].Kind != "Revoke" {
		t.Fatalf("revoke = %+v", b)
	}
	l.json(l.do(http.MethodPost, "/api/finish", a.finishBody(b.Challenge)), http.StatusOK, nil)
	if p = l.applied[1].p; p.Action != "revoke" || !slices.Equal(p.GHRevoke, []string{"/work/site"}) {
		t.Fatalf("payload = %+v", p)
	}
}

func (l *ghLive) seedState() {
	l.t.Helper()
	sc, err := ghscope.Parse([]byte(ghProjectScope))
	if err != nil {
		l.t.Fatal(err)
	}
	if err := l.st.UpdateGH(func(s *store.GHState) error {
		s.Scopes = []store.GHScopeApproval{{Project: "/work/site", Minter: "main", Scope: sc.Canonical(), Digest: sc.Digest()}}
		return nil
	}); err != nil {
		l.t.Fatal(err)
	}
	end := t0.Add(5 * time.Hour)
	l.snap = ghmint.Snapshot{
		Tokens: []store.GHToken{
			{ID: "ght_1", Minter: "main", Project: "/work/site", Mode: ghmint.ModeDaily, WindowEnd: end},
			{ID: "ght_2", Minter: "main", Project: "/work/site", Mode: ghmint.ModeChange, Change: "chg-1", WindowEnd: end},
		},
		Changes: []store.GHChange{{ID: "chg-1", Minter: "main", Until: end}, {ID: "chg-2", Minter: "main", Until: end, MintError: "mint_failed: refused"}},
		Minters: map[string]store.GHMinterStatus{"main": {OK: true, Account: "example-org", Checked: t0, Selection: "selected",
			Permissions: map[string]string{"metadata": "read", "contents": "write"}, LastMintError: "mint_failed: refused"}},
		AwaitingRevoke: 1,
	}
}

func TestGHStateView(t *testing.T) {
	// No minter and no record: no github key at all.
	e := newEnv(t)
	var raw map[string]json.RawMessage
	e.json(e.do(http.MethodGet, "/api/state", nil), http.StatusOK, &raw)
	if _, ok := raw["github"]; ok {
		t.Fatalf("github key present: %s", raw["github"])
	}

	l := newGHLive(t)
	l.seedState()
	g := l.ghState().GitHub
	if g == nil || g.Askpass || g.AwaitingRevoke != 1 || len(g.Tokens) != 2 || len(g.Changes) != 1 || len(g.Minters) != 1 || len(g.Scopes) != 1 {
		t.Fatalf("github = %+v", g)
	}
	if k := g.Tokens[0]; k.Title != "/work/site" || k.Kind != "daily" || k.Until != t0.Add(5*time.Hour).Format(time.RFC3339) {
		t.Fatalf("daily token = %+v", k)
	}
	if k := g.Tokens[1]; k.Title != "chg-1" || k.Kind != "change" {
		t.Fatalf("change token = %+v", k)
	}
	if c := g.Changes[0]; c.ID != "chg-2" || c.Error != "mint_failed: refused" {
		t.Fatalf("change = %+v", c)
	}
	if m := g.Minters[0]; m.Status != "verified" || m.Account != "example-org" || m.Selection != "selected" || m.LastMintError == "" ||
		!slices.Equal(m.Permissions, []string{"contents: write", "metadata: read"}) {
		t.Fatalf("minter = %+v", m)
	}
	if s := g.Scopes[0]; s.Project != "/work/site" || s.Account != "example-org" || len(s.Lines) != 3 {
		t.Fatalf("scope = %+v", s)
	}
	l.cfg.HelperFallback = "askpass"
	if !l.ghState().GitHub.Askpass {
		t.Fatal("askpass not reported")
	}
	// The section removed with records left: still listed, so still lockable.
	l.cfg.Minters = nil
	if g = l.ghState().GitHub; g == nil || len(g.Tokens) != 2 {
		t.Fatalf("records hidden with no minter: %+v", g)
	}
}

func TestGHLock(t *testing.T) {
	l := newGHLive(t)
	l.seedState()
	lock := func(kind, what string) int {
		return l.do(http.MethodPost, "/api/lock", map[string]string{"kind": kind, "what": what}).Code
	}
	for _, c := range []struct {
		kind, what string
		want       int
	}{
		{"gh", "ght_1", http.StatusOK}, {"gh", "", http.StatusOK}, {"gh", "ght_9", http.StatusBadRequest},
		{"gh-change", "chg-2", http.StatusOK}, {"gh-change", "", http.StatusBadRequest}, {"gh-change", "chg-9", http.StatusBadRequest},
	} {
		if got := lock(c.kind, c.what); got != c.want {
			t.Errorf("lock %s %q: %d, want %d", c.kind, c.what, got, c.want)
		}
	}
	if !slices.Equal(l.locked, []string{"ght_1", ""}) || !slices.Equal(l.changesLocked, []string{"chg-2"}) {
		t.Fatalf("locked %q, changes %q", l.locked, l.changesLocked)
	}
	l.lockErr = &ghmint.Error{Word: "mint_failed", Detail: "GitHub refused the revoke"}
	if got := lock("gh", "ght_1"); got != http.StatusBadGateway {
		t.Fatalf("failed lock: %d", got)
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
