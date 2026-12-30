package daemon

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/ghscope"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// ghRequest asks for a per-change token from the project, with the scope
// on stdin.
func ghRequest(f *fixture, minter, hours, scope string) rpc.Resp {
	return f.send(rpc.Req{Op: "gh-request", Args: []string{minter, hours}, Stdin: []byte(scope)})
}

// ghRequestApproved queues a two-hour change for the project and approves
// it, returning its ID.
func ghRequestApproved(t *testing.T, f *fixture) string {
	t.Helper()
	r := ghRequest(f, "personal", "2", ghChangeScope)
	wantWord(t, r, "not_approved")
	var row store.Pending
	for _, p := range ghRows(f, store.KindGHChange) {
		if p.ID == r.RequestID {
			row = p
		}
	}
	if row.ID == "" {
		t.Fatalf("no change row for %s", r.RequestID)
	}
	ghApprove(t, f, row)
	return row.ID
}

// ghCallAs sends req as uid, from the project when withManifest is set and
// from outside any project otherwise.
func ghCallAs(t *testing.T, f *fixture, uid int, req rpc.Req, withManifest bool) rpc.Resp {
	t.Helper()
	var mf *os.File
	if withManifest {
		var err error
		if mf, err = os.Open(f.manifest); err != nil {
			t.Fatal(err)
		}
		defer mf.Close()
		if req.ProjectLabel == "" {
			req.ProjectLabel = "/example"
		}
	}
	if req.Reason == "" {
		req.Reason = "example reason"
	}
	resp, commit := f.b.Handle(context.Background(), audit.Caller{UID: uid}, req, mf)
	if commit != nil {
		commit(resp.OK)
	}
	return resp
}

func TestGHRequestQueuesChange(t *testing.T) {
	f, _ := ghScopeFixture(t, ghProjectScope)
	r := ghRequest(f, "personal", "", ghChangeScope)
	wantWord(t, r, "not_approved")
	rows := ghRows(f, store.KindGHChange)
	if len(rows) != 1 || rows[0].ID != r.RequestID || rows[0].Project != "/example" || rows[0].GHNoProject ||
		rows[0].GHWindow != 2*time.Hour || rows[0].GHMinter != "personal" || !rows[0].Sensitive {
		t.Fatalf("pending: %+v", rows)
	}
	s, _ := ghscope.Parse([]byte(ghChangeScope))
	s.Minter = "personal"
	if want := ghscope.ChangeDigest(s.Canonical(), "personal", 2*time.Hour); rows[0].Digest != want {
		t.Fatalf("digest = %s, want %s", rows[0].Digest, want)
	}
	for name, req := range map[string]rpc.Req{
		"never granted":   {Op: "gh-request", Args: []string{"personal", "1"}, Stdin: []byte(`{"repositories":["example-repo"],"permissions":{"administration":"write"}}`)},
		"unknown minter":  {Op: "gh-request", Args: []string{"nope", "1"}, Stdin: []byte(ghChangeScope)},
		"minter differs":  {Op: "gh-request", Args: []string{"personal", "1"}, Stdin: []byte(`{"minter":"other","repositories":["x"],"permissions":{"contents":"read"}}`)},
		"too many hours":  {Op: "gh-request", Args: []string{"personal", "13"}, Stdin: []byte(ghChangeScope)},
		"not hours":       {Op: "gh-request", Args: []string{"personal", "1h"}, Stdin: []byte(ghChangeScope)},
		"too large":       {Op: "gh-request", Args: []string{"personal", "1"}, Stdin: []byte(strings.Repeat(" ", 16<<10) + ghChangeScope)},
		"empty scope":     {Op: "gh-request", Args: []string{"personal", "1"}, Stdin: []byte(`{"repositories":[],"permissions":{"contents":"read"}}`)},
		"missing args":    {Op: "gh-request", Args: []string{"personal"}, Stdin: []byte(ghChangeScope)},
		"without reasons": {Op: "gh-request", Args: []string{"personal", "1"}, Stdin: []byte(ghChangeScope), Reason: " ", ProjectLabel: "/example"},
	} {
		if r := f.send(req); r.OK || r.RequestID != "" {
			t.Fatalf("%s: %+v", name, r)
		}
	}
	if n := len(ghRows(f, store.KindGHChange)); n != 1 {
		t.Fatalf("%d change rows after refusals, want 1", n)
	}
}

func TestGHChangeServedToItsProject(t *testing.T) {
	f, fake := ghScopeFixture(t, ghProjectScope)
	id := ghRequestApproved(t, f)
	c := f.b.store.GH().Changes
	if len(c) != 1 || c[0].ID != id || c[0].Window != 2*time.Hour || !f.b.gh.Held("personal") {
		t.Fatalf("change not recorded, or its key not held: %+v", c)
	}
	// The daily arm is off: a change does not need it.
	tok := ghWantToken(t, ghToken(f, "change", id))
	if ev := eventsOf(t, f, "gh-serve"); len(ev) != 1 || ev[0].GH == nil || ev[0].GH.Change != id || ev[0].GH.Mode != "change" {
		t.Fatalf("serve audit: %+v", ev)
	}
	// The repository check applies to a change too.
	if r := ghToken(f, "repo", ghAccount+"/not-covered", "change", id); r.OK {
		t.Fatalf("a change served an uncovered repository: %+v", r)
	}
	// The helper finds the one change that covers the repository by itself.
	if got := ghWantToken(t, ghToken(f, "repo", ghAccount+"/"+ghRepo)); got != tok {
		t.Fatal("the helper did not get the change's token")
	}
	// Another project is told the change does not exist.
	r := f.send(rpc.Req{Op: "gh-token", Args: []string{"change", id}, ProjectLabel: "/elsewhere", Reason: "example reason"})
	wantWord(t, r, "not_found")
	wantWord(t, ghToken(f, "change", "bad id!"), "not_found")
	if len(fake.Live()) != 1 {
		t.Fatalf("live tokens: %d", len(fake.Live()))
	}
	ghNoLeak(t, f)
}

func TestGHChangeWindowShortenOnly(t *testing.T) {
	f, _ := ghScopeFixture(t, ghProjectScope)
	r := ghRequest(f, "personal", "3", ghChangeScope)
	wantWord(t, r, "not_approved")
	row := ghRows(f, store.KindGHChange)[0]
	for _, w := range []time.Duration{4 * time.Hour, 90 * time.Minute, 0} {
		d := ghDecision(row)
		d.Window = w
		if err := ghApply(f, f.key(), nil, d); err == nil {
			t.Fatalf("window %v accepted", w)
		}
	}
	d := ghDecision(row)
	d.Window = time.Hour
	if err := ghApply(f, f.key(), nil, d); err != nil {
		t.Fatal(err)
	}
	c := f.b.store.GH().Changes[0]
	if c.Window != time.Hour || c.Until.Sub(c.ApprovedAt) > time.Hour {
		t.Fatalf("change window: %+v", c)
	}
}

func TestGHChangeNoProject(t *testing.T) {
	f, fake := ghFixture(t)
	ghEnrol(t, f)
	uid := os.Getuid() // the daemon's own UID in this test: a local caller
	req := rpc.Req{Op: "gh-request", Args: []string{"personal", "1"}, Stdin: []byte(`{"repositories":["new-repo"],"permissions":{"contents":"read"}}`)}
	r := ghCallAs(t, f, uid, req, false)
	wantWord(t, r, "not_approved")
	rows := ghRows(f, store.KindGHChange)
	key := ghNoProjectKey(audit.Caller{UID: uid})
	if len(rows) != 1 || !rows[0].GHNoProject || rows[0].Project != key || !strings.HasPrefix(key, "user:") {
		t.Fatalf("pending: %+v (key %s)", rows, key)
	}
	ghApprove(t, f, rows[0])
	if c := f.b.store.GH().Changes; len(c) != 1 || !c[0].NoProject {
		t.Fatalf("change: %+v", c)
	}
	tok := ghCallAs(t, f, uid, rpc.Req{Op: "gh-token", Args: []string{"change", r.RequestID}}, false)
	if !tok.OK || !strings.HasPrefix(tok.Values["token"], ghTokenPrefix) {
		t.Fatalf("same user: %+v", tok)
	}
	// From outside a project, the helper finds the change by repository.
	byRepo := ghCallAs(t, f, uid, rpc.Req{Op: "gh-token", Args: []string{"repo", ghAccount + "/new-repo"}}, false)
	if byRepo.Values["token"] != tok.Values["token"] {
		t.Fatalf("helper outside a project: %+v", byRepo)
	}
	// A project of the same user does not own a no-project change.
	wantWord(t, ghCallAs(t, f, uid, rpc.Req{Op: "gh-token", Args: []string{"change", r.RequestID}}, true), "not_found")
	// Another user on this host does not either.
	wantWord(t, ghCallAs(t, f, 0, rpc.Req{Op: "gh-token", Args: []string{"change", r.RequestID}}, false), "not_found")
	// gh-token with neither a project nor a change is refused.
	wantWord(t, ghCallAs(t, f, 0, rpc.Req{Op: "gh-token"}, false), "no_manifest")
	// Nor does a remote machine, though it relays through the same UID.
	mapRemote(t, f)
	remote := ghCallAs(t, f, uid, rpc.Req{Op: "gh-token", Args: []string{"change", r.RequestID}}, false)
	wantWord(t, remote, "not_found")
	if remoteKey := ghNoProjectKey(audit.Caller{UID: uid, Remote: "mac-dev"}); remoteKey != "remote:mac-dev:user" {
		t.Fatalf("remote key = %s", remoteKey)
	}
	if len(fake.Live()) != 1 {
		t.Fatalf("live tokens: %d", len(fake.Live()))
	}
}

// Two changes that cover the same repository: the helper refuses to pick
// one, and the caller names it.
func TestGHChangeAmbiguous(t *testing.T) {
	f, _ := ghScopeFixture(t, ghProjectScope)
	a := ghRequestApproved(t, f)
	r := ghRequest(f, "personal", "1", ghChangeScope)
	wantWord(t, r, "not_approved")
	for _, row := range ghRows(f, store.KindGHChange) {
		if row.ID == r.RequestID {
			ghApprove(t, f, row)
		}
	}
	setGHManifest(t, f, `{"minter":"personal","repositories":["other-repo"],"permissions":{"contents":"read"}}`)
	wantWord(t, ghToken(f, "repo", ghAccount+"/"+ghRepo), "ambiguous")
	ghWantToken(t, ghToken(f, "repo", ghAccount+"/"+ghRepo, "change", a))
}

// A deny cools the same request down; the deny key is the change's digest.
func TestGHChangeDenyCooldown(t *testing.T) {
	f, _ := ghScopeFixture(t, ghProjectScope)
	r := ghRequest(f, "personal", "1", ghChangeScope)
	if err := f.b.deny([]string{r.RequestID}); err != nil {
		t.Fatal(err)
	}
	again := ghRequest(f, "personal", "1", ghChangeScope)
	wantWord(t, again, "not_approved")
	if again.RequestID != "" {
		t.Fatal("a denied request was queued again during its cooldown")
	}
}

func TestGHChangeOnePerProjectScope(t *testing.T) {
	f, _ := ghScopeFixture(t, ghProjectScope)
	wantWord(t, ghToken(f), "not_approved")
	first := ghRows(f, store.KindGHScope)[0]
	setGHManifest(t, f, `{"minter":"personal","repositories":["other-repo"],"permissions":{"contents":"read"}}`)
	wantWord(t, ghToken(f), "not_approved")
	var second store.Pending
	for _, row := range ghRows(f, store.KindGHScope) {
		if row.ID != first.ID {
			second = row
		}
	}
	if err := ghApply(f, f.key(), nil, ghDecision(first), ghDecision(second)); err == nil {
		t.Fatal("two scopes for one project approved at once")
	}
}
