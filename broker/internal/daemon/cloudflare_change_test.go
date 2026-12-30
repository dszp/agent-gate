package daemon

import (
	"context"
	"errors"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/approve"
	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/cfapi"
	"github.com/dszp/agent-gate/broker/internal/cfapi/cffake"
	"github.com/dszp/agent-gate/broker/internal/cfmint"
	"github.com/dszp/agent-gate/broker/internal/cfscope"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// cfChangeScope is a per-change scope: DNS on one zone. It names no minter;
// --minter does.
const cfChangeScope = `{"zones":{"example.test":["DNS Write"]}}`

// cfChangeFixture is cfFixture with minter "main" enrolled and verified
// with DNS Write among its groups, zone example.test known to the fake.
func cfChangeFixture(t *testing.T) (*fixture, *cffake.Server) {
	t.Helper()
	f, fake, _ := cfFixture(t)
	token := fake.AddMinter(cfapi.KindAccount, cfTestAccount, cfapi.GroupWorkersEditor, cfapi.GroupWorkersScriptsWrite, cfapi.GroupDNSWrite, cfapi.GroupZoneRead)
	fake.AddZone(cfTestAccount, "example.test")
	sealMinter(t, f, "main", token)
	return f, fake
}

// sealMinter seals token as minter and verifies it, leaving the seal closed.
func sealMinter(t *testing.T, f *fixture, minter, token string) {
	t.Helper()
	f.b.mu.Lock()
	if err := f.b.seal.Unlock(nil, ""); err != nil {
		t.Fatal(err)
	}
	if err := f.b.seal.Put(cfmint.SealName(minter), []byte(token)); err != nil {
		t.Fatal(err)
	}
	f.b.mu.Unlock()
	if st, err := f.b.cf.Verify(context.Background(), minter); err != nil || st.Status != "active" {
		t.Fatalf("verify %s: %+v %v", minter, st, err)
	}
	f.b.mu.Lock()
	f.b.seal.Lock()
	f.b.mu.Unlock()
}

// sendCFRequest sends a cf-request from the fixture's project.
func sendCFRequest(f *fixture, minter, hours, scope string) rpc.Resp {
	return f.send(rpc.Req{Op: "cf-request", Args: []string{minter, hours}, Stdin: []byte(scope)})
}

func changeRows(f *fixture) []store.Pending {
	var out []store.Pending
	for _, p := range f.b.store.Pending() {
		if p.Kind == store.KindCFChange {
			out = append(out, p)
		}
	}
	return out
}

func changeSelection(row store.Pending, hours int) map[string]any {
	return map[string]any{"cf": map[string]any{row.ID: map[string]any{"digest": row.Digest, "hours": hours}}}
}

// requestChange queues the change scope for hours and returns its row.
func requestChange(t *testing.T, f *fixture, minter, hours, scope string) store.Pending {
	t.Helper()
	r := sendCFRequest(f, minter, hours, scope)
	wantWord(t, r, "not_approved")
	for _, row := range changeRows(f) {
		if row.ID == r.RequestID {
			return row
		}
	}
	t.Fatalf("no cf-change row %q: %+v", r.RequestID, f.b.store.Pending())
	return store.Pending{}
}

// approvedChange queues and approves the change scope for one hour and
// waits for its token.
func approvedChange(t *testing.T, f *fixture, fake *cffake.Server) store.Pending {
	t.Helper()
	row := requestChange(t, f, "main", "1", cfChangeScope)
	f.approve(f.key(), changeSelection(row, 1), nil)
	eventually(t, "the change token was not minted", func() bool { return len(fake.Live()) == 1 })
	return row
}

func changeToken(f *fixture, id string) rpc.Resp {
	return f.send(rpc.Req{Op: "cf-token", Args: []string{"change", id}})
}

func cfChange(f *fixture, id string) (store.CFChange, bool) {
	for _, c := range f.b.store.CF().Changes {
		if c.ID == id {
			return c, true
		}
	}
	return store.CFChange{}, false
}

func TestChangeRequestQueues(t *testing.T) {
	f, _ := cfChangeFixture(t)
	start := time.Now()
	r := f.send(rpc.Req{Op: "cf-request", Args: []string{"main", "3"}, Stdin: []byte(cfChangeScope), Wait: 30 * time.Second})
	if time.Since(start) > 5*time.Second {
		t.Fatal("cf-request waited")
	}
	wantWord(t, r, "not_approved")
	if r.RequestID == "" || !strings.HasSuffix(r.PageURL, "/r/"+r.RequestID) {
		t.Fatalf("no request ID or page link: %+v", r)
	}
	rows := changeRows(f)
	if len(rows) != 1 || len(f.b.store.Pending()) != 1 {
		t.Fatalf("pending = %+v", f.b.store.Pending())
	}
	row := rows[0]
	if row.ID != r.RequestID || row.Project != "/example" || row.CFMinter != "main" || row.CFLifetime != 3*time.Hour ||
		row.Origin != "" || row.Reason != "example reason" || !row.Sensitive || row.Waiting != 0 {
		t.Fatalf("row = %+v", row)
	}
	// The stored scope names --minter and the minter's account; the digest
	// covers it, the minter and the hours.
	s, err := cfscope.Parse(row.CFScope)
	if err != nil || s.Minter != "main" || len(s.Accounts) != 1 || s.Accounts[0].AccountID != cfTestAccount {
		t.Fatalf("stored scope %s: %v", row.CFScope, err)
	}
	if want := cfscope.ChangeDigest(s.Canonical(), "main", 3*time.Hour); row.Digest != want {
		t.Fatalf("digest %q, want %q", row.Digest, want)
	}
	// The scope file may name the same minter; a different one is refused.
	wantWord(t, sendCFRequest(f, "main", "3", `{"minter":"main","zones":{"example.test":["DNS Write"]}}`), "not_approved")
	if n := len(changeRows(f)); n != 1 {
		t.Fatalf("the same request made %d rows", n)
	}
	r = sendCFRequest(f, "main", "3", `{"minter":"other","zones":{"example.test":["DNS Write"]}}`)
	wantWord(t, r, "bad_request")
	if r.Detail != "scope minter differs from --minter" {
		t.Fatalf("detail %q", r.Detail)
	}
}

func TestChangeHoursBounds(t *testing.T) {
	f, _ := cfChangeFixture(t)
	for _, h := range []string{"0", "13", "x", "-1", "1.5", " 2"} {
		r := sendCFRequest(f, "main", h, cfChangeScope)
		wantWord(t, r, "bad_request")
		if r.Detail != "--hours must be 1 to 12" {
			t.Fatalf("hours %q: detail %q", h, r.Detail)
		}
	}
	if n := len(f.b.store.Pending()); n != 0 {
		t.Fatalf("%d rows queued", n)
	}
	// No --hours: the configured default.
	if row := requestChange(t, f, "main", "", cfChangeScope); row.CFLifetime != 2*time.Hour {
		t.Fatalf("default lifetime %v", row.CFLifetime)
	}
	if row := requestChange(t, f, "main", "12", cfChangeScope); row.CFLifetime != 12*time.Hour {
		t.Fatalf("max lifetime %v", row.CFLifetime)
	}
}

// The same static checks as a project scope, before anything is queued.
func TestChangeRequestChecks(t *testing.T) {
	f, _ := cfChangeFixture(t)
	for _, c := range []struct{ minter, scope, word string }{
		{"main", `{"account":["API Tokens Write"]}`, "scope_denied"},
		{"main", `{"zones":{"example.test":["No Such Group"]}}`, "scope_unsupported"},
		{"nope", cfChangeScope, "not_found"},
		{"main", `{"zones":{}}`, "bad_request"},
		{"main", `not json`, "bad_request"},
		{"main", `{"account_id":"ffffffffffffffffffffffffffffffff","zones":{"example.test":["DNS Write"]}}`, "scope_unsupported"},
	} {
		wantWord(t, sendCFRequest(f, c.minter, "1", c.scope), c.word)
	}
	if r := f.send(rpc.Req{Op: "cf-request", Args: []string{"main", "1"}, Stdin: []byte(cfChangeScope), ProjectLabel: "/example"}); r.Word != "no_reason" {
		t.Fatalf("no reason: %+v", r)
	}
	if n := len(f.b.store.Pending()); n != 0 {
		t.Fatalf("%d rows queued", n)
	}
}

func TestChangeApproveMints(t *testing.T) {
	f, fake := cfChangeFixture(t)
	row := requestChange(t, f, "main", "2", cfChangeScope)
	before := time.Now()
	f.approve(f.key(), changeSelection(row, 1), nil)
	after := time.Now()
	eventually(t, "the change token was not minted", func() bool { return len(fake.Live()) == 1 })
	live := fake.Live()[0]
	if live.Name != "opgate host-a change "+row.ID {
		t.Fatalf("name %q", live.Name)
	}
	// Whole seconds at Cloudflare; the lifetime the owner chose, not the 2h asked.
	if exp := live.ExpiresOn; exp.Before(before.Add(time.Hour).Truncate(time.Second)) || exp.After(after.Add(time.Hour)) {
		t.Fatalf("expiry %v, want approval time + 1h (%v..%v)", exp, before.Add(time.Hour), after.Add(time.Hour))
	}
	c, ok := cfChange(f, row.ID)
	if !ok || c.Project != "/example" || c.Minter != "main" || c.Lifetime != time.Hour || c.TokenID != live.ID || c.MintError != "" ||
		c.AccountID != cfTestAccount || !c.Until.Equal(live.ExpiresOn) {
		t.Fatalf("change = %+v", c)
	}
	eventually(t, "no change record", func() bool { return len(f.b.store.CF().Tokens) == 1 })
	rec := f.b.store.CF().Tokens[0]
	if rec.ID != live.ID || rec.Mode != "change" || rec.Change != row.ID || rec.Project != "/example" || rec.AllEpoch == 0 {
		t.Fatalf("record = %+v", rec)
	}
	if rows := changeRows(f); len(rows) != 0 {
		t.Fatalf("row still pending: %+v", rows)
	}
	approves := eventsOf(t, f, "cf-scope-approve")
	if len(approves) != 1 || approves[0].CF == nil || approves[0].CF.Change != row.ID || approves[0].CF.Mode != "change" ||
		!strings.Contains(approves[0].CF.Scope, "DNS Write") || approves[0].CF.Expires.IsZero() {
		t.Fatalf("cf-scope-approve: %+v", approves)
	}
	mints := eventsOf(t, f, "cf-mint")
	if len(mints) != 1 || mints[0].Result != "ok" || mints[0].CF.TokenID != live.ID || mints[0].CF.Change != row.ID ||
		mints[0].CF.Mode != "change" || mints[0].Project != "/example" || !strings.Contains(mints[0].CF.Scope, "example.test") {
		t.Fatalf("cf-mint: %+v", mints)
	}
	// Served to the project without a second mint; the token can do DNS on
	// the zone and nothing on Workers.
	r := changeToken(f, row.ID)
	wantOK(t, r)
	tok := r.Values["CLOUDFLARE_API_TOKEN"]
	if tok == "" || r.Values["CLOUDFLARE_ACCOUNT_ID"] != cfTestAccount || cfPosts(fake) != 1 {
		t.Fatalf("served %+v, %d mints", r.Values, cfPosts(fake))
	}
	if fake.Can(tok, cfapi.GroupWorkersEditor, "") {
		t.Fatal("the change token can edit Workers")
	}
	serves := eventsOf(t, f, "cf-serve")
	if len(serves) != 1 || serves[0].CF.Change != row.ID || serves[0].CF.TokenID != live.ID || serves[0].Caller == nil {
		t.Fatalf("cf-serve: %+v", serves)
	}
	if strings.Contains(auditText(t, f)+stateText(t, f), tok) {
		t.Fatal("the token value was written down")
	}
	// The status line and the page list it.
	if st := statusAs(t, f); !st.CFConfigured || len(st.CF) != 1 || st.CF[0].Change != row.ID || st.CF[0].Kind != "change" {
		t.Fatalf("status: %+v", st.CF)
	}
}

func TestChangeShortenOnly(t *testing.T) {
	f, fake := cfChangeFixture(t)
	row := requestChange(t, f, "main", "2", cfChangeScope)
	for _, h := range []int{3, 0, -1} {
		if w := f.page("/api/begin", changeSelection(row, h)); w.Code != 400 {
			t.Fatalf("hours %d: %d %s", h, w.Code, w.Body.String())
		}
	}
	// A signed decision above the row's lifetime is refused by the broker
	// too, not only by the page.
	for _, lifetime := range []time.Duration{3 * time.Hour, 0, 90 * time.Minute} {
		if err := applyChangeDecision(f, row, lifetime); err == nil || !strings.Contains(err.Error(), "lifetime must be whole hours from 1h to 2h") {
			t.Fatalf("lifetime %v: %v", lifetime, err)
		}
	}
	if len(changeRows(f)) != 1 || cfPosts(fake) != 0 {
		t.Fatal("a refused approval changed something")
	}
	f.approve(f.key(), changeSelection(row, 1), nil)
	eventually(t, "not minted", func() bool { return len(fake.Live()) == 1 })
	if c, _ := cfChange(f, row.ID); c.Lifetime != time.Hour {
		t.Fatalf("lifetime %v", c.Lifetime)
	}
}

// TestChangeBoundToProject: the change is the requesting project's alone.
// The same ID from another project path, or from a remote machine at the
// same path, is not_found; nothing extra is minted.
func TestChangeBoundToProject(t *testing.T) {
	f, fake := cfChangeFixture(t)
	row := approvedChange(t, f, fake)
	notFound := func(r rpc.Resp, who string, id string) {
		t.Helper()
		if r.OK || r.Word != "not_found" || r.Detail != "no Cloudflare change "+id+" for this project" || len(r.Values) != 0 {
			t.Fatalf("%s: ok=%v word=%q detail=%q values=%d", who, r.OK, r.Word, r.Detail, len(r.Values))
		}
	}
	notFound(f.send(rpc.Req{Op: "cf-token", Args: []string{"change", row.ID}, ProjectLabel: "/other", Reason: "example reason"}), "local /other", row.ID)
	notFound(f.send(rpc.Req{Op: "cf-token", Args: []string{"change", "no-such-change"}}), "unknown id", "no-such-change")
	// The owning project gets the token.
	r := changeToken(f, row.ID)
	wantOK(t, r)
	if r.Values["CLOUDFLARE_API_TOKEN"] == "" {
		t.Fatal("no token for the owning project")
	}
	// A remote machine whose project key is remote:mac-dev:/p.
	f2, fake2 := cfChangeFixture(t)
	// The local project /p asks; the remote at the same path may not use it.
	row2 := requestChangeAt(t, f2, "/p")
	f2.approve(f2.key(), changeSelection(row2, 1), nil)
	eventually(t, "not minted", func() bool { return len(fake2.Live()) == 1 })
	if row2.Project != "/p" {
		t.Fatalf("row project %q", row2.Project)
	}
	mapRemote(t, f2)
	remote := func(req rpc.Req) rpc.Resp {
		t.Helper()
		mf, err := os.Open(f2.manifest)
		if err != nil {
			t.Fatal(err)
		}
		defer mf.Close()
		req.ProjectLabel, req.Reason = "/p", "example reason"
		resp, _ := f2.b.Handle(context.Background(), audit.Caller{UID: os.Getuid()}, req, mf)
		return resp
	}
	r = remote(rpc.Req{Op: "cf-token", Args: []string{"change", row2.ID}})
	if r.OK || r.Word != "not_found" || r.Detail != "no Cloudflare change "+row2.ID+" for this project" {
		t.Fatalf("remote mac-dev at /p: %+v", r)
	}
	// One mint in total per broker: the refusals minted nothing.
	if n := cfPosts(fake); n != 1 {
		t.Fatalf("%d mints, want 1", n)
	}
	if n := cfPosts(fake2); n != 1 {
		t.Fatalf("%d mints on the second broker, want 1", n)
	}
}

// requestChangeAt queues the change scope from a local caller whose project
// label is project.
func requestChangeAt(t *testing.T, f *fixture, project string) store.Pending {
	t.Helper()
	r := f.send(rpc.Req{Op: "cf-request", Args: []string{"main", "1"}, Stdin: []byte(cfChangeScope), ProjectLabel: project, Reason: "example reason"})
	wantWord(t, r, "not_approved")
	for _, row := range changeRows(f) {
		if row.ID == r.RequestID {
			return row
		}
	}
	t.Fatalf("no row for %q", r.RequestID)
	return store.Pending{}
}

func TestChangeSurvivesArmEnd(t *testing.T) {
	f, fake := cfChangeFixture(t)
	f.arm()
	row := approvedChange(t, f, fake)
	wantOK(t, changeToken(f, row.ID))
	wantOK(t, lockOp(f, "arm"))
	// The worker runs a pass on the lock; the change token outlives it.
	time.Sleep(50 * time.Millisecond)
	f.b.cf.Reconcile(context.Background())
	if len(fake.Live()) != 1 {
		t.Fatalf("live after lock arm: %+v", fake.Live())
	}
	r := changeToken(f, row.ID)
	wantOK(t, r)
	if cfPosts(fake) != 1 || !f.b.cf.Loaded("main") {
		t.Fatalf("%d mints; minter loaded %v", cfPosts(fake), f.b.cf.Loaded("main"))
	}
}

func TestChangeLockAll(t *testing.T) {
	f, fake := cfChangeFixture(t)
	row := approvedChange(t, f, fake)
	id := fake.Live()[0].ID
	wantOK(t, lockOp(f))
	wantCFDeleted(t, f, fake, id)
	wantWord(t, changeToken(f, row.ID), "locked")
	if cfPosts(fake) != 1 {
		t.Fatal("a locked change was minted again")
	}
	// lock cf ends a change too.
	row2 := approvedChange(t, f, fake)
	id2 := fake.Live()[0].ID
	wantOK(t, lockOp(f, "cf"))
	wantCFDeleted(t, f, fake, id2)
	wantWord(t, changeToken(f, row2.ID), "locked")
	if cfPosts(fake) != 2 {
		t.Fatalf("%d mints", cfPosts(fake))
	}
}

// F16: the page Lock of one change token ends that change for good.
func TestChangeLockedNotReminted(t *testing.T) {
	f, fake := cfChangeFixture(t)
	row := approvedChange(t, f, fake)
	id := fake.Live()[0].ID
	if err := f.b.cfPageLock(id); err != nil {
		t.Fatal(err)
	}
	if len(fake.Live()) != 0 {
		t.Fatal("the change token is still live")
	}
	if c, _ := cfChange(f, row.ID); !c.Locked {
		t.Fatalf("change not marked locked: %+v", c)
	}
	for range 2 {
		wantWord(t, changeToken(f, row.ID), "locked")
	}
	if cfPosts(fake) != 1 {
		t.Fatalf("%d mints after the lock", cfPosts(fake))
	}
	// The minter is released once nothing holds it.
	f.b.cf.Reconcile(context.Background())
	eventually(t, "minter still held", func() bool { return !f.b.cf.Held("main") })
}

func TestChangeMintFailedRetry(t *testing.T) {
	f, fake := cfChangeFixture(t)
	row := requestChange(t, f, "main", "2", cfChangeScope)
	// The create fails; the zone lookup at approval does not.
	fake.FailNextMethod("POST", 1, 502)
	f.approve(f.key(), changeSelection(row, 2), nil)
	eventually(t, "no mint failure recorded", func() bool {
		c, _ := cfChange(f, row.ID)
		return strings.Contains(c.MintError, "502")
	})
	c, _ := cfChange(f, row.ID)
	if len(fake.Live()) != 0 || f.b.seal.Unlocked() {
		t.Fatal("a token is live, or the seal stayed open")
	}
	if fails := eventsOf(t, f, "cf-mint"); len(fails) != 1 || fails[0].Result != "failed" || fails[0].CF.Change != row.ID {
		t.Fatalf("cf-mint: %+v", fails)
	}
	// With the seal closed and no arm, the held minter mints on request.
	r := changeToken(f, row.ID)
	wantOK(t, r)
	live := fake.Live()
	if len(live) != 1 || !live[0].ExpiresOn.Equal(c.Until) {
		t.Fatalf("live %+v, want expiry %v", live, c.Until)
	}
	if c2, _ := cfChange(f, row.ID); c2.MintError != "" || c2.TokenID != live[0].ID || !c2.Until.Equal(c.Until) {
		t.Fatalf("change after retry: %+v", c2)
	}
}

// A scope over two accounts (a user minter) sets no CLOUDFLARE_ACCOUNT_ID.
func TestChangeAccountEnv(t *testing.T) {
	f, fake, _ := cfFixture(t)
	const acct2 = "fedcba9876543210fedcba9876543210"
	token := fake.AddMinter(cfapi.KindUser, "", cfapi.GroupWorkersEditor, cfapi.GroupWorkersScriptsWrite, cfapi.GroupDNSWrite)
	sealMinter(t, f, "other", token)
	scope := `{"accounts":[{"account_id":"` + cfTestAccount + `","account":["Workers Editor"]},{"account_id":"` + acct2 + `","account":["Workers Editor"]}]}`
	row := requestChange(t, f, "other", "1", scope)
	f.approve(f.key(), changeSelection(row, 1), nil)
	eventually(t, "not minted", func() bool { return len(fake.Live()) == 1 })
	r := changeToken(f, row.ID)
	wantOK(t, r)
	if _, ok := r.Values["CLOUDFLARE_ACCOUNT_ID"]; ok || r.Values["CLOUDFLARE_API_TOKEN"] == "" {
		t.Fatalf("values: %v", slices.Collect(maps.Keys(r.Values)))
	}
	// A user minter's one-account scope must name its account.
	wantWord(t, sendCFRequest(f, "other", "1", `{"account":["Workers Editor"]}`), "bad_request")
}

// applyChangeDecision applies a signed change decision directly, as a page
// that skipped its own check would.
func applyChangeDecision(f *fixture, row store.Pending, lifetime time.Duration) error {
	d := approve.CFDecision{ID: row.ID, Kind: "change", Project: row.Project, Minter: row.CFMinter, Digest: row.Digest, Lifetime: lifetime}
	return f.b.apply(time.Now(), approve.Payload{Action: "approve", Pending: []string{row.ID}, CF: []approve.CFDecision{d}}, f.key().pk, nil, "")
}

// A change whose mint failed has no token to lock but holds its minter
// until it ends. The page lists it and locks it by its ID: it is marked
// Locked, its hold goes, and it is never minted.
func TestChangeMintFailedLockedByID(t *testing.T) {
	f, fake := cfChangeFixture(t)
	row := requestChange(t, f, "main", "2", cfChangeScope)
	fake.FailNextMethod("POST", 1, 502)
	f.approve(f.key(), changeSelection(row, 2), nil)
	eventually(t, "no mint failure recorded", func() bool {
		c, _ := cfChange(f, row.ID)
		return strings.Contains(c.MintError, "502")
	})
	snap := f.b.cf.Snapshot()
	if len(snap.Unminted) != 1 || snap.Unminted[0].ID != row.ID || !strings.Contains(snap.Unminted[0].MintError, "502") {
		t.Fatalf("unminted = %+v", snap.Unminted)
	}
	if !f.b.cf.Held("main") {
		t.Fatal("the change does not hold its minter")
	}
	if w := f.page("/api/lock", map[string]string{"kind": "cf-change", "what": "nope"}); w.Code != 400 {
		t.Fatalf("unknown change: %d %s", w.Code, w.Body)
	}
	if w := f.page("/api/lock", map[string]string{"kind": "cf-change", "what": row.ID}); w.Code != 200 {
		t.Fatalf("lock: %d %s", w.Code, w.Body)
	}
	if c, _ := cfChange(f, row.ID); !c.Locked {
		t.Fatalf("change not marked locked: %+v", c)
	}
	if f.b.cf.Held("main") {
		t.Fatal("the locked change still holds its minter")
	}
	wantWord(t, changeToken(f, row.ID), "locked")
	if cfPosts(fake) != 1 || len(fake.Live()) != 0 {
		t.Fatalf("%d mints, %d live after the lock", cfPosts(fake), len(fake.Live()))
	}
	if len(f.b.cf.Snapshot().Unminted) != 0 {
		t.Fatal("the locked change is still listed")
	}
}

// A change approved for one account never mints in another.
func TestChangeMintRefusedAfterAccountChange(t *testing.T) {
	f, fake := cfChangeFixture(t)
	row := requestChange(t, f, "main", "2", cfChangeScope)
	fake.FailNextMethod("POST", 1, 502)
	f.approve(f.key(), changeSelection(row, 2), nil)
	eventually(t, "no mint failure recorded", func() bool {
		c, _ := cfChange(f, row.ID)
		return c.MintError != ""
	})
	posts := fake.Calls("POST", "/")
	if err := f.b.store.UpdateCF(func(s *store.CFState) error {
		for i := range s.Changes {
			s.Changes[i].AccountID = "old-account"
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r := changeToken(f, row.ID)
	wantWord(t, r, "mint_failed")
	if !strings.Contains(r.Detail, "main") || !strings.Contains(r.Detail, "account changed") {
		t.Fatalf("detail %q", r.Detail)
	}
	if n := fake.Calls("POST", "/"); n != posts {
		t.Fatalf("%d creates reached Cloudflare after the account changed", n-posts)
	}
}

// After a lock cf has stopped mints for this arm, a later lock cf that ends
// an approved change whose mint failed is still a decision.
func TestLockCFEndingChangeIsDecision(t *testing.T) {
	f, fake := cfChangeFixture(t)
	f.arm()
	wantOK(t, lockOp(f, "cf"))
	cfLocks := func() int {
		n := 0
		for _, e := range eventsOf(t, f, "lock") {
			if e.Tier == "cf" {
				n++
			}
		}
		return n
	}
	before := cfLocks()
	fake.FailNextMethod("POST", 10, 500)
	row := requestChange(t, f, "main", "1", cfChangeScope)
	f.approve(f.key(), changeSelection(row, 1), nil)
	eventually(t, "the change mint did not fail", func() bool {
		c, ok := cfChange(f, row.ID)
		return ok && c.MintError != ""
	})
	wantOK(t, lockOp(f, "cf"))
	if c, _ := cfChange(f, row.ID); !c.Locked {
		t.Fatal("lock cf left the change unlocked")
	}
	if got := cfLocks() - before; got != 1 {
		t.Fatalf("lock cf that ended a change wrote %d lock decisions, want 1", got)
	}
}

// A per-change token leaves only with its cf-serve record written.
func TestChangeServeNeedsAuditRecord(t *testing.T) {
	f, fake := cfChangeFixture(t)
	row := approvedChange(t, f, fake)
	real := f.b.auditWriter()
	f.b.mu.Lock()
	f.b.setWriteAudit(func(e audit.Event) error {
		if e.Type == "cf-serve" {
			return errors.New("example: disk full")
		}
		return real(e)
	})
	f.b.mu.Unlock()
	r := changeToken(f, row.ID)
	if r.OK || len(r.Values) != 0 {
		t.Fatalf("change token served without its audit record: ok=%v", r.OK)
	}
	f.b.mu.Lock()
	f.b.setWriteAudit(real)
	f.b.mu.Unlock()
	wantOK(t, changeToken(f, row.ID))
}
