package cfmint_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/cfapi"
	"github.com/dszp/agent-gate/broker/internal/cfapi/cffake"
	"github.com/dszp/agent-gate/broker/internal/cfmint"
	"github.com/dszp/agent-gate/broker/internal/cfscope"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// change records an approved per-change request for project, resolved the
// way approval time resolves it, and holds the minter for it as commitCF
// does.
func (r *rig) change(id, project string, lifetime time.Duration) store.CFChange {
	r.t.Helper()
	s, err := cfscope.Parse([]byte(workerScope))
	if err != nil {
		r.t.Fatal(err)
	}
	s.Accounts[0].AccountID = acct
	groups := cffake.DefaultGroups()
	d, err := cfscope.NewDenier(groups, nil, cfapi.KindAccount)
	if err != nil {
		r.t.Fatal(err)
	}
	policies, err := cfscope.Resolve(context.Background(), s, groups, d, noZones{})
	if err != nil {
		r.t.Fatal(err)
	}
	pj, _ := json.Marshal(policies)
	now := r.now().UTC()
	r.mu.Lock()
	all := r.arm.AllEpoch
	r.mu.Unlock()
	c := store.CFChange{ID: id, Project: project, Minter: "main", Digest: "d-" + id, AccountID: acct, Scope: s.Canonical(), Policies: pj,
		Lifetime: lifetime, ApprovedAt: now, Until: now.Add(lifetime).Truncate(time.Second), AllEpoch: all}
	if err := r.st.UpdateCF(func(st *store.CFState) error { st.Changes = append(st.Changes, c); return nil }); err != nil {
		r.t.Fatal(err)
	}
	if err := r.m.Load("main", cfmint.ChangeReason(id)); err != nil {
		r.t.Fatal(err)
	}
	return c
}

func (r *rig) changeRecord(id string) store.CFChange {
	for _, c := range r.st.CF().Changes {
		if c.ID == id {
			return c
		}
	}
	return store.CFChange{}
}

func TestMintChange(t *testing.T) {
	r := newRig(t, allGroups...)
	c := r.change("req-1", "/home/x/proj", 2*time.Hour)
	if err := r.m.MintChange(context.Background(), "req-1"); err != nil {
		t.Fatal(err)
	}
	live := r.fake.Live()
	if len(live) != 1 || live[0].Name != "opgate host-a change req-1" || !live[0].ExpiresOn.Equal(c.Until) {
		t.Fatalf("live = %+v", live)
	}
	recs := r.records()
	if len(recs) != 1 || recs[0].ID != live[0].ID || recs[0].Mode != "change" || recs[0].Change != "req-1" ||
		recs[0].Project != "/home/x/proj" || recs[0].AllEpoch != c.AllEpoch || !recs[0].Expires.Equal(c.Until) {
		t.Fatalf("records = %+v", recs)
	}
	if got := r.changeRecord("req-1"); got.TokenID != live[0].ID || got.MintError != "" {
		t.Fatalf("change = %+v", got)
	}
	// Served from memory with no second mint, even with the arm off.
	s, err := r.m.Change(context.Background(), "req-1", "/home/x/proj")
	if err != nil || s.Token == "" || s.RecordID != live[0].ID || s.AccountID != acct || !s.Expires.Equal(c.Until) {
		t.Fatalf("served %+v %v", s, err)
	}
	if !r.fake.Can(s.Token, cfapi.GroupWorkersEditor, workerKey(t, "worker-a")) {
		t.Fatal("the token cannot do what was approved")
	}
	// MintChange again does nothing.
	if err := r.m.MintChange(context.Background(), "req-1"); err != nil || r.posts() != 1 {
		t.Fatalf("again: %v, %d mints", err, r.posts())
	}
	if !r.m.ChangeCurrent(s.RecordID) {
		t.Fatal("a live change token is not current")
	}
	if len(r.eventsOf("cf-mint")) != 1 {
		t.Fatalf("cf-mint events: %v", r.eventsOf("cf-mint"))
	}
}

func TestChangeWrongProject(t *testing.T) {
	r := newRig(t, allGroups...)
	r.change("req-1", "/home/x/proj", time.Hour)
	for _, c := range []struct{ id, project string }{{"req-1", "/home/x/other"}, {"req-1", "remote:mac-dev:/home/x/proj"}, {"nope", "/home/x/proj"}} {
		_, err := r.m.Change(context.Background(), c.id, c.project)
		wantMintErr(t, err, "not_found", "no Cloudflare change "+c.id+" for this project")
	}
	if r.posts() != 0 {
		t.Fatal("a refused caller caused a mint")
	}
}

// F16: a change whose token was locked is never minted again.
func TestChangeLockedNotReminted(t *testing.T) {
	r := newRig(t, allGroups...)
	r.change("req-1", "/p", time.Hour)
	s, err := r.m.Change(context.Background(), "req-1", "/p")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.m.Lock(context.Background(), s.RecordID); err != nil {
		t.Fatal(err)
	}
	r.wantGone(s.RecordID)
	if !r.changeRecord("req-1").Locked {
		t.Fatal("the change is not marked locked")
	}
	_, err = r.m.Change(context.Background(), "req-1", "/p")
	wantMintErr(t, err, "locked", "locked")
	if err := r.m.MintChange(context.Background(), "req-1"); err == nil {
		t.Fatal("MintChange minted a locked change")
	}
	if r.posts() != 1 {
		t.Fatalf("%d mints", r.posts())
	}
	// Its hold goes with it.
	r.m.Reconcile(context.Background())
	if r.m.Held("main") {
		t.Fatal("the minter is still held for a locked change")
	}
}

// Lock with no record ("lock cf") ends every change, minted or not.
func TestChangeLockAllEndsUnminted(t *testing.T) {
	r := newRig(t, allGroups...)
	r.change("req-1", "/p", time.Hour)
	if err := r.m.Lock(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	_, err := r.m.Change(context.Background(), "req-1", "/p")
	wantMintErr(t, err, "locked", "locked")
	if r.posts() != 0 {
		t.Fatal("minted after lock cf")
	}
}

// Lock all moves the all epoch: the token is deleted and not minted again.
func TestChangeEndsWithAllEpoch(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	r.change("req-1", "/p", time.Hour)
	s, err := r.m.Change(context.Background(), "req-1", "/p")
	if err != nil {
		t.Fatal(err)
	}
	r.bumpAll()
	if r.m.ChangeCurrent(s.RecordID) {
		t.Fatal("still current after lock all")
	}
	r.m.Reconcile(context.Background())
	r.wantGone(s.RecordID)
	_, err = r.m.Change(context.Background(), "req-1", "/p")
	wantMintErr(t, err, "locked", "locked")
	if r.posts() != 1 || r.m.Held("main") {
		t.Fatalf("%d mints; held %v", r.posts(), r.m.Held("main"))
	}
}

// The daily arm ending leaves a change token alone.
func TestChangeOutlivesArm(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	r.change("req-1", "/p", time.Hour)
	s, err := r.m.Change(context.Background(), "req-1", "/p")
	if err != nil {
		t.Fatal(err)
	}
	r.setArm(time.Time{}, 8, 3)
	r.m.Reconcile(context.Background())
	if len(r.fake.Live()) != 1 || !r.m.ChangeCurrent(s.RecordID) {
		t.Fatal("the arm ending ended the change token")
	}
	if again, err := r.m.Change(context.Background(), "req-1", "/p"); err != nil || again.Token != s.Token {
		t.Fatalf("served after arm end: %v", err)
	}
}

// A failed mint is retried on request, within Until, with the same expiry;
// the minter stays held for it with the seal closed (F17).
func TestChangeMintFailedRetry(t *testing.T) {
	r := newRig(t, allGroups...)
	c := r.change("req-1", "/p", time.Hour)
	r.fake.FailNext(1, 502)
	err := r.m.MintChange(context.Background(), "req-1")
	wantMintErr(t, err, "mint_failed", "502")
	if got := r.changeRecord("req-1"); got.MintError == "" || got.TokenID != "" {
		t.Fatalf("change = %+v", got)
	}
	r.locked = true // the seal closes
	r.m.Reconcile(context.Background())
	if !r.m.Held("main") {
		t.Fatal("the minter was dropped while a change still needs it")
	}
	s, err := r.m.Change(context.Background(), "req-1", "/p")
	if err != nil {
		t.Fatal(err)
	}
	if !s.Expires.Equal(c.Until) || r.posts() != 2 || r.changeRecord("req-1").MintError != "" {
		t.Fatalf("served %+v; %d posts; change %+v", s, r.posts(), r.changeRecord("req-1"))
	}
}

// Past Until: expired, and a pass forgets the change and its hold.
func TestChangeExpired(t *testing.T) {
	r := newRig(t, allGroups...)
	now := r.clock(time.Now())
	r.change("req-1", "/p", time.Hour)
	*now = now.Add(time.Hour + time.Second)
	_, err := r.m.Change(context.Background(), "req-1", "/p")
	wantMintErr(t, err, "expired", "")
	if r.posts() != 0 {
		t.Fatal("minted past Until")
	}
	r.m.Reconcile(context.Background())
	if len(r.st.CF().Changes) != 0 || r.m.Held("main") {
		t.Fatalf("changes %+v; held %v", r.st.CF().Changes, r.m.Held("main"))
	}
}

// A lock that lands while the create is in flight discards the token.
func TestChangeLockDuringMint(t *testing.T) {
	r := newRig(t, allGroups...)
	r.change("req-1", "/p", time.Hour)
	r.fake.SetCreateHook(func() {
		if err := r.m.Lock(context.Background(), ""); err != nil {
			t.Error(err)
		}
	})
	_, err := r.m.Change(context.Background(), "req-1", "/p")
	wantMintErr(t, err, "locked", "")
	if len(r.fake.Live()) != 0 || len(r.records()) != 0 {
		t.Fatalf("live %+v records %+v", r.fake.Live(), r.records())
	}
}

// workerKey is the nested resource key a token's policy names for worker.
func workerKey(t *testing.T, worker string) string {
	t.Helper()
	_, nested := cfapi.WorkerResource(acct, worker)
	for k := range nested {
		return k
	}
	t.Fatal("no nested resource")
	return ""
}

// A change token deleted by any path, not only a Lock (here a record marked
// for deletion, as a failed earlier pass leaves it), is not minted again: a
// change is minted at most once.
func TestChangeMintedOnce(t *testing.T) {
	r := newRig(t, allGroups...)
	r.change("req-1", "/p", time.Hour)
	s, err := r.m.Change(context.Background(), "req-1", "/p")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.st.UpdateCF(func(st *store.CFState) error {
		for i := range st.Tokens {
			st.Tokens[i].Deleting = true
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r.m.Reconcile(context.Background())
	r.wantGone(s.RecordID)
	if r.changeRecord("req-1").Locked {
		t.Fatal("test setup: the change was locked")
	}
	_, err = r.m.Change(context.Background(), "req-1", "/p")
	wantMintErr(t, err, "locked", "not minted again")
	if r.posts() != 1 {
		t.Fatalf("%d mints", r.posts())
	}
}
