package cfmint_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/cfapi"
	"github.com/dszp/agent-gate/broker/internal/cfapi/cffake"
	"github.com/dszp/agent-gate/broker/internal/cfmint"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// clock pins the rig's and the fake's clocks to one settable time.
func (r *rig) clock(at time.Time) *time.Time {
	now := at
	r.now = func() time.Time { return now }
	r.fake.SetNow(func() time.Time { return now })
	return &now
}

func (r *rig) mint(project string) cfmint.Served {
	r.t.Helper()
	s, err := r.m.Daily(context.Background(), r.approval(project, "", workerScope))
	if err != nil {
		r.t.Fatal(err)
	}
	return s
}

func (r *rig) liveIDs() []string {
	var out []string
	for _, t := range r.fake.Live() {
		out = append(out, t.ID)
	}
	return out
}

func (r *rig) records() []store.CFToken { return r.st.CF().Tokens }

func (r *rig) wantGone(id string) {
	r.t.Helper()
	for _, t := range r.fake.Live() {
		if t.ID == id {
			r.fatal(id + " is still live at Cloudflare")
		}
	}
	for _, t := range r.records() {
		if t.ID == id {
			r.fatal(id + " still has a record")
		}
	}
	found := false
	for _, e := range r.eventsOf("cf-delete") {
		if strings.Contains(e, "TokenID:"+id+" ") && strings.Contains(e, "Result:ok") {
			found = true
		}
	}
	if !found {
		r.fatal("no cf-delete ok event for " + id + ":\n" + r.allEvents())
	}
}

func (r *rig) fatal(msg string) { r.t.Helper(); r.t.Fatal(msg) }

// Lock arm: the epoch moves, and the next pass deletes the token.
func TestLockArmDeletesDaily(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	s := r.mint("/home/x/proj")
	r.bumpArm()
	r.setArm(time.Time{}, r.arm.Epoch, r.arm.AllEpoch)
	r.m.Reconcile(context.Background())
	r.wantGone(s.RecordID)
	if live := r.fake.Live(); len(live) != 0 {
		t.Fatalf("live = %+v", live)
	}
}

// Review Focus 1: a lock and a re-arm both land before any pass.
func TestLockThenRearmDeletesOld(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	old := r.mint("/home/x/proj")
	r.bumpArm() // Lock arm
	r.setArm(time.Now().Add(2*time.Hour).Truncate(time.Second), r.arm.Epoch, r.arm.AllEpoch)
	fresh := r.mint("/home/x/proj")
	if fresh.Token == old.Token || fresh.RecordID == old.RecordID {
		t.Fatal("Daily served the token minted before the lock")
	}
	if r.posts() != 2 {
		t.Fatalf("%d mints, want 2", r.posts())
	}
	r.m.Reconcile(context.Background())
	r.wantGone(old.RecordID)
	if ids := r.liveIDs(); len(ids) != 1 || ids[0] != fresh.RecordID {
		t.Fatalf("live = %v, want only %s", ids, fresh.RecordID)
	}
	if again, err := r.m.Daily(context.Background(), r.approval("/home/x/proj", "", workerScope)); err != nil || again != fresh {
		t.Fatalf("after the pass: %+v %v", again, err)
	}
}

// The arm lapses: ArmState reports it off with the next epoch, the way
// grants does for a lapsed, unswept arm and after Sweep.
func TestArmExpiryDeletes(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	a := r.mint("/home/x/a")
	b := r.mint("/home/x/b")
	r.setArm(time.Time{}, r.arm.Epoch+1, r.arm.AllEpoch)
	r.m.Reconcile(context.Background())
	r.wantGone(a.RecordID)
	r.wantGone(b.RecordID)
	if len(r.eventsOf("cf-delete")) != 2 {
		t.Fatalf("cf-delete events:\n%s", r.allEvents())
	}
}

func TestRearmExtendsInPlace(t *testing.T) {
	r := newRig(t, allGroups...)
	r.clock(time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC))
	r.setArm(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC), 7, 3)
	s := r.mint("/home/x/proj")
	end := time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)
	r.setArm(end, 7, 3) // re-armed while armed: same epochs, later end
	r.m.Reconcile(context.Background())
	live := r.fake.Live()
	if len(live) != 1 || live[0].ID != s.RecordID || !live[0].ExpiresOn.Equal(end) {
		t.Fatalf("live = %+v, want %s ending %v", live, s.RecordID, end)
	}
	if r.posts() != 1 {
		t.Fatalf("%d POSTs, want 1", r.posts())
	}
	if rec := r.records(); len(rec) != 1 || !rec[0].Expires.Equal(end) || !rec[0].GraceUntil.IsZero() {
		t.Fatalf("records = %+v", rec)
	}
	ext := r.eventsOf("cf-extend")
	if len(ext) != 1 || !strings.Contains(ext[0], "Result:ok") || !strings.Contains(ext[0], "TokenID:"+s.RecordID) ||
		!strings.Contains(ext[0], "Expires:2026-12-08 18:00:00") {
		t.Fatalf("cf-extend events: %v", ext)
	}
	if st := r.status().ExpiryUpdate; st != "in-place" {
		t.Fatalf("ExpiryUpdate = %q", st)
	}
	// The same token is served with the new end; a second pass changes nothing.
	again, err := r.m.Daily(context.Background(), r.approval("/home/x/proj", "", workerScope))
	if err != nil || again.Token != s.Token || !again.Expires.Equal(end) {
		t.Fatalf("after the extension: %+v %v", again, err)
	}
	r.m.Reconcile(context.Background())
	if len(r.eventsOf("cf-extend")) != 1 || r.fake.Calls("PUT", "/accounts/") != 1 {
		t.Fatalf("a second pass extended again: %d PUTs", r.fake.Calls("PUT", "/accounts/"))
	}
}

func TestRearmFallbackReplace(t *testing.T) {
	for name, setup := range map[string]func(*rig){
		"ignored":  func(r *rig) { r.fake.SetExpiryUpdate(false) },
		"refused4": func(r *rig) { r.fake.FailNextMethod("PUT", 1, 400) },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, allGroups...)
			now := r.clock(time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC))
			r.setArm(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC), 7, 3)
			old := r.mint("/home/x/proj")
			end := time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)
			r.setArm(end, 7, 3)
			setup(r)
			r.m.Reconcile(context.Background())
			if st := r.status().ExpiryUpdate; st != "replace" {
				t.Fatalf("minter ExpiryUpdate = %q, want replace", st)
			}
			if r.posts() != 2 {
				t.Fatalf("%d POSTs, want 2", r.posts())
			}
			fresh, err := r.m.Daily(context.Background(), r.approval("/home/x/proj", "", workerScope))
			if err != nil || fresh.Token == old.Token || !fresh.Expires.Equal(end) {
				t.Fatalf("after replace: %+v %v", fresh, err)
			}
			if ids := r.liveIDs(); len(ids) != 2 {
				t.Fatalf("live = %v: the old token must stay through its grace", ids)
			}
			var oldRec store.CFToken
			for _, rec := range r.records() {
				if rec.ID == old.RecordID {
					oldRec = rec
				}
			}
			if want := now.Add(15 * time.Minute); !oldRec.GraceUntil.Equal(want) {
				t.Fatalf("old record grace = %v, want %v", oldRec.GraceUntil, want)
			}
			if ext := r.eventsOf("cf-extend"); len(ext) != 1 || !strings.Contains(ext[0], "replaced") {
				t.Fatalf("cf-extend: %v", ext)
			}
			*now = now.Add(14 * time.Minute)
			r.m.Reconcile(context.Background())
			if len(r.liveIDs()) != 2 {
				t.Fatal("the old token was deleted before its grace ended")
			}
			*now = now.Add(time.Minute)
			r.m.Reconcile(context.Background())
			r.wantGone(old.RecordID)
			if ids := r.liveIDs(); len(ids) != 1 || ids[0] != fresh.RecordID {
				t.Fatalf("live = %v, want only %s", ids, fresh.RecordID)
			}
		})
	}
}

// Review Focus 4.
func TestDeleteRetried(t *testing.T) {
	r := newRig(t, allGroups...)
	now := r.clock(time.Now().Truncate(time.Second))
	r.setArm(now.Add(3*time.Hour), 7, 3)
	old := r.mint("/home/x/proj")
	r.fake.FailNext(1, 503)
	if err := r.m.Lock(context.Background(), ""); err == nil {
		t.Fatal("Lock reported success for a delete Cloudflare refused")
	}
	s, err := r.m.Daily(context.Background(), r.approval("/home/x/proj", "", workerScope))
	if err == nil && (s.Token == old.Token || s.RecordID == old.RecordID) {
		t.Fatal("Daily served the token whose delete failed")
	}
	if err != nil {
		wantMintErr(t, err, "locked", "")
	}
	recs := r.records()
	if len(recs) != 1 || recs[0].ID != old.RecordID || !recs[0].Deleting {
		t.Fatalf("records = %+v, want %s kept and Deleting", recs, old.RecordID)
	}
	if !r.m.Held("main") {
		t.Fatal("the minter was dropped while a delete is pending")
	}
	if ev := r.eventsOf("cf-delete"); len(ev) != 1 || !strings.Contains(ev[0], "Result:failed") {
		t.Fatalf("cf-delete: %v", ev)
	}
	*now = now.Add(time.Hour)
	r.m.Reconcile(context.Background())
	r.wantGone(old.RecordID)
	if r.m.Held("main") {
		t.Fatal("the minter stayed in memory with nothing live")
	}
}

// Lock("") deletes every daily token at once and stops new mints until
// the next arm epoch; the arm itself is untouched.
func TestLockCF(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	a := r.mint("/home/x/a")
	b := r.mint("/home/x/b")
	if err := r.m.Lock(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	r.wantGone(a.RecordID)
	r.wantGone(b.RecordID)
	_, err := r.m.Daily(context.Background(), r.approval("/home/x/a", "", workerScope))
	wantMintErr(t, err, "locked", "")
	if r.posts() != 2 {
		t.Fatalf("%d POSTs after lock cf", r.posts())
	}
	// A new arm epoch mints again.
	r.bumpArm()
	if _, err := r.m.Daily(context.Background(), r.approval("/home/x/a", "", workerScope)); err != nil {
		t.Fatal(err)
	}
}

// Lock of one record ends that record and its project's mints for the epoch.
func TestLockOneRecord(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	a := r.mint("/home/x/a")
	b := r.mint("/home/x/b")
	if err := r.m.Lock(context.Background(), a.RecordID); err != nil {
		t.Fatal(err)
	}
	r.wantGone(a.RecordID)
	if ids := r.liveIDs(); len(ids) != 1 || ids[0] != b.RecordID {
		t.Fatalf("live = %v", ids)
	}
	_, err := r.m.Daily(context.Background(), r.approval("/home/x/a", "", workerScope))
	wantMintErr(t, err, "locked", "")
	if s, err := r.m.Daily(context.Background(), r.approval("/home/x/b", "", workerScope)); err != nil || s.Token != b.Token {
		t.Fatalf("project b: %+v %v", s, err)
	}
}

// A lock cf that lands while a mint is in flight is not missed.
func TestLockCFDuringMint(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	a := r.approval("/home/x/a", "", workerScope)
	done := make(chan error, 1)
	r.fake.SetCreateHook(func() {
		go func() { done <- r.m.Lock(context.Background(), "") }()
		time.Sleep(50 * time.Millisecond)
	})
	_, err := r.m.Daily(context.Background(), a)
	if lerr := <-done; lerr != nil {
		t.Fatal(lerr)
	}
	if err == nil {
		// The mint recorded first: the lock must have deleted it.
		if live := r.fake.Live(); len(live) != 0 {
			t.Fatalf("live = %+v", live)
		}
	} else {
		wantMintErr(t, err, "locked", "")
	}
	r.m.Reconcile(context.Background())
	if live := r.fake.Live(); len(live) != 0 || len(r.records()) != 0 {
		t.Fatalf("live = %+v, records = %+v", live, r.records())
	}
}

func TestMinterDroppedWhenIdle(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	a := r.mint("/home/x/a")
	b := r.mint("/home/x/b")
	if !r.m.Held("main") || !r.m.Loaded("main") {
		t.Fatal("not held while tokens are live")
	}
	// One of two deleted: still held for the other.
	if err := r.m.Lock(context.Background(), a.RecordID); err != nil {
		t.Fatal(err)
	}
	r.m.Reconcile(context.Background())
	if !r.m.Held("main") {
		t.Fatal("dropped while a token is still live")
	}
	if err := r.m.Lock(context.Background(), b.RecordID); err != nil {
		t.Fatal(err)
	}
	r.m.Reconcile(context.Background())
	if r.m.Held("main") || r.m.Loaded("main") {
		t.Fatal("the minter stayed in memory with nothing live")
	}
}

// restart builds a new Manager over the same state, as a broker restart
// does: nothing is held, and the grants epochs are new.
func (r *rig) restart() {
	r.build()
	r.setArm(time.Time{}, 1001, 2002)
}

func (r *rig) createRaw(name string) string {
	r.t.Helper()
	tok, err := r.api.Create(context.Background(), cfapi.Minter{Name: "main", Kind: cfapi.KindAccount, AccountID: acct, Token: []byte(r.token)},
		cfapi.TokenSpec{Name: name, Policies: r.policies(), ExpiresOn: time.Now().Add(time.Hour)})
	if err != nil {
		r.t.Fatal(err)
	}
	return tok.ID
}

func groupIDByName(name string) string {
	for _, g := range cffake.DefaultGroups() {
		if g.Name == name {
			return g.ID
		}
	}
	return ""
}

func (r *rig) policies() []cfapi.Policy {
	return []cfapi.Policy{{Effect: "allow", PermissionGroups: []cfapi.GroupRef{{ID: groupIDByName(cfapi.GroupWorkersEditor)}},
		Resources: map[string]any{"com.cloudflare.api.account." + acct: "*"}}}
}

func TestCleanupAtStartup(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	a := r.mint("/home/x/a")
	b := r.mint("/home/x/b")
	orphan := r.createRaw("opgate host-a x daily 2026-12-08")
	orphanChange := r.createRaw("opgate host-a change req-1")
	stored := r.createRaw("opgate host-a x stored 2026-12-08")
	other := r.createRaw("other")
	otherHost := r.createRaw("opgate host-b x daily 2026-12-08")
	r.restart()
	if r.m.Held("main") {
		t.Fatal("a fresh manager holds the minter")
	}
	r.m.LoadForCleanup()
	if n := r.m.Cleanup(context.Background()); n != 0 {
		t.Fatalf("Cleanup left %d", n)
	}
	r.wantGone(a.RecordID)
	r.wantGone(b.RecordID)
	for _, id := range []string{orphan, orphanChange} {
		for _, live := range r.liveIDs() {
			if live == id {
				t.Fatalf("orphan %s survived cleanup", id)
			}
		}
	}
	ids := r.liveIDs()
	if len(ids) != 3 || ids[0] != stored || ids[1] != other || ids[2] != otherHost {
		t.Fatalf("live = %v, want %s %s %s", ids, stored, other, otherHost)
	}
	if r.m.Held("main") || r.m.Loaded("main") {
		t.Fatal("the minter stayed in memory after cleanup")
	}
	// Cleanup runs once: a later seal opening does not list again.
	lists := r.fake.Calls("GET", "/accounts/"+acct+"/tokens?")
	r.m.LoadForCleanup()
	r.m.Cleanup(context.Background())
	if got := r.fake.Calls("GET", "/accounts/"+acct+"/tokens?"); got != lists || r.m.Held("main") {
		t.Fatalf("a second cleanup listed again (%d -> %d) or held the minter", lists, got)
	}
}

// Cleanup keeps a record minted under the current epochs: only a previous
// broker's records (whose epochs can never match) are its business.
func TestCleanupKeepsCurrent(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	s := r.mint("/home/x/a")
	r.m.LoadForCleanup()
	if n := r.m.Cleanup(context.Background()); n != 0 {
		t.Fatalf("Cleanup left %d", n)
	}
	if ids := r.liveIDs(); len(ids) != 1 || ids[0] != s.RecordID {
		t.Fatalf("live = %v", ids)
	}
	if again, err := r.m.Daily(context.Background(), r.approval("/home/x/a", "", workerScope)); err != nil || again != s {
		t.Fatalf("after cleanup: %+v %v", again, err)
	}
}

func TestCleanupDeferredUnderPRF(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	a := r.mint("/home/x/a")
	orphan := r.createRaw("opgate host-a x daily 2026-12-08")
	r.restart()
	r.locked = true // PRF-only: the seal stays closed at startup
	r.m.LoadForCleanup()
	if n := r.m.Cleanup(context.Background()); n != 1 {
		t.Fatalf("Cleanup reported %d awaiting, want 1", n)
	}
	if got := r.m.AwaitingCleanup(); got != 1 {
		t.Fatalf("AwaitingCleanup = %d", got)
	}
	if ids := r.liveIDs(); len(ids) != 2 || len(r.records()) != 1 {
		t.Fatalf("live = %v, records = %+v: nothing may be deleted before the seal opens", ids, r.records())
	}
	r.m.Reconcile(context.Background())
	if len(r.records()) != 1 {
		t.Fatal("a pass deleted a record its minter cannot reach")
	}
	// The next approval opens the seal.
	r.locked = false
	r.m.LoadForCleanup()
	if n := r.m.Cleanup(context.Background()); n != 0 {
		t.Fatalf("Cleanup left %d", n)
	}
	r.wantGone(a.RecordID)
	if ids := r.liveIDs(); len(ids) != 0 {
		t.Fatalf("live = %v (orphan %s)\n%s", ids, orphan, r.allEvents())
	}
	if r.m.AwaitingCleanup() != 0 || r.m.Held("main") {
		t.Fatal("cleanup left state behind")
	}
}

// Cleanup's listing never takes a token whose record is still being
// written for an orphan.
func TestCleanupSparesMintInFlight(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	done := make(chan int, 1)
	// Cleanup starts between Cloudflare's create answer and the record write.
	r.api = afterCreate{Client: r.api, f: func() {
		go func() { done <- r.m.Cleanup(context.Background()) }()
		time.Sleep(100 * time.Millisecond)
	}}
	r.build()
	r.m.LoadForCleanup()
	s, err := r.m.Daily(context.Background(), r.approval("/home/x/a", "", workerScope))
	if err != nil {
		t.Fatal(err)
	}
	<-done
	if ids := r.liveIDs(); len(ids) != 1 || ids[0] != s.RecordID {
		t.Fatalf("live = %v, want the served %s:\n%s", ids, s.RecordID, r.allEvents())
	}
}

type afterCreate struct {
	cfapi.Client
	f func()
}

func (a afterCreate) Create(ctx context.Context, m cfapi.Minter, spec cfapi.TokenSpec) (cfapi.Token, error) {
	t, err := a.Client.Create(ctx, m, spec)
	a.f()
	return t, err
}

// Fix round 1, item 1: a lock while disarmed must not outlive the next arm,
// which starts at the same epoch.
func TestLockWhileDisarmedDoesNotBlockNextArm(t *testing.T) {
	r := newRig(t, allGroups...)
	r.setArm(time.Time{}, 7, 3)
	if err := r.m.Lock(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	r.setArm(time.Now().Add(time.Hour).Truncate(time.Second), 7, 3) // arming from off keeps the epoch
	r.mint("/home/x/a")
	// Lock(recordID) while disarmed: the record is from an ended arm.
	s := r.mint("/home/x/b")
	r.setArm(time.Time{}, 8, 3) // Lock arm
	if err := r.m.Lock(context.Background(), s.RecordID); err != nil {
		t.Fatal(err)
	}
	r.wantGone(s.RecordID)
	r.setArm(time.Now().Add(time.Hour).Truncate(time.Second), 8, 3)
	if again := r.mint("/home/x/b"); again.RecordID == s.RecordID {
		t.Fatal("served the deleted token")
	}
}

// Fix round 1, item 3: Lock does not delete again what a pass deleted
// while Lock waited for its turn.
func TestLockSkipsRecordsAPassDeleted(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	s := r.mint("/home/x/a")
	r.bumpArm() // the record is now stale for a pass too
	// Something else keeps the minter in memory after the pass deletes the
	// record, as another live token would.
	if err := r.m.Load("main", "other holder"); err != nil {
		t.Fatal(err)
	}
	unlock := cfmint.HoldPass(r.m)
	done := make(chan error, 1)
	go func() { done <- r.m.Lock(context.Background(), "") }()
	waitFor(t, "Lock never marked the record", func() bool {
		recs := r.records()
		return len(recs) == 1 && recs[0].Deleting
	})
	time.Sleep(20 * time.Millisecond) // Lock is now waiting for the pass
	cfmint.PassHeld(r.m, context.Background())
	unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	r.wantGone(s.RecordID)
	if n := r.fake.Calls("DELETE", "/accounts/"); n != 1 {
		t.Fatalf("%d DELETEs, want 1", n)
	}
	if ev := r.eventsOf("cf-delete"); len(ev) != 1 {
		t.Fatalf("cf-delete events: %v", ev)
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// Fix round 1, item 4: with no [cloudflare] (shutdown of an unconfigured
// host), and with nothing to lock, Lock writes no state.
func TestLockWritesNothingWhenIdle(t *testing.T) {
	r := newRig(t, allGroups...)
	path := filepath.Join(r.dir, "cloudflare.json")
	// newRig recorded the minter's verification; start from no state file.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	r.cfg = nil
	if err := r.m.Lock(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("an unconfigured Lock wrote %s: %v", path, err)
	}
	r.cfg = &config.Cloudflare{HostLabel: "host-a", Minters: map[string]config.CFMinter{
		"main": {Name: "main", Kind: "account", Label: "Cloudflare: main", AccountID: acct},
	}}
	r.armed()
	if err := r.m.Lock(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("a Lock with nothing to lock wrote %s: %v", path, err)
	}
}

// Fix round 1, item 5: a failing delete or extension is retried at most
// once per RetryEvery however often passes run; Lock still acts at once.
func TestRetryBackoff(t *testing.T) {
	r := newRig(t, allGroups...)
	now := r.clock(time.Now().Truncate(time.Second))
	r.setArm(now.Add(3*time.Hour), 7, 3)
	a := r.mint("/home/x/a")
	b := r.mint("/home/x/b")
	deletes := func() int { return r.fake.Calls("DELETE", "/accounts/") }
	r.fake.FailNextMethod("DELETE", 1000, 503)
	if err := r.m.Lock(context.Background(), a.RecordID); err == nil {
		t.Fatal("Lock reported success")
	}
	if deletes() != 1 {
		t.Fatalf("%d DELETEs", deletes())
	}
	for range 5 {
		r.m.Reconcile(context.Background())
	}
	*now = now.Add(cfmint.RetryEvery - time.Second)
	r.m.Reconcile(context.Background())
	if deletes() != 1 {
		t.Fatalf("%d DELETEs within the retry interval, want 1", deletes())
	}
	// A newly locked record is acted on at once.
	if err := r.m.Lock(context.Background(), b.RecordID); err == nil {
		t.Fatal("Lock reported success")
	}
	if deletes() != 2 {
		t.Fatalf("%d DELETEs after a new Lock, want 2", deletes())
	}
	*now = now.Add(time.Second)
	r.m.Reconcile(context.Background())
	r.m.Reconcile(context.Background())
	if deletes() != 3 {
		t.Fatalf("%d DELETEs after the interval, want 3 (one retry of a)", deletes())
	}
	r.fake.FailNextMethod("DELETE", 0, 0)
	*now = now.Add(cfmint.RetryEvery)
	r.m.Reconcile(context.Background())
	r.wantGone(a.RecordID)
	r.wantGone(b.RecordID)

	// Extensions: a 503 on the PUT is retried at most once per interval.
	c := r.mint("/home/x/c")
	_ = c
	puts := func() int { return r.fake.Calls("PUT", "/accounts/") }
	r.fake.FailNextMethod("PUT", 1000, 503)
	r.setArm(now.Add(5*time.Hour), 7, 3)
	for range 4 {
		r.m.Reconcile(context.Background())
	}
	if puts() != 1 {
		t.Fatalf("%d PUTs, want 1", puts())
	}
	*now = now.Add(cfmint.RetryEvery)
	r.m.Reconcile(context.Background())
	if puts() != 2 {
		t.Fatalf("%d PUTs after the interval, want 2", puts())
	}
}

// Snapshot lists the tokens being served and counts the ones awaiting
// cleanup; a token whose arm ended is the second, not the first.
func TestSnapshot(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	a := r.mint("/home/x/a")
	snap := r.m.Snapshot()
	if len(snap.Tokens) != 1 || snap.Tokens[0].ID != a.RecordID || snap.AwaitingCleanup != 0 {
		t.Fatalf("snapshot = %+v", snap)
	}
	// Mark it deleted-pending, as Lock does before it calls Cloudflare.
	if err := r.st.UpdateCF(func(s *store.CFState) error { s.Tokens[0].Deleting = true; return nil }); err != nil {
		t.Fatal(err)
	}
	snap = r.m.Snapshot()
	if len(snap.Tokens) != 0 || snap.AwaitingCleanup != 1 {
		t.Fatalf("after marking: %+v", snap)
	}
}

// A legacy record that already holds an account is backfilled as an
// account minter's, whatever the minter is configured as now.
func TestBackfillKeepsRecordedAccount(t *testing.T) {
	r := newRig(t, allGroups...)
	if err := r.st.UpdateCF(func(s *store.CFState) error {
		s.Tokens = append(s.Tokens, store.CFToken{ID: "legacy", Minter: "main", Mode: "daily", Project: "/p", Account: "old-account"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r.cfg = &config.Cloudflare{HostLabel: "host-a", Minters: map[string]config.CFMinter{
		"main": {Name: "main", Kind: "user", Label: "Cloudflare: main"},
	}}
	r.m.BackfillTokens()
	if rec := r.records()[0]; rec.MinterKind != "account" || rec.Account != "old-account" {
		t.Fatalf("backfilled kind %q, account kept %v", rec.MinterKind, rec.Account == "old-account")
	}
}

// failGetAfterPut answers every Get after a successful Update with an
// error: the expiry moved at Cloudflare, but the record is never told.
type failGetAfterPut struct {
	cfapi.Client
	mu  sync.Mutex
	put bool
}

func (f *failGetAfterPut) Update(ctx context.Context, m cfapi.Minter, id string, spec cfapi.TokenSpec) error {
	err := f.Client.Update(ctx, m, id, spec)
	f.mu.Lock()
	f.put = f.put || err == nil
	f.mu.Unlock()
	return err
}

func (f *failGetAfterPut) Get(ctx context.Context, m cfapi.Minter, id string) (cfapi.Token, error) {
	f.mu.Lock()
	put := f.put
	f.mu.Unlock()
	if put {
		return cfapi.Token{}, errors.New("injected failure")
	}
	return f.Client.Get(ctx, m, id)
}

// An extension that reached Cloudflare but not the record still counts:
// a record whose minter is gone is dropped only after the later expiry.
func TestDropWaitsForUnrecordedExtension(t *testing.T) {
	r := newRig(t, allGroups...)
	r.api = &failGetAfterPut{Client: r.api}
	r.build()
	now := r.clock(time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC))
	r.setArm(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC), 7, 3)
	s := r.mint("/home/x/proj")
	end := time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)
	r.setArm(end, 7, 3)
	r.m.Reconcile(context.Background())
	if live := r.fake.Live(); len(live) != 1 || !live[0].ExpiresOn.Equal(end) {
		t.Fatalf("the extension did not reach Cloudflare: %+v", live)
	}
	r.cfg = &config.Cloudflare{HostLabel: "host-a", Minters: map[string]config.CFMinter{}}
	*now = time.Date(2026, 12, 8, 13, 0, 0, 0, time.UTC)
	r.m.Reconcile(context.Background())
	if rec := r.records(); len(rec) != 1 || rec[0].ID != s.RecordID {
		t.Fatalf("dropped before the extended expiry: %+v", rec)
	}
	// Within the clock-skew margin past it, still kept.
	*now = end.Add(time.Minute)
	r.m.Reconcile(context.Background())
	if len(r.records()) != 1 {
		t.Fatal("dropped within the margin after the extended expiry")
	}
	*now = end.Add(cfmint.DropMargin)
	r.m.Reconcile(context.Background())
	if rec := r.records(); len(rec) != 0 {
		t.Fatalf("not dropped after the extended expiry: %+v", rec)
	}
	if r.fake.Calls("DELETE", "/") != 0 {
		t.Fatal("a delete was sent")
	}
}

// An extension sends the filter recorded at mint, not the one Cloudflare
// returned: a response that came back without its condition must not drop
// the token's IP filter. The read-back then cannot confirm the filter, so the
// token is replaced rather than counted as extended.
func TestRearmExtendKeepsRecordedFilter(t *testing.T) {
	for name, hide := range map[string]bool{"visible": false, "hidden": true} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, allGroups...)
			cidrs := []string{"192.0.2.0/24"}
			r.useMintedIP(cidrs, false)
			r.clock(time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC))
			r.setArm(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC), 7, 3)
			s := r.mint("/home/x/proj")
			r.fake.SetHideCondition(hide)
			r.setArm(time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC), 7, 3)
			r.m.Reconcile(context.Background())
			for _, tok := range r.fake.Live() {
				if len(tok.IPIn) != 1 || tok.IPIn[0] != cidrs[0] {
					t.Fatalf("token %s has filter %v, want %v", tok.ID, tok.IPIn, cidrs)
				}
			}
			want, posts := "in-place", 1
			if hide {
				want, posts = "replace", 2
			}
			if st := r.status().ExpiryUpdate; st != want {
				t.Fatalf("ExpiryUpdate = %q, want %q", st, want)
			}
			if r.posts() != posts {
				t.Fatalf("%d POSTs, want %d", r.posts(), posts)
			}
			if !hide {
				if live := r.fake.Live(); len(live) != 1 || live[0].ID != s.RecordID {
					t.Fatalf("live = %+v", live)
				}
			}
		})
	}
}

// A token is extended in place only under the approval it was minted from.
// After a re-approval with another scope, extending would hand the old
// token the new scope, so it is replaced from the new approval instead; a
// record from before Digest is replaced the same way.
func TestRearmAfterReapprovalReplaces(t *testing.T) {
	for name, change := range map[string]func(*rig){
		"reapproved": func(r *rig) {
			r.approval("/home/x/proj", "", `{"minter":"main","account":["Workers Scripts Write","Workers Editor"]}`)
		},
		"no digest": func(r *rig) {
			if err := r.st.UpdateCF(func(s *store.CFState) error {
				s.Tokens[0].Digest = ""
				return nil
			}); err != nil {
				r.t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, allGroups...)
			r.clock(time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC))
			r.setArm(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC), 7, 3)
			old := r.mint("/home/x/proj")
			change(r)
			r.setArm(time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC), 7, 3)
			r.m.Reconcile(context.Background())
			if n := r.fake.Calls("PUT", "/accounts/"); n != 0 {
				t.Fatalf("%d PUTs: the old token was updated in place", n)
			}
			if r.posts() != 2 {
				t.Fatalf("%d POSTs, want 2", r.posts())
			}
			for _, rec := range r.records() {
				if rec.ID == old.RecordID && rec.GraceUntil.IsZero() {
					t.Fatalf("old record %+v is not in grace", rec)
				}
			}
			if st := r.status().ExpiryUpdate; st == "replace" {
				t.Fatal("a scope change marked the minter's in-place updates as failing")
			}
		})
	}
}
