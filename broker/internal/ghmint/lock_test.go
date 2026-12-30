package ghmint_test

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/ghmint"
)

func TestLockAllRevokesEverything(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	c := r.addChange("c1", 2*time.Hour)
	d := must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	cs := must[ghmint.Served](t)(r.m.Change(t.Context(), c.ID, project))

	changed, err := r.m.LockAll(t.Context())
	if err != nil || !changed {
		t.Fatalf("LockAll = %v, %v", changed, err)
	}
	if live := r.fake.Live(); len(live) != 0 {
		t.Fatalf("%d tokens live after lock all", len(live))
	}
	if len(r.tokens()) != 0 {
		t.Fatal("records kept after lock all")
	}
	if !r.change(c.ID).Locked {
		t.Fatal("change not locked")
	}
	_, err = r.m.Daily(t.Context(), a)
	wantWord(t, err, "locked")
	_, err = r.m.Change(t.Context(), c.ID, project)
	wantWord(t, err, "locked")
	if n := r.calls("POST"); n != 2 {
		t.Fatalf("%d creates after the lock", n-2)
	}
	if changed, err := r.m.LockAll(t.Context()); err != nil || changed {
		t.Fatalf("repeat LockAll = %v, %v; want no change", changed, err)
	}
	// A new arm epoch lifts the daily stop.
	r.setArm(ghmint.ArmState{Until: r.clock().Add(time.Hour), Epoch: 2, AllEpoch: 1})
	if s := must[ghmint.Served](t)(r.m.Daily(t.Context(), a)); s.Token == d.Token || s.Token == cs.Token {
		t.Fatal("a revoked token was served")
	}
}

func TestLockChangeOnlyThatChange(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	c1, c2 := r.addChange("c1", time.Hour), r.addChange("c2", time.Hour)
	d := must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	t1 := must[ghmint.Served](t)(r.m.Change(t.Context(), c1.ID, project))
	t2 := must[ghmint.Served](t)(r.m.Change(t.Context(), c2.ID, project))

	if err := r.m.LockChange(t.Context(), c1.ID); err != nil {
		t.Fatal(err)
	}
	if r.isLive(t1.Token) {
		t.Fatal("locked change's token still live")
	}
	for name, tok := range map[string]string{"daily": d.Token, "c2": t2.Token} {
		if !r.isLive(tok) {
			t.Fatalf("%s token revoked by another change's lock", name)
		}
	}
	if !r.change(c1.ID).Locked || r.change(c2.ID).Locked {
		t.Fatal("wrong change marked locked")
	}
	_, err := r.m.Change(t.Context(), c1.ID, project)
	wantWord(t, err, "locked")
	err = r.m.LockChange(t.Context(), "nope")
	wantWord(t, err, "not_found")
}

func TestLockRecord(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	c := r.addChange("c1", time.Hour)
	d := must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	cs := must[ghmint.Served](t)(r.m.Change(t.Context(), c.ID, project))
	if err := r.m.Lock(t.Context(), d.RecordID); err != nil {
		t.Fatal(err)
	}
	if r.isLive(d.Token) || !r.isLive(cs.Token) {
		t.Fatal("Lock revoked the wrong token")
	}
	_, err := r.m.Daily(t.Context(), a)
	wantWord(t, err, "locked")
	wantWord(t, r.m.Lock(t.Context(), "nope"), "not_found")
}

func TestLockDuringMintRevokesResult(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	arrived, release := r.fake.BlockCreate()
	defer release()
	done := make(chan error, 1)
	go func() {
		_, err := r.m.Daily(t.Context(), a)
		done <- err
	}()
	<-arrived
	if _, err := r.m.LockAll(t.Context()); err != nil {
		t.Fatal(err)
	}
	release()
	wantWord(t, <-done, "locked")
	if live := r.fake.Live(); len(live) != 0 {
		t.Fatalf("token minted during the lock is live: %d", len(live))
	}
	if len(r.tokens()) != 0 {
		t.Fatal("record kept for the revoked token")
	}
	if n := r.calls("POST"); n != 1 {
		t.Fatalf("%d creates, want 1", n)
	}
}

func TestRevokeFailureKeepsRecord(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	d := must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	r.fake.FailNext(502)
	wantWord(t, r.m.Lock(t.Context(), d.RecordID), "unavailable")
	rec, ok := r.record(d.RecordID)
	if !ok || !rec.Revoking {
		t.Fatalf("record after a failed revoke = %+v (present %v)", rec, ok)
	}
	if ghmint.ValueCount(r.m) != 1 || ghmint.Servable(r.m, d.RecordID) {
		t.Fatal("after a failed revoke the value must stay in memory, not servable")
	}
	if strings.Contains(r.stateText(), fakePrefix) {
		t.Fatal("state files hold a token value while a revoke is retried")
	}
	if _, err := r.m.Daily(t.Context(), a); err == nil {
		t.Fatal("served after its lock")
	}
	r.advance(ghmint.RetryEvery)
	r.m.Reconcile(t.Context())
	if r.isLive(d.Token) {
		t.Fatal("the sweep did not retry the revoke")
	}
	if _, ok := r.record(d.RecordID); ok {
		t.Fatal("record kept after the retried revoke")
	}
}

func TestShutdownRevokesAll(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	c := r.addChange("c1", time.Hour)
	must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	must[ghmint.Served](t)(r.m.Change(t.Context(), c.ID, project))
	if n := r.m.Shutdown(t.Context()); n != 0 {
		t.Fatalf("Shutdown reported %d failures", n)
	}
	if live := r.fake.Live(); len(live) != 0 {
		t.Fatalf("%d tokens live after shutdown", len(live))
	}
	if len(r.tokens()) != 0 {
		t.Fatal("records kept after shutdown")
	}
	_, err := r.m.Daily(t.Context(), a)
	wantWord(t, err, "unavailable")
}

func TestShutdownDrainsInFlightMint(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	arrived, release := r.fake.BlockCreate()
	defer release()
	done := make(chan error, 1)
	go func() { _, err := r.m.Daily(t.Context(), a); done <- err }()
	<-arrived
	shut := make(chan int, 1)
	go func() { shut <- r.m.Shutdown(t.Context()) }()
	for !ghmint.Stopped(r.m) {
		runtime.Gosched()
	}
	select {
	case <-shut:
		t.Fatal("Shutdown returned with a mint in flight")
	default:
	}
	release()
	if n := <-shut; n != 0 {
		t.Fatalf("Shutdown reported %d failures", n)
	}
	// Checked before the mint's caller is heard from: Shutdown waited.
	if live := r.fake.Live(); len(live) != 0 {
		t.Fatal("Shutdown returned with the in-flight token live")
	}
	wantWord(t, <-done, "unavailable")
	if _, err := r.m.Daily(t.Context(), a); err == nil || r.calls("POST") != 1 {
		t.Fatal("a mint started after shutdown")
	}
}

// A mint stuck in flight cannot use up Shutdown's deadline before the
// recorded tokens are revoked.
func TestShutdownTimeoutCountsInFlight(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	c := r.addChange("c1", time.Hour)
	recorded := must[ghmint.Served](t)(r.m.Change(t.Context(), c.ID, project))
	arrived, release := r.fake.BlockCreate()
	defer release()
	done := make(chan error, 1)
	go func() { _, err := r.m.Daily(t.Context(), a); done <- err }()
	<-arrived
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if n := r.m.Shutdown(ctx); n != 1 {
		t.Fatalf("Shutdown reported %d, want the 1 mint in flight", n)
	}
	if r.isLive(recorded.Token) {
		t.Fatal("recorded token live after a Shutdown that timed out waiting")
	}
	release()
	wantWord(t, <-done, "unavailable")
	if live := r.fake.Live(); len(live) != 0 {
		t.Fatal("token minted during shutdown is live")
	}
}

// A mint whose token is in memory when Shutdown stops waiting counts once,
// not as both a token and a mint in flight.
func TestShutdownTimeoutAfterValueStored(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	paused, resume := make(chan struct{}), make(chan struct{})
	ghmint.AfterValueStored(t, func() {
		close(paused)
		<-resume
	})
	done := make(chan error, 1)
	go func() { _, err := r.m.Daily(t.Context(), a); done <- err }()
	<-paused
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	n := r.m.Shutdown(ctx)
	close(resume)
	if n != 1 {
		t.Fatalf("Shutdown reported %d, want 1", n)
	}
	wantWord(t, <-done, "unavailable")
	if live := r.fake.Live(); len(live) != 0 {
		t.Fatal("the paused mint's token is live")
	}
}

// A token whose revoke fails at shutdown counts once.
func TestShutdownCountsDistinctTokens(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	r.fake.FailNext(502)
	if n := r.m.Shutdown(t.Context()); n != 1 {
		t.Fatalf("Shutdown reported %d, want 1", n)
	}
}

// A change mint that commits while a lock is under way is revoked before
// the lock returns.
func TestLockCatchesMintInGap(t *testing.T) {
	r := newRig(t)
	c := r.addChange("c1", time.Hour)
	arrived, release := r.fake.BlockCreate()
	defer release()
	done := make(chan error, 1)
	var served ghmint.Served
	go func() {
		var err error
		served, err = r.m.Change(t.Context(), c.ID, project)
		done <- err
	}()
	<-arrived
	// The lock has chosen the change but not yet ended it: the mint passes
	// its admit and commits here, and the lock must still revoke it.
	var mintErr error
	ghmint.AfterChangeSnapshot(t, func() {
		release()
		mintErr = <-done
	})
	if err := r.m.LockChange(t.Context(), c.ID); err != nil {
		t.Fatal(err)
	}
	if mintErr != nil {
		t.Fatalf("the mint in the gap did not commit: %v", mintErr)
	}
	if live := r.fake.Live(); len(live) != 0 {
		t.Fatalf("token minted during the lock is live (served %q)", served.RecordID)
	}
	if len(r.tokens()) != 0 {
		t.Fatal("record left after the lock")
	}
}

// A lock whose store write fails still stops serving and revokes, and
// says it was not recorded; a later pass records it.
func TestLockWriteFailureStillRevokes(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	c1, c2 := r.addChange("c1", time.Hour), r.addChange("c2", time.Hour)
	d := must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	t1 := must[ghmint.Served](t)(r.m.Change(t.Context(), c1.ID, project))
	t2 := must[ghmint.Served](t)(r.m.Change(t.Context(), c2.ID, project))

	restore := ghmint.FailWrites(t, errors.New("injected write failure"))
	wantWord(t, r.m.LockChange(t.Context(), c1.ID), "unavailable")
	if r.isLive(t1.Token) || !r.isLive(t2.Token) || !r.isLive(d.Token) {
		t.Fatal("LockChange with a failed write revoked the wrong tokens")
	}
	_, err := r.m.Change(t.Context(), c1.ID, project)
	wantWord(t, err, "locked")

	_, err = r.m.LockAll(t.Context())
	wantWord(t, err, "unavailable")
	if live := r.fake.Live(); len(live) != 0 {
		t.Fatalf("%d tokens live after LockAll with a failed write", len(live))
	}
	_, err = r.m.Daily(t.Context(), a)
	wantWord(t, err, "locked")
	_, err = r.m.Change(t.Context(), c2.ID, project)
	wantWord(t, err, "locked")

	restore()
	r.m.Reconcile(t.Context())
	if !r.change(c1.ID).Locked || !r.change(c2.ID).Locked {
		t.Fatal("a pass did not record the locks")
	}
	if n := len(r.tokens()); n != 0 {
		t.Fatalf("%d records left after the pass", n)
	}
	if n := ghmint.ValueCount(r.m); n != 0 {
		t.Fatalf("%d values left in memory", n)
	}
	_, err = r.m.Change(t.Context(), c1.ID, project)
	wantWord(t, err, "locked")
}
