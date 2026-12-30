package ghmint_test

import (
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
	if ghmint.ValueCount(r.m) != 1 {
		t.Fatal("value dropped after a failed revoke")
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
