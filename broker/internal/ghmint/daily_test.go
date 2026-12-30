package ghmint_test

import (
	"errors"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/ghbox"
	"github.com/dszp/agent-gate/broker/internal/ghmint"
)

func TestDailyMintsAndReuses(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	s1 := must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	if !r.isLive(s1.Token) {
		t.Fatalf("served token %q is not live at the fake", s1.RecordID)
	}
	rec, ok := r.record(s1.RecordID)
	if !ok {
		t.Fatal("no record for the served token")
	}
	if rec.Mode != "daily" || rec.Project != project || rec.Minter != "main" || rec.Digest != a.Digest ||
		rec.ArmEpoch != 1 || rec.AllEpoch != 1 || !rec.WindowEnd.Equal(r.arm.Until) {
		t.Fatalf("record = %+v", rec)
	}
	if !rec.ExpiresAt.Equal(r.clock().Add(time.Hour)) || !s1.ExpiresAt.Equal(rec.ExpiresAt) {
		t.Fatalf("expiry: record %v, served %v", rec.ExpiresAt, s1.ExpiresAt)
	}
	opened, err := ghbox.Open(r.revPriv, rec.Box)
	if err != nil || string(opened) != s1.Token {
		t.Fatalf("the record's box does not hold the served token (err %v)", err)
	}

	r.advance(30 * time.Minute)
	s2 := must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	if s2 != s1 {
		t.Fatalf("second call served another token: %q then %q", s1.RecordID, s2.RecordID)
	}
	if n := r.calls("POST"); n != 1 {
		t.Fatalf("%d creates, want 1", n)
	}
}

func TestDailyReplacesNearExpiry(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	old := must[ghmint.Served](t)(r.m.Daily(t.Context(), a))

	r.advance(51 * time.Minute) // 9 minutes left: under the reuse threshold
	next := must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	if next.Token == old.Token || next.RecordID == old.RecordID {
		t.Fatal("a token with 9 minutes left was reused")
	}
	rec, ok := r.record(old.RecordID)
	if !ok || !rec.GraceUntil.Equal(r.clock().Add(ghmint.ReplaceGrace)) {
		t.Fatalf("old record = %+v (present %v), want grace until now+%v", rec, ok, ghmint.ReplaceGrace)
	}
	if again := must[ghmint.Served](t)(r.m.Daily(t.Context(), a)); again != next {
		t.Fatal("the replacement is not the token served next")
	}

	r.m.Reconcile(t.Context())
	if _, ok := r.record(old.RecordID); !ok {
		t.Fatal("old record went before its grace ended")
	}
	r.advance(ghmint.ReplaceGrace)
	r.m.Reconcile(t.Context())
	if _, ok := r.record(old.RecordID); ok {
		t.Fatal("old record outlived its grace")
	}
	// The old token reached GitHub's expiry inside the grace, so it is
	// dropped without a revoke; the replacement is untouched.
	if n := r.calls("DELETE"); n != 0 {
		t.Fatalf("%d revokes sent for an expired token", n)
	}
	if !r.isLive(next.Token) {
		t.Fatal("replacement revoked")
	}
}

// A token replaced while it still outlives the grace is revoked when the
// grace ends.
func TestGraceEndRevokesUnexpired(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	old := must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	// Replace it by hand, as the replacement path does, with time left.
	if err := r.st.UpdateGH(func(g *ghStateAlias) error {
		g.Tokens[0].GraceUntil = r.clock().Add(ghmint.ReplaceGrace)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r.advance(ghmint.ReplaceGrace)
	r.m.Reconcile(t.Context())
	if r.isLive(old.Token) {
		t.Fatal("token still live after its grace")
	}
	if _, ok := r.record(old.RecordID); ok {
		t.Fatal("record kept after revoke")
	}
}

func TestDailyLockedWithoutArm(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	r.setArm(ghmint.ArmState{Epoch: 1, AllEpoch: 1})
	_, err := r.m.Daily(t.Context(), a)
	wantWord(t, err, "locked")
	if n := r.calls("POST"); n != 0 {
		t.Fatalf("%d creates with the arm off", n)
	}

	// A record minted under an earlier arm epoch is never served.
	r.setArm(ghmint.ArmState{Until: r.clock().Add(time.Hour), Epoch: 1, AllEpoch: 1})
	s1 := must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	r.setArm(ghmint.ArmState{Until: r.clock().Add(time.Hour), Epoch: 2, AllEpoch: 1})
	s2 := must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	if s2.Token == s1.Token {
		t.Fatal("token from an earlier arm epoch served")
	}
}

func TestArmEndRevokes(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(r *rig)
	}{
		{"arm off", func(r *rig) { r.setArm(ghmint.ArmState{Epoch: 1, AllEpoch: 1}) }},
		{"arm time up", func(r *rig) { r.advance(time.Hour - time.Minute) }},
		{"re-armed", func(r *rig) { r.setArm(ghmint.ArmState{Until: r.clock().Add(time.Hour), Epoch: 2, AllEpoch: 1}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			r.setArm(ghmint.ArmState{Until: r.clock().Add(time.Hour - time.Minute), Epoch: 1, AllEpoch: 1})
			a := r.approve(projectScope)
			c := r.addChange("c1", 2*time.Hour)
			s := must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
			if !s.ExpiresAt.Equal(r.arm.Until) {
				t.Fatalf("served expiry %v, want the arm's end %v", s.ExpiresAt, r.arm.Until)
			}
			cs := must[ghmint.Served](t)(r.m.Change(t.Context(), c.ID, project))
			tc.end(r)
			r.m.Reconcile(t.Context())
			if r.isLive(s.Token) {
				t.Fatal("daily token still live")
			}
			if _, ok := r.record(s.RecordID); ok {
				t.Fatal("daily record kept")
			}
			if !r.isLive(cs.Token) {
				t.Fatal("the arm's end revoked a change token")
			}
		})
	}
}

func TestRecordWrittenBeforeServe(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	ghmint.FailWrites(t, errors.New("injected write failure"))
	_, err := r.m.Daily(t.Context(), a)
	wantWord(t, err, "unavailable")
	if n := r.calls("POST"); n != 1 {
		t.Fatalf("%d creates, want 1", n)
	}
	if live := r.fake.Live(); len(live) != 0 {
		t.Fatalf("%d tokens live after a failed record write", len(live))
	}
	if n := ghmint.ValueCount(r.m); n != 0 {
		t.Fatalf("%d token values still in memory", n)
	}
}

func TestRevokeKeyMissingMintsNothing(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	r.mu.Lock()
	delete(r.sealed, "gh-revoke-pub")
	r.mu.Unlock()
	_, err := r.m.Daily(t.Context(), a)
	wantWord(t, err, "unavailable")
	if n := r.calls("POST"); n != 0 {
		t.Fatalf("%d creates without a revocation key", n)
	}
}

func TestDailyScopeChangedDuringMint(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	arrived, release := r.fake.BlockCreate()
	defer release()
	done := make(chan error, 1)
	go func() { _, err := r.m.Daily(t.Context(), a); done <- err }()
	<-arrived
	if err := r.st.UpdateGH(func(g *ghStateAlias) error { g.Scopes[0].Digest = "changed"; return nil }); err != nil {
		t.Fatal(err)
	}
	release()
	wantWord(t, <-done, "scope_changed")
	if live := r.fake.Live(); len(live) != 0 {
		t.Fatal("token minted for a changed scope is live")
	}
	if len(r.tokens()) != 0 {
		t.Fatal("record kept for a revoked token")
	}
}

// Near the arm's end the threshold still holds: a token with under
// ReuseMin left is replaced, even though it outlasts the arm.
func TestDailyShortArmWindowReplaces(t *testing.T) {
	r := newRig(t)
	r.setArm(ghmint.ArmState{Until: r.clock().Add(57 * time.Minute), Epoch: 1, AllEpoch: 1})
	a := r.approve(projectScope)
	old := must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	r.advance(51 * time.Minute) // 9 minutes left on the token, 6 on the arm
	next := must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	if next.Token == old.Token {
		t.Fatal("token with under 10 minutes left reused near the arm's end")
	}
	if !next.ExpiresAt.Equal(r.arm.Until) {
		t.Fatalf("served expiry %v, want the arm's end", next.ExpiresAt)
	}
}

// A cached token is not served once the stored approval changed or went,
// whatever approval the caller holds.
func TestDailyApprovalChangedBetweenCalls(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	if err := r.st.UpdateGH(func(g *ghStateAlias) error { g.Scopes[0].Digest = "changed"; return nil }); err != nil {
		t.Fatal(err)
	}
	_, err := r.m.Daily(t.Context(), a)
	wantWord(t, err, "scope_changed")
	if err := r.st.UpdateGH(func(g *ghStateAlias) error { g.Scopes = nil; return nil }); err != nil {
		t.Fatal(err)
	}
	_, err = r.m.Daily(t.Context(), a)
	wantWord(t, err, "scope_changed")
	if n := r.calls("POST"); n != 1 {
		t.Fatalf("%d creates, want 1", n)
	}
}
