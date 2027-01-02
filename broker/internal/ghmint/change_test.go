package ghmint_test

import (
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/ghmint"
)

func TestChangeWindowRemints(t *testing.T) {
	r := newRig(t)
	c := r.addChange("c1", 2*time.Hour)
	s1 := must[ghmint.Served](t)(r.m.Change(t.Context(), c.ID, project))
	rec, _ := r.record(s1.RecordID)
	if rec.Mode != "change" || rec.Change != c.ID || !rec.WindowEnd.Equal(c.Until) {
		t.Fatalf("record = %+v", rec)
	}

	r.advance(51 * time.Minute)
	s2 := must[ghmint.Served](t)(r.m.Change(t.Context(), c.ID, project))
	if s2.Token == s1.Token {
		t.Fatal("first token reused with 9 minutes left")
	}

	// At 1h42 the second token has 9 minutes left and ends before the
	// window: a third is minted, which outlives the window.
	r.advance(51 * time.Minute)
	s3 := must[ghmint.Served](t)(r.m.Change(t.Context(), c.ID, project))
	if s3.Token == s2.Token {
		t.Fatal("second token reused although it ends before the window")
	}
	if !s3.ExpiresAt.Equal(c.Until) {
		t.Fatalf("served expiry %v, want the window's end %v", s3.ExpiresAt, c.Until)
	}
	// Ample time left: reused, its expiry capped at the window's end.
	r.advance(13 * time.Minute)
	if s := must[ghmint.Served](t)(r.m.Change(t.Context(), c.ID, project)); s != s3 {
		t.Fatal("a token that lasts the window was replaced")
	}

	r.advance(5 * time.Minute) // 2h01: the window has closed
	_, err := r.m.Change(t.Context(), c.ID, project)
	wantWord(t, err, "expired")
	r.m.Reconcile(t.Context())
	if r.isLive(s3.Token) {
		t.Fatal("last token live after the window closed")
	}
	if len(r.tokens()) != 0 {
		t.Fatalf("%d records left after the window", len(r.tokens()))
	}
	if n := r.calls("POST"); n != 3 {
		t.Fatalf("%d creates, want 3", n)
	}
}

func TestChangeBoundToProject(t *testing.T) {
	r := newRig(t)
	c := r.addChange("c1", time.Hour)
	_, err := r.m.Change(t.Context(), c.ID, "/home/user/other-project")
	wantWord(t, err, "not_found")
	_, err = r.m.Change(t.Context(), "nope", project)
	wantWord(t, err, "not_found")
	if n := r.calls("POST"); n != 0 {
		t.Fatalf("%d creates", n)
	}
}

func TestChangeMintFailureRecorded(t *testing.T) {
	r := newRig(t)
	c := r.addChange("c1", time.Hour)
	r.fake.FailNext(502)
	_, err := r.m.Change(t.Context(), c.ID, project)
	wantWord(t, err, "mint_failed")
	if got := r.change(c.ID).MintError; got == "" {
		t.Fatal("mint failure not recorded on the change")
	}
	if got := r.st.GH().Minters["main"].LastMintError; got == "" {
		t.Fatal("mint failure not recorded on the minter")
	}
	must[ghmint.Served](t)(r.m.Change(t.Context(), c.ID, project))
	if got := r.change(c.ID).MintError; got != "" {
		t.Fatalf("MintError %q kept after a good mint", got)
	}
	if got := r.st.GH().Minters["main"].LastMintError; got != "" {
		t.Fatalf("minter LastMintError %q kept after a good mint", got)
	}
}

// A change outlives the seal: its key hold keeps it mintable while
// closed, and a release once it ends drops the key.
func TestChangeHoldReleasedWhenEnded(t *testing.T) {
	r := newRig(t)
	c := r.addChange("c1", time.Hour)
	if err := r.m.Load("main", ghmint.ChangeReason(c.ID)); err != nil {
		t.Fatal(err)
	}
	r.setLocked(true)
	must[ghmint.Served](t)(r.m.Change(t.Context(), c.ID, project))
	r.advance(time.Hour)
	r.m.Reconcile(t.Context())
	if r.m.Held("main") {
		t.Fatal("key still held after the change ended")
	}
}
