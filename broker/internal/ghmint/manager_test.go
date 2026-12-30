package ghmint_test

import (
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/ghmint"
)

func TestVerifyAccountMismatch(t *testing.T) {
	r := newRig(t)
	r.mu.Lock()
	mc := r.cfg.Minters["main"]
	mc.Account = "other-org"
	r.cfg.Minters["main"] = mc
	r.mu.Unlock()
	// Approved against the configured account, which the installation is not.
	a := r.approve(projectScope)

	st, err := r.m.Verify(t.Context(), "main")
	wantWord(t, err, "mint_failed")
	if st.OK || st.Account != account || st.Error == "" {
		t.Fatalf("status = %+v", st)
	}
	if got := r.st.GH().Minters["main"]; got.OK || got.Error == "" {
		t.Fatalf("recorded status = %+v", got)
	}
	_, err = r.m.Daily(t.Context(), a)
	wantWord(t, err, "mint_failed")
	if n := r.calls("POST"); n != 0 {
		t.Fatalf("%d creates for a mismatched minter", n)
	}
	if r.m.Held("main") {
		t.Fatal("Verify left the key held")
	}
}

// A config edited after a good verification still stops the next mint.
func TestConfigChangedSinceVerify(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	r.mu.Lock()
	mc := r.cfg.Minters["main"]
	mc.AccountType = "User"
	r.cfg.Minters["main"] = mc
	r.mu.Unlock()
	_, err := r.m.Daily(t.Context(), a)
	wantWord(t, err, "mint_failed")
}

func TestSuspendedInstallation(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	key, _ := testKey(t)
	r.fake.AddApp(clientID, &key.PublicKey, installation(true), repo)

	_, err := r.m.Daily(t.Context(), a)
	wantWord(t, err, "scope_unsupported")
	if got := r.st.GH().Minters["main"].LastMintError; got == "" {
		t.Fatal("refusal not recorded on the minter")
	}
	st, err := r.m.Verify(t.Context(), "main")
	wantWord(t, err, "scope_unsupported")
	if !st.Suspended || st.OK {
		t.Fatalf("status = %+v", st)
	}
	_, err = r.m.Daily(t.Context(), a)
	wantWord(t, err, "scope_unsupported")
}

func TestHolds(t *testing.T) {
	r := newRig(t)
	if err := r.m.Load("main", "x"); err != nil {
		t.Fatal(err)
	}
	if err := r.m.Load("main", "y"); err != nil {
		t.Fatal(err)
	}
	if r.m.Release("main", "x") || !r.m.Held("main") {
		t.Fatal("released with a hold left")
	}
	if !r.m.Release("main", "y") || r.m.Held("main") {
		t.Fatal("last release did not drop the key")
	}
	r.setLocked(true)
	wantWord(t, r.m.Load("main", "x"), "locked")
	r.setLocked(false)
	wantWord(t, r.m.Load("absent", "x"), "not_enrolled")
}

func TestSnapshot(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	c := r.addChange("c1", 2*time.Hour)
	s := must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	snap := r.m.Snapshot()
	if len(snap.Tokens) != 1 || snap.Tokens[0].ID != s.RecordID || snap.Tokens[0].Box != nil {
		t.Fatalf("snapshot tokens = %+v", snap.Tokens)
	}
	if len(snap.Changes) != 1 || snap.Changes[0].ID != c.ID {
		t.Fatalf("snapshot changes = %+v", snap.Changes)
	}
	if !snap.Minters["main"].OK {
		t.Fatal("minter status missing")
	}
}

// A refused installation lookup keeps its word for the mints that follow.
func TestVerifyLookupFailureKeepsWord(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	key, _ := testKey(t)
	moved := installation(false)
	moved.ID = 87654321 // GitHub answers 404 for the configured installation
	r.fake.AddApp(clientID, &key.PublicKey, moved, repo)
	_, err := r.m.Verify(t.Context(), "main")
	wantWord(t, err, "scope_unsupported")
	_, err = r.m.Daily(t.Context(), a)
	wantWord(t, err, "scope_unsupported")
	if n := r.calls("POST"); n != 0 {
		t.Fatalf("%d creates after a failed verification", n)
	}
}
