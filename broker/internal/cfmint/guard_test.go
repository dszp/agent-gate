package cfmint_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/store"
)

// The deny list and the minter's verification are checked again at every
// mint, not only at approval: a reload that adds a deny entry, or a
// verification that fails, stops the next mint before it reaches Cloudflare.

func (r *rig) denyScriptsWrite() {
	cfg := *r.cfg
	cfg.Deny = []string{"Workers Scripts Write"}
	r.cfg = &cfg
}

func (r *rig) failMinter() {
	if err := r.st.UpdateCF(func(s *store.CFState) error {
		st := s.Minters["main"]
		st.Status = "failed: token status is \"disabled\""
		s.Minters["main"] = st
		return nil
	}); err != nil {
		r.t.Fatal(err)
	}
}

func TestDailyMintRefusesDeniedGroupAfterReload(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	a := r.approval("/home/x/proj", "", workerScope)
	r.denyScriptsWrite()
	_, err := r.m.Daily(context.Background(), a)
	wantMintErr(t, err, "scope_denied", "Workers Scripts Write")
	if r.posts() != 0 {
		t.Fatalf("a denied scope reached Cloudflare: %d posts", r.posts())
	}
}

func TestDailyMintRefusesFailedMinter(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	a := r.approval("/home/x/proj", "", workerScope)
	r.failMinter()
	_, err := r.m.Daily(context.Background(), a)
	wantMintErr(t, err, "mint_failed", "not verified")
	if r.posts() != 0 {
		t.Fatalf("a failed minter minted: %d posts", r.posts())
	}
}

func TestChangeMintRefusesDeniedGroupAfterReload(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	r.change("req-1", "/home/x/proj", 2*time.Hour)
	r.denyScriptsWrite()
	err := r.m.MintChange(context.Background(), "req-1")
	wantMintErr(t, err, "scope_denied", "Workers Scripts Write")
	if r.posts() != 0 {
		t.Fatalf("a denied scope reached Cloudflare: %d posts", r.posts())
	}
	if got := r.changeRecord("req-1").MintError; !strings.HasPrefix(got, "scope_denied: ") {
		t.Fatalf("MintError = %q", got)
	}
}

func TestChangeMintRefusesFailedMinter(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	r.change("req-1", "/home/x/proj", 2*time.Hour)
	r.failMinter()
	_, err := r.m.Change(context.Background(), "req-1", "/home/x/proj")
	wantMintErr(t, err, "mint_failed", "not verified")
	if r.posts() != 0 {
		t.Fatalf("a failed minter minted: %d posts", r.posts())
	}
}

func TestStoredRefreshRefusesDeniedGroupAfterReload(t *testing.T) {
	r := newRig(t, allGroups...)
	now, oldID, _ := r.storedLive("/home/x/proj")
	r.armedLong()
	r.at(now, 0.9)
	r.denyScriptsWrite()
	r.m.Reconcile(context.Background())
	if r.posts() != 1 {
		t.Fatalf("a denied scope reached Cloudflare: %d posts", r.posts())
	}
	a := r.st.CF().Scopes[0]
	if !strings.HasPrefix(a.StoredError, "scope_denied: ") {
		t.Fatalf("StoredError = %q", a.StoredError)
	}
	// The refusal leaves the item's token as it was.
	if a.StoredToken != oldID {
		t.Fatalf("StoredToken = %q, want %q", a.StoredToken, oldID)
	}
}

func TestStoredRefreshRefusesFailedMinter(t *testing.T) {
	r := newRig(t, allGroups...)
	now, _, _ := r.storedLive("/home/x/proj")
	r.armedLong()
	r.at(now, 0.9)
	r.failMinter()
	r.m.Reconcile(context.Background())
	if r.posts() != 1 {
		t.Fatalf("a failed minter minted: %d posts", r.posts())
	}
	if a := r.st.CF().Scopes[0]; !strings.HasPrefix(a.StoredError, "mint_failed: ") || !strings.Contains(a.StoredError, "not verified") {
		t.Fatalf("StoredError = %q", a.StoredError)
	}
}

// An approved change whose mint failed has no token to lock, yet holds its
// minter until it ends: Snapshot shows it with its error, and LockChange
// ends it by its ID.
func TestUnmintedChangeShownAndLockedByID(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	r.change("req-1", "/home/x/proj", 2*time.Hour)
	r.change("req-2", "/home/x/proj", 2*time.Hour)
	if err := r.m.MintChange(context.Background(), "req-2"); err != nil {
		t.Fatal(err)
	}
	r.failMinter()
	if err := r.m.MintChange(context.Background(), "req-1"); err == nil {
		t.Fatal("the mint did not fail")
	}
	snap := r.m.Snapshot()
	if len(snap.Unminted) != 1 || snap.Unminted[0].ID != "req-1" || !strings.Contains(snap.Unminted[0].MintError, "not verified") {
		t.Fatalf("unminted = %+v", snap.Unminted)
	}
	if !r.m.Held("main") {
		t.Fatal("the change does not hold its minter")
	}
	if err := r.m.LockChange(context.Background(), "nope"); err == nil {
		t.Fatal("an unknown change was locked")
	}
	if err := r.m.LockChange(context.Background(), "req-1"); err != nil {
		t.Fatal(err)
	}
	if c := r.changeRecord("req-1"); !c.Locked {
		t.Fatalf("change = %+v", c)
	}
	// req-2's token is untouched by a lock of req-1.
	if c := r.changeRecord("req-2"); c.Locked || len(r.fake.Live()) != 1 {
		t.Fatalf("req-2 = %+v, live %d", c, len(r.fake.Live()))
	}
	if len(r.m.Snapshot().Unminted) != 0 {
		t.Fatal("a locked change is still listed")
	}
	r.m.Lock(context.Background(), r.fake.Live()[0].ID)
	if r.m.Held("main") {
		t.Fatal("the locked changes still hold the minter")
	}
	_, err := r.m.Change(context.Background(), "req-1", "/home/x/proj")
	wantMintErr(t, err, "locked", "not minted again")
}
