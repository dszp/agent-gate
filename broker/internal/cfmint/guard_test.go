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

func (r *rig) denyWorkersEditor() {
	cfg := *r.cfg
	cfg.Deny = []string{"Workers Editor"}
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
	r.denyWorkersEditor()
	_, err := r.m.Daily(context.Background(), a)
	wantMintErr(t, err, "scope_denied", "Workers Editor")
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
	r.denyWorkersEditor()
	err := r.m.MintChange(context.Background(), "req-1")
	wantMintErr(t, err, "scope_denied", "Workers Editor")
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
	r.denyWorkersEditor()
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
