package cfmint_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/cfmint"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// startDone is a time after which an approval's own stored mint, started at
// approval, has finished or timed out.
func startDone(a store.CFScopeApproval) time.Time { return a.ApprovedAt.Add(3 * cfmint.MintTimeout) }

// A first mint that stopped before its item was written (a restart mid-mint)
// is minted again by an armed pass once the approval's own mint is over.
func TestStoredFirstMintRetriedByPass(t *testing.T) {
	r := newRig(t, allGroups...)
	now := r.clock(time.Now().UTC().Truncate(time.Second))
	a := r.storedApproval("/home/x/proj", "", 10)
	orphan, _ := r.createStored(now.Add(24 * time.Hour))
	if err := r.st.UpdateCF(func(s *store.CFState) error {
		s.Tokens = append(s.Tokens, store.CFToken{ID: orphan, Minter: "main", Project: "/home/x/proj", Mode: "stored", Expires: now.Add(24 * time.Hour)})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r.restart()
	r.armedLong()
	// While the approval's own mint may still run, a pass leaves it.
	r.m.Reconcile(context.Background())
	if r.posts() != 1 {
		t.Fatalf("a pass minted during the approval's own mint: %d posts", r.posts())
	}
	*now = startDone(a)
	r.m.Reconcile(context.Background())
	got := r.st.CF().Scopes[0]
	if r.posts() != 2 || got.StoredItem == "" || got.StoredError != "" {
		t.Fatalf("posts %d, approval %+v", r.posts(), got)
	}
	r.wantGone(orphan)
	r.liveOnly(got.StoredToken)
	if !r.itemLive(got.StoredItem) {
		t.Fatal("the item does not hold a live token")
	}
	// The minted token ends when the approval's lifetime does.
	if live := r.fake.Live(); live[0].ExpiresOn.Unix() != a.ApprovedAt.Add(a.Lifetime).Unix() {
		t.Fatalf("expires %v", live[0].ExpiresOn)
	}
}

// A first mint that failed is retried by armed passes, at most once per
// SweepEvery.
func TestStoredFirstMintFailedRetried(t *testing.T) {
	r := newRig(t, allGroups...)
	now := r.clock(time.Now().UTC().Truncate(time.Second))
	a := r.storedApproval("/home/x/proj", "", 10)
	r.fake.FailNextMethod("POST", 2, 502)
	if _, err := r.stored("/home/x/proj"); err == nil {
		t.Fatal("the first mint did not fail")
	}
	if got := r.st.CF().Scopes[0]; got.StoredItem != "" || !strings.Contains(got.StoredError, "502") {
		t.Fatalf("approval = %+v", got)
	}
	r.armedLong()
	*now = startDone(a)
	r.m.Reconcile(context.Background()) // fails again: the second injected 502
	if r.posts() != 2 {
		t.Fatalf("posts %d", r.posts())
	}
	r.m.Reconcile(context.Background())
	if r.posts() != 2 {
		t.Fatalf("a failed retry was tried again at once: %d posts", r.posts())
	}
	*now = now.Add(cfmint.SweepEvery)
	r.m.Reconcile(context.Background())
	got := r.st.CF().Scopes[0]
	if r.posts() != 3 || got.StoredItem == "" || got.StoredError != "" {
		t.Fatalf("posts %d, approval %+v", r.posts(), got)
	}
	r.liveOnly(got.StoredToken)
}

// A re-approval that changes only the lifetime, longer, keeps the item and
// its token. If its own mint fails, the item is marked for a rewrite so an
// armed pass retries it rather than waiting for the old token's refresh.
func TestStoredLifetimeReapprovalFailedMintRetried(t *testing.T) {
	r := newRig(t, allGroups...)
	now, t1, itemID := r.storedLive("/home/x/proj")
	*now = now.Add(time.Hour)
	// What commitCF writes for it: same scope, minter, vault, item and
	// item token; a new ApprovedAt and a longer lifetime.
	if err := r.st.UpdateCF(func(s *store.CFState) error {
		s.Scopes[0].ApprovedAt, s.Scopes[0].Lifetime = *now, 20*24*time.Hour
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r.fake.FailNextMethod("POST", 1, 502)
	if _, err := r.stored("/home/x/proj"); err == nil {
		t.Fatal("the mint did not fail")
	}
	a := r.st.CF().Scopes[0]
	if !a.StoredRewrite || a.StoredToken != t1 {
		t.Fatalf("approval = %+v", a)
	}
	r.armedLong()
	*now = startDone(a)
	r.m.Reconcile(context.Background())
	a = r.st.CF().Scopes[0]
	if r.posts() != 3 || a.StoredRewrite || a.StoredError != "" || a.StoredItem != itemID {
		t.Fatalf("posts %d, approval %+v", r.posts(), a)
	}
	r.wantGone(t1)
	r.liveOnly(a.StoredToken)
	if !r.itemLive(itemID) {
		t.Fatal("the item does not hold a live token")
	}
}
