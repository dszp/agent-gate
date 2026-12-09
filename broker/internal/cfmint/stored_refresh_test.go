package cfmint_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/cfapi"
	"github.com/dszp/agent-gate/broker/internal/cfmint"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// storedLive mints a 10-day stored token on a pinned clock and returns the
// clock, the token's ID and its item's ID. The arm is off and the minter is
// not in memory afterwards, as after a commit.
func (r *rig) storedLive(project string) (*time.Time, string, string) {
	r.t.Helper()
	now := r.clock(time.Now().UTC().Truncate(time.Second))
	r.storedApproval(project, "", 10)
	if _, err := r.stored(project); err != nil {
		r.t.Fatal(err)
	}
	live := r.fake.Live()
	if len(live) != 1 {
		r.t.Fatalf("live = %+v", live)
	}
	return now, live[0].ID, r.st.CF().Scopes[0].StoredItem
}

// at moves the pinned clock to frac of the approval's lifetime.
func (r *rig) at(now *time.Time, frac float64) {
	a := r.st.CF().Scopes[0]
	*now = a.ApprovedAt.Add(time.Duration(float64(a.Lifetime) * frac))
}

func (r *rig) armedLong() { r.setArm(time.Now().Add(365*24*time.Hour).Truncate(time.Second), 7, 3) }

// itemLive reports whether the item's credential is a live token.
func (r *rig) itemLive(itemID string) bool {
	items, _ := r.vault.snapshot()
	return r.fake.Can(items[itemID].Credential, cfapi.GroupWorkersEditor, workerKey(r.t, "worker-a"))
}

func TestStoredRefreshAt20Percent(t *testing.T) {
	r := newRig(t, allGroups...)
	now, oldID, itemID := r.storedLive("/home/x/proj")
	old, _ := r.vault.snapshot()
	r.armedLong()

	r.at(now, 0.79)
	r.m.Reconcile(context.Background())
	if r.posts() != 1 || r.saReads[storedVault] != 0 {
		t.Fatalf("at 79%%: posts %d, service-account reads %d", r.posts(), r.saReads[storedVault])
	}

	r.at(now, 0.81)
	// When the item is updated the old token is still live: it is deleted
	// only after the item holds its replacement.
	oldLiveAtUpdate := false
	r.vault.onUpdate = func(string) {
		for _, tk := range r.fake.Live() {
			if tk.ID == oldID {
				oldLiveAtUpdate = true
			}
		}
	}
	r.m.Reconcile(context.Background())
	if r.posts() != 2 {
		t.Fatalf("at 81%%: posts %d", r.posts())
	}
	if !oldLiveAtUpdate {
		t.Fatal("the old token was deleted before the item was updated")
	}
	items, calls := r.vault.snapshot()
	if len(items) != 1 || calls[len(calls)-1] != "update "+storedVault+" "+itemID || items[itemID].Credential == old[itemID].Credential {
		t.Fatalf("item: %+v, calls %v", items, calls)
	}
	if !r.itemLive(itemID) {
		t.Fatal("the item does not hold a live token")
	}
	r.wantGone(oldID)
	live := r.fake.Live()
	if len(live) != 1 || live[0].ID == oldID {
		t.Fatalf("live = %+v", live)
	}
	// The replacement lives a full lifetime from now, with today's name.
	if want := now.Add(10 * 24 * time.Hour); live[0].ExpiresOn.Unix() != want.Unix() ||
		live[0].Name != "opgate host-a proj stored "+now.Format("2006-01-02") {
		t.Fatalf("replacement = %+v", live[0])
	}
	cf := r.st.CF()
	if len(cf.Tokens) != 1 || cf.Tokens[0].ID != live[0].ID || cf.Tokens[0].Deleting || cf.Scopes[0].StoredItem != itemID {
		t.Fatalf("state = %+v", cf)
	}
	if mints := r.eventsOf("cf-mint"); len(mints) != 2 || !strings.Contains(mints[1], "Result:ok") {
		t.Fatalf("cf-mint = %v", mints)
	}
	if strings.Contains(r.allEvents(), "ops_example") || strings.Contains(r.allEvents(), items[itemID].Credential) {
		t.Fatal("a secret reached an event")
	}
	if r.m.Held("main") {
		t.Fatal("the minter is still held")
	}
	// The replacement is not due: the next pass leaves it.
	r.m.Reconcile(context.Background())
	if r.posts() != 2 {
		t.Fatalf("a fresh token was refreshed: posts %d", r.posts())
	}
}

func TestStoredRefreshNeedsArm(t *testing.T) {
	r := newRig(t, allGroups...)
	now, oldID, _ := r.storedLive("/home/x/proj")
	r.at(now, 0.9)
	// Arm off: nothing, not even a read of the service-account token.
	r.m.Reconcile(context.Background())
	if r.posts() != 1 || r.saReads[storedVault] != 0 || r.m.Loaded("main") {
		t.Fatalf("arm off: posts %d, reads %d, loaded %v", r.posts(), r.saReads[storedVault], r.m.Loaded("main"))
	}
	// Armed, but the seal is closed: nothing.
	r.armedLong()
	r.locked = true
	r.m.Reconcile(context.Background())
	if r.posts() != 1 || r.m.Loaded("main") {
		t.Fatalf("seal closed: posts %d", r.posts())
	}
	if toks := r.st.CF().Tokens; len(toks) != 1 || toks[0].ID != oldID || toks[0].Deleting {
		t.Fatalf("records = %+v", toks)
	}
	// The seal opens: the next pass refreshes.
	r.locked = false
	r.m.Reconcile(context.Background())
	if r.posts() != 2 {
		t.Fatalf("seal open: posts %d", r.posts())
	}
	r.wantGone(oldID)
}

// A failed item update deletes the new token and keeps the old one: the
// item never holds a dead token.
func TestStoredRefreshItemFailKeepsOld(t *testing.T) {
	r := newRig(t, allGroups...)
	now, oldID, itemID := r.storedLive("/home/x/proj")
	r.armedLong()
	r.at(now, 0.85)
	steps := 0
	r.vault.onUpdate = func(string) {
		steps++
		if !r.itemLive(itemID) {
			t.Error("at the item update, the item's token is not live")
		}
	}
	r.vault.failAll = &cfmint.WriteFailure{Class: "op exit 1"}
	r.m.Reconcile(context.Background())
	if steps != 1 || r.posts() != 2 {
		t.Fatalf("updates %d, posts %d", steps, r.posts())
	}
	if !r.itemLive(itemID) {
		t.Fatal("the item holds a dead token")
	}
	live := r.fake.Live()
	if len(live) != 1 || live[0].ID != oldID {
		t.Fatalf("live = %+v", live)
	}
	cf := r.st.CF()
	if len(cf.Tokens) != 1 || cf.Tokens[0].ID != oldID || cf.Tokens[0].Deleting {
		t.Fatalf("records = %+v", cf.Tokens)
	}
	if !strings.Contains(cf.Scopes[0].StoredError, "1Password item could not be written (op exit 1)") {
		t.Fatalf("StoredError = %q", cf.Scopes[0].StoredError)
	}
	if mints := r.eventsOf("cf-mint"); len(mints) != 2 || !strings.Contains(mints[1], "Result:failed") {
		t.Fatalf("cf-mint = %v", mints)
	}
	if r.m.Held("main") {
		t.Fatal("the minter is still held")
	}
	// A failed refresh is not retried on every wake.
	r.m.Reconcile(context.Background())
	if r.posts() != 2 {
		t.Fatalf("retried at once: posts %d", r.posts())
	}
	// Within the hour it is, and with the writer back the item moves on.
	r.vault.failAll = nil
	*now = now.Add(cfmint.SweepEvery)
	r.m.Reconcile(context.Background())
	if r.posts() != 3 || !r.itemLive(itemID) {
		t.Fatalf("retry: posts %d", r.posts())
	}
	r.wantGone(oldID)
	if r.st.CF().Scopes[0].StoredError != "" {
		t.Fatal("a successful refresh kept the last failure")
	}
}

// revoke does what commitCF does for a revoke: the approval goes, the
// token is marked Deleting with its minter held, and the item is deleted
// through DeleteStoredItem.
func (r *rig) revoke(project string) {
	r.t.Helper()
	cf := r.st.CF()
	a := cf.Scopes[0]
	var marked []store.CFToken
	if err := r.st.UpdateCF(func(s *store.CFState) error {
		s.Scopes = nil
		for i := range s.Tokens {
			if s.Tokens[i].Mode == "stored" && s.Tokens[i].Project == project {
				s.Tokens[i].Deleting = true
				marked = append(marked, s.Tokens[i])
			}
		}
		return nil
	}); err != nil {
		r.t.Fatal(err)
	}
	for _, tk := range marked {
		if err := r.m.Load(tk.Minter, cfmint.TokenReason(tk.ID)); err != nil {
			r.t.Fatal(err)
		}
	}
	r.m.DeleteStoredItem(context.Background(), cfmint.StoredItemJob{Project: project, Minter: a.Minter, Vault: a.Vault,
		Item: a.StoredItem, Revoked: true, SAToken: []byte("ops_example-service-account")})
}

func TestStoredRevoke(t *testing.T) {
	r := newRig(t, allGroups...)
	_, tokID, itemID := r.storedLive("/home/x/proj")
	tokenGoneFirst := false
	r.vault.onDelete = func(string) { tokenGoneFirst = len(r.fake.Live()) == 0 }
	r.revoke("/home/x/proj")
	if !tokenGoneFirst {
		t.Fatal("the item was deleted before the token")
	}
	r.wantGone(tokID)
	items, _ := r.vault.snapshot()
	if _, ok := items[itemID]; ok {
		t.Fatal("the item is still there")
	}
	if cf := r.st.CF(); len(cf.ItemsLeft) != 0 || len(cf.Tokens) != 0 {
		t.Fatalf("state = %+v", cf)
	}
	tok := r.eventIndex(func(e audit.Event) bool { return e.Type == "cf-delete" && e.Result == "ok" && e.CF.TokenID == tokID })
	item := r.eventIndex(func(e audit.Event) bool { return e.Type == "cf-delete" && e.Result == "ok" && e.CF.Item == itemID })
	rev := r.eventIndex(func(e audit.Event) bool { return e.Type == "cf-scope-revoke" && e.Result == "ok" && e.Word == "done" })
	if tok < 0 || item < 0 || rev < 0 || tok > item || item > rev {
		t.Fatalf("want token delete, item delete, cf-scope-revoke in that order:\n%s", r.allEvents())
	}
	if r.m.Held("main") {
		t.Fatal("the minter is still held")
	}
}

// A token that cannot be deleted yet keeps its item: the item waits, and a
// pass deletes it once the token is gone.
func TestStoredRevokeTokenFirst(t *testing.T) {
	r := newRig(t, allGroups...)
	now, tokID, itemID := r.storedLive("/home/x/proj")
	r.fake.FailNextMethod("DELETE", 1, 500)
	r.revoke("/home/x/proj")
	_, calls := r.vault.snapshot()
	if calls[len(calls)-1] == "delete "+storedVault+" "+itemID {
		t.Fatal("the item was deleted while its token lives")
	}
	if cf := r.st.CF(); len(cf.ItemsLeft) != 1 || len(cf.Tokens) != 1 {
		t.Fatalf("state = %+v", cf)
	}
	*now = now.Add(cfmint.RetryEvery)
	r.m.Reconcile(context.Background())
	r.wantGone(tokID)
	items, _ := r.vault.snapshot()
	if _, ok := items[itemID]; ok || len(r.st.CF().ItemsLeft) != 0 {
		t.Fatalf("the item was not deleted after its token: %+v", r.st.CF().ItemsLeft)
	}
	if revs := r.eventsOf("cf-scope-revoke"); len(revs) != 1 {
		t.Fatalf("cf-scope-revoke = %v", revs)
	}
}

func TestStoredRevokeRetry(t *testing.T) {
	r := newRig(t, allGroups...)
	now, tokID, itemID := r.storedLive("/home/x/proj")
	r.vault.failDelete = &cfmint.WriteFailure{Class: "op exit 3"}
	r.revoke("/home/x/proj")
	r.wantGone(tokID)
	left := r.st.CF().ItemsLeft
	if len(left) != 1 || left[0].Item != itemID || left[0].Error != "op exit 3" {
		t.Fatalf("ItemsLeft = %+v", left)
	}
	if len(r.eventsOf("cf-scope-revoke")) != 0 {
		t.Fatal("the revoke was logged as done with its item left")
	}
	// The seal is closed: a pass cannot read the vault's token.
	r.vault.failDelete = nil
	r.locked = true
	r.m.Reconcile(context.Background())
	if items, _ := r.vault.snapshot(); len(items) != 1 {
		t.Fatal("deleted with the seal closed")
	}
	// The seal opens: the next pass deletes it, armed or not.
	r.locked = false
	*now = now.Add(time.Minute)
	r.m.Reconcile(context.Background())
	if items, _ := r.vault.snapshot(); len(items) != 0 || len(r.st.CF().ItemsLeft) != 0 {
		t.Fatalf("items %d, ItemsLeft %+v", len(items), r.st.CF().ItemsLeft)
	}
	if revs := r.eventsOf("cf-scope-revoke"); len(revs) != 1 || !strings.Contains(revs[0], "Result:ok") {
		t.Fatalf("cf-scope-revoke = %v", revs)
	}
	if strings.Contains(r.allEvents(), "ops_example") {
		t.Fatal("the service-account token reached an event")
	}
}

// A failed retry waits an hour before the next one.
func TestStoredItemRetryBackoff(t *testing.T) {
	r := newRig(t, allGroups...)
	now, _, _ := r.storedLive("/home/x/proj")
	r.vault.failDelete = &cfmint.WriteFailure{Class: "op exit 3"}
	r.revoke("/home/x/proj")
	r.m.Reconcile(context.Background()) // fails, and backs off
	n := func() int {
		_, calls := r.vault.snapshot()
		c := 0
		for _, s := range calls {
			if strings.HasPrefix(s, "delete ") {
				c++
			}
		}
		return c
	}
	if n() != 2 {
		t.Fatalf("deletes %d", n())
	}
	*now = now.Add(time.Minute)
	r.m.Reconcile(context.Background())
	if n() != 2 {
		t.Fatalf("retried within the hour: deletes %d", n())
	}
	*now = now.Add(cfmint.SweepEvery)
	r.vault.failDelete = nil
	r.m.Reconcile(context.Background())
	if n() != 3 || len(r.st.CF().ItemsLeft) != 0 {
		t.Fatalf("deletes %d, ItemsLeft %+v", n(), r.st.CF().ItemsLeft)
	}
}

// eventIndex is the position of the first event match accepts, or -1.
func (r *rig) eventIndex(match func(audit.Event) bool) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, e := range r.events {
		if e.CF != nil && match(e) {
			return i
		}
	}
	return -1
}

// createStored makes a stored-named token at the fake expiring at exp, as a
// mint would, and returns its ID and value.
func (r *rig) createStored(exp time.Time) (string, string) {
	r.t.Helper()
	tok, err := r.api.Create(context.Background(), cfapi.Minter{Name: "main", Kind: cfapi.KindAccount, AccountID: acct, Token: []byte(r.token)},
		cfapi.TokenSpec{Name: "opgate host-a proj stored " + exp.Format("2006-01-02"), Policies: r.policies(), ExpiresOn: exp})
	if err != nil {
		r.t.Fatal(err)
	}
	return tok.ID, tok.Value
}

// liveOnly fails unless exactly the token id is live at the fake.
func (r *rig) liveOnly(id string) {
	r.t.Helper()
	if live := r.fake.Live(); len(live) != 1 || live[0].ID != id {
		r.t.Fatalf("live = %+v, want only %s", live, id)
	}
}

// A refresh that stopped after recording its token, before the item was
// written, leaves the item holding the old token. The approval names the
// item's token, so the next pass refreshes that one, and retires both.
func TestStoredRefreshAfterCrashRefreshesItemToken(t *testing.T) {
	r := newRig(t, allGroups...)
	now, t1, itemID := r.storedLive("/home/x/proj")
	r.armedLong()
	r.at(now, 0.81)
	exp := now.Add(10 * 24 * time.Hour)
	t2, _ := r.createStored(exp)
	if err := r.st.UpdateCF(func(s *store.CFState) error {
		s.Tokens = append(s.Tokens, store.CFToken{ID: t2, Minter: "main", Name: "opgate host-a proj stored", Project: "/home/x/proj",
			Mode: "stored", Expires: exp})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r.restart()
	r.armedLong()
	r.at(now, 0.82)
	r.m.Reconcile(context.Background())
	if r.posts() != 3 { // the first mint, T2's create, the refresh
		t.Fatalf("posts %d: the item's token was not refreshed", r.posts())
	}
	a := r.st.CF().Scopes[0]
	if a.StoredToken == t1 || a.StoredToken == t2 || a.StoredItem != itemID {
		t.Fatalf("approval = %+v", a)
	}
	r.liveOnly(a.StoredToken)
	if !r.itemLive(itemID) {
		t.Fatal("the item does not hold a live token")
	}
	r.wantGone(t1)
	r.wantGone(t2)
}

// An item update that may have written (op killed at a timeout) never
// deletes the new token: both stay, and the next refresh writes the item
// again and retires both.
func TestStoredRefreshUpdateTimeoutKeepsNew(t *testing.T) {
	r := newRig(t, allGroups...)
	now, t1, itemID := r.storedLive("/home/x/proj")
	r.armedLong()
	r.at(now, 0.85)
	r.vault.failAll = &cfmint.WriteFailure{Class: "op timed out", Unclear: true}
	r.m.Reconcile(context.Background())
	cf := r.st.CF()
	if r.posts() != 2 || len(r.fake.Live()) != 2 || len(cf.Tokens) != 2 || cf.Tokens[0].Deleting || cf.Tokens[1].Deleting {
		t.Fatalf("posts %d, live %+v, records %+v", r.posts(), r.fake.Live(), cf.Tokens)
	}
	t2 := cf.Tokens[1].ID
	// The item may hold either: the new one is the one to rewrite.
	if cf.Scopes[0].StoredToken != t2 || !cf.Scopes[0].StoredRewrite || !strings.Contains(cf.Scopes[0].StoredError, "op timed out") {
		t.Fatalf("approval = %+v", cf.Scopes[0])
	}
	r.vault.failAll = nil
	*now = now.Add(cfmint.SweepEvery)
	r.m.Reconcile(context.Background())
	a := r.st.CF().Scopes[0]
	if r.posts() != 3 || a.StoredError != "" || a.StoredRewrite {
		t.Fatalf("posts %d, approval %+v", r.posts(), a)
	}
	r.liveOnly(a.StoredToken)
	if !r.itemLive(itemID) {
		t.Fatal("the item does not hold a live token")
	}
	r.wantGone(t1)
	r.wantGone(t2)
}

// A re-approval that changes only the lifetime keeps the item. One that
// lands while a refresh is writing the item must not delete the token the
// item now holds: the new approval's mint writes the item again and
// retires it.
func TestStoredLifetimeReapprovalDuringRefresh(t *testing.T) {
	r := newRig(t, allGroups...)
	now, t1, itemID := r.storedLive("/home/x/proj")
	r.armedLong()
	r.at(now, 0.85)
	done := false
	r.vault.onUpdate = func(string) {
		if done {
			return
		}
		done = true
		// What commitCF writes for it: same scope, minter, vault, item and
		// item token; a new ApprovedAt and lifetime.
		if err := r.st.UpdateCF(func(s *store.CFState) error {
			s.Scopes[0].ApprovedAt, s.Scopes[0].Lifetime = now.Add(time.Second), 20*24*time.Hour
			return nil
		}); err != nil {
			t.Error(err)
		}
	}
	r.m.Reconcile(context.Background())
	cf := r.st.CF()
	if r.posts() != 2 || len(cf.Tokens) != 2 || cf.Tokens[1].Deleting || len(r.fake.Live()) != 2 {
		t.Fatalf("posts %d, records %+v", r.posts(), cf.Tokens)
	}
	t2 := cf.Tokens[1].ID
	if !r.itemLive(itemID) {
		t.Fatal("the item holds a dead token")
	}
	if _, err := r.stored("/home/x/proj"); err != nil {
		t.Fatal(err)
	}
	a := r.st.CF().Scopes[0]
	r.liveOnly(a.StoredToken)
	if !r.itemLive(itemID) || a.StoredItem != itemID {
		t.Fatalf("approval %+v", a)
	}
	r.wantGone(t1)
	r.wantGone(t2)
}

// A first mint that stopped before its item was recorded leaves a token no
// item holds; the next mint for the project retires it.
func TestStoredFirstMintRetiresOrphan(t *testing.T) {
	r := newRig(t, allGroups...)
	r.storedApproval("/home/x/proj", "", 10)
	orphan, _ := r.createStored(time.Now().Add(24 * time.Hour))
	if err := r.st.UpdateCF(func(s *store.CFState) error {
		s.Tokens = append(s.Tokens, store.CFToken{ID: orphan, Minter: "main", Project: "/home/x/proj", Mode: "stored", Expires: time.Now().Add(24 * time.Hour)})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.stored("/home/x/proj"); err != nil {
		t.Fatal(err)
	}
	r.wantGone(orphan)
	r.liveOnly(r.st.CF().Scopes[0].StoredToken)
}

// A vault that can no longer give its token (no longer a project vault) is
// recorded on the item left, and audited once.
func TestStoredItemRetryNotProjectVault(t *testing.T) {
	r := newRig(t, allGroups...)
	now, _, _ := r.storedLive("/home/x/proj")
	r.vault.failDelete = &cfmint.WriteFailure{Class: "op exit 3"}
	r.revoke("/home/x/proj")
	r.saErr = cfmint.ErrNotProjectVault
	failed := func() int {
		n := 0
		for _, e := range r.eventsOf("cf-delete") {
			if strings.Contains(e, "Result:failed") && strings.Contains(e, cfmint.ErrNotProjectVault.Error()) {
				n++
			}
		}
		return n
	}
	r.m.Reconcile(context.Background())
	*now = now.Add(cfmint.SweepEvery)
	r.m.Reconcile(context.Background())
	if left := r.st.CF().ItemsLeft; len(left) != 1 || left[0].Error != cfmint.ErrNotProjectVault.Error() || failed() != 1 {
		t.Fatalf("ItemsLeft %+v, failed events %d", left, failed())
	}
}

// A re-approval with a new scope into the same vault keeps the item and
// marks the old token at commit. If its mint's item update ends unclear,
// the new token becomes the one to rewrite, and the next pass writes the
// item again, though the new token is nowhere near its end.
func TestStoredDigestReapprovalUnclearUpdateRewrites(t *testing.T) {
	r := newRig(t, allGroups...)
	now, t1, itemID := r.storedLive("/home/x/proj")
	// What commitCF writes: a new digest and ApprovedAt, the item and its
	// token kept, the old token marked and its minter held for the pass.
	if err := r.st.UpdateCF(func(s *store.CFState) error {
		s.Scopes[0].Digest, s.Scopes[0].ApprovedAt = "narrower", now.Add(time.Second)
		s.Tokens[0].Deleting = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := r.m.Load("main", cfmint.TokenReason(t1)); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(2 * time.Second)
	r.vault.failAll = &cfmint.WriteFailure{Class: "op timed out", Unclear: true}
	if _, err := r.stored("/home/x/proj"); err == nil {
		t.Fatal("the unclear write succeeded")
	}
	a := r.st.CF().Scopes[0]
	var t2 store.CFToken
	for _, tk := range r.st.CF().Tokens {
		if tk.ID != t1 {
			t2 = tk
		}
	}
	if t2.ID == "" || t2.Deleting || a.StoredToken != t2.ID || !a.StoredRewrite {
		t.Fatalf("approval %+v, records %+v", a, r.st.CF().Tokens)
	}
	r.vault.failAll = nil
	r.armedLong()
	// A pass leaves an approval alone while its own mint may still run.
	*now = startDone(a)
	r.m.Reconcile(context.Background())
	a = r.st.CF().Scopes[0]
	if a.StoredRewrite || a.StoredToken == t2.ID || a.StoredItem != itemID || a.StoredError != "" {
		t.Fatalf("approval after the pass = %+v", a)
	}
	r.liveOnly(a.StoredToken)
	if toks := r.st.CF().Tokens; len(toks) != 1 || toks[0].ID != a.StoredToken {
		t.Fatalf("records = %+v", toks)
	}
	if !r.itemLive(itemID) {
		t.Fatal("the item does not hold a live token")
	}
	r.wantGone(t1)
	r.wantGone(t2.ID)
}

// The legacy rule (no StoredToken recorded) refreshes the oldest live
// stored token, so a leftover with a later end cannot starve it.
func TestStoredLegacyItemTokenIsOldest(t *testing.T) {
	r := newRig(t, allGroups...)
	now, t1, itemID := r.storedLive("/home/x/proj")
	r.at(now, 0.81)
	exp := now.Add(10 * 24 * time.Hour)
	t2, _ := r.createStored(exp)
	if err := r.st.UpdateCF(func(s *store.CFState) error {
		s.Scopes[0].StoredToken = ""
		s.Tokens = append(s.Tokens, store.CFToken{ID: t2, Minter: "main", Project: "/home/x/proj", Mode: "stored", Expires: exp})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r.armedLong()
	r.m.Reconcile(context.Background())
	a := r.st.CF().Scopes[0]
	r.liveOnly(a.StoredToken)
	if !r.itemLive(itemID) {
		t.Fatal("the item does not hold a live token")
	}
	r.wantGone(t1)
	r.wantGone(t2)
}

// A stored approval made for another account than the minter's now is not
// refreshed: no token is created and the item is not written.
func TestStoredRefreshRefusedAfterAccountChange(t *testing.T) {
	r := newRig(t, allGroups...)
	now, _, _ := r.storedLive("/home/x/proj")
	_, before := r.vault.snapshot()
	if err := r.st.UpdateCF(func(s *store.CFState) error { s.Scopes[0].AccountID = "old-account"; return nil }); err != nil {
		t.Fatal(err)
	}
	r.armedLong()
	r.at(now, 0.81)
	r.m.Reconcile(context.Background())
	if r.posts() != 1 {
		t.Fatalf("posts %d, want only the first mint", r.posts())
	}
	if _, after := r.vault.snapshot(); len(after) != len(before) {
		t.Fatalf("item calls %v, want %v", after, before)
	}
	if e := r.st.CF().Scopes[0].StoredError; !strings.HasPrefix(e, "mint_failed: ") || !strings.Contains(e, "account changed") {
		t.Fatalf("StoredError = %q", e)
	}
}
