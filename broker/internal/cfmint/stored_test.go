package cfmint_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/cfmint"
	"github.com/dszp/agent-gate/broker/internal/store"
)

const storedVault = "vvvvvvvvvvvvvvvvvvvvvvvvvv"

// fakeVault is a 1Password vault the stored-mode writer reaches. It keeps
// each item by ID, the service-account token each writer was bound to, and
// can be made to fail.
type fakeVault struct {
	mu      sync.Mutex
	items   map[string]cfmint.StoredItem
	vaults  map[string]string // item ID -> vault ID
	calls   []string
	bound   [][]byte // the token slices writers were given, as given
	seen    []string // a copy of each token at bind time
	failAll error
	// failDelete makes Delete fail; onUpdate and onDelete run at the start
	// of those calls, outside the lock.
	failDelete error
	onUpdate   func(itemID string)
	onDelete   func(itemID string)
	seq        int
}

func (v *fakeVault) writer(token []byte) cfmint.StoredWriter {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.bound = append(v.bound, token)
	v.seen = append(v.seen, string(token))
	return fakeWriter{v, string(token)}
}

type fakeWriter struct {
	v     *fakeVault
	token string
}

func (w fakeWriter) Create(_ context.Context, vaultID string, item cfmint.StoredItem) (string, error) {
	w.v.mu.Lock()
	defer w.v.mu.Unlock()
	w.v.calls = append(w.v.calls, "create "+vaultID)
	if w.v.failAll != nil {
		return "", w.v.failAll
	}
	w.v.seq++
	id := fmt.Sprintf("item%022d", w.v.seq)
	w.v.items[id] = item
	if w.v.vaults == nil {
		w.v.vaults = map[string]string{}
	}
	w.v.vaults[id] = vaultID
	return id, nil
}

func (w fakeWriter) Update(_ context.Context, vaultID, itemID string, item cfmint.StoredItem) error {
	if hook := w.v.hook(&w.v.onUpdate); hook != nil {
		hook(itemID)
	}
	w.v.mu.Lock()
	defer w.v.mu.Unlock()
	w.v.calls = append(w.v.calls, "update "+vaultID+" "+itemID)
	if w.v.failAll != nil {
		return w.v.failAll
	}
	if _, ok := w.v.items[itemID]; !ok || w.v.vaults[itemID] != vaultID {
		return cfmint.ErrItemNotFound
	}
	w.v.items[itemID] = item
	return nil
}

func (w fakeWriter) Delete(_ context.Context, vaultID, itemID string) error {
	if hook := w.v.hook(&w.v.onDelete); hook != nil {
		hook(itemID)
	}
	w.v.mu.Lock()
	defer w.v.mu.Unlock()
	w.v.calls = append(w.v.calls, "delete "+vaultID+" "+itemID)
	if w.v.failDelete != nil {
		return w.v.failDelete
	}
	delete(w.v.items, itemID)
	return nil
}

// hook reads a hook under the lock; it runs outside it, so it may look at
// the vault.
func (v *fakeVault) hook(h *func(string)) func(string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return *h
}

func (v *fakeVault) snapshot() (map[string]cfmint.StoredItem, []string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	items := map[string]cfmint.StoredItem{}
	for k, it := range v.items {
		items[k] = it
	}
	return items, slices.Clone(v.calls)
}

// storedApproval is r.approval in stored mode, into storedVault, for days.
func (r *rig) storedApproval(project, origin string, days int) store.CFScopeApproval {
	r.t.Helper()
	a := r.approval(project, origin, workerScope)
	if err := r.st.UpdateCF(func(st *store.CFState) error {
		for i := range st.Scopes {
			if st.Scopes[i].Project == project {
				st.Scopes[i].Mode, st.Scopes[i].Vault, st.Scopes[i].Lifetime = "stored", storedVault, time.Duration(days)*24*time.Hour
				a = st.Scopes[i]
			}
		}
		return nil
	}); err != nil {
		r.t.Fatal(err)
	}
	return a
}

// stored runs Stored as the daemon does: the minter loaded under a private
// hold and a fresh copy of the service-account token.
func (r *rig) stored(project string) ([]byte, error) {
	r.t.Helper()
	hold := "stored-test " + project
	if err := r.m.Load("main", hold); err != nil {
		r.t.Fatal(err)
	}
	sa := []byte("ops_example-service-account")
	a := r.st.CF().Scopes[0]
	return sa, r.m.Stored(context.Background(), cfmint.StoredJob{Project: project, Minter: "main", Hold: hold, SAToken: sa,
		ApprovedAt: a.ApprovedAt, Vault: a.Vault})
}

func TestStoredApproveCreatesItem(t *testing.T) {
	r := newRig(t, allGroups...)
	r.cfg.StoredTags = []string{"opgate", "cloudflare"}
	a := r.storedApproval("/home/x/proj", "", 90)
	sa, err := r.stored("/home/x/proj")
	if err != nil {
		t.Fatal(err)
	}
	live := r.fake.Live()
	if len(live) != 1 || live[0].Name != "opgate host-a proj stored "+time.Now().UTC().Format("2006-01-02") {
		t.Fatalf("live = %+v", live)
	}
	if want := a.ApprovedAt.Add(90 * 24 * time.Hour); live[0].ExpiresOn.Unix() != want.Unix() {
		t.Fatalf("expires %v, want %v", live[0].ExpiresOn, want)
	}
	items, calls := r.vault.snapshot()
	if len(items) != 1 || !slices.Equal(calls, []string{"create " + storedVault}) {
		t.Fatalf("items %d, calls %v", len(items), calls)
	}
	var itemID string
	var item cfmint.StoredItem
	for itemID, item = range items {
	}
	if item.Title != "Cloudflare token: proj" || item.Notes != "project: /home/x/proj\nminter: main" ||
		!slices.Equal(item.Tags, []string{"opgate", "cloudflare"}) || item.Credential == "" {
		t.Fatalf("item = %+v", item)
	}
	// The writer was given the service-account token, and Stored cleared it.
	if r.vault.seen[0] != "ops_example-service-account" || strings.Trim(string(sa), "\x00") != "" {
		t.Fatalf("service-account token: seen %q, after %q", r.vault.seen[0], sa)
	}
	cf := r.st.CF()
	if cf.Scopes[0].StoredItem != itemID || cf.Scopes[0].StoredError != "" {
		t.Fatalf("approval = %+v", cf.Scopes[0])
	}
	if len(cf.Tokens) != 1 || cf.Tokens[0].ID != live[0].ID || cf.Tokens[0].Mode != "stored" || !cf.Tokens[0].Expires.Equal(live[0].ExpiresOn) {
		t.Fatalf("records = %+v", cf.Tokens)
	}
	// The value is in the writer call only: not in a record, an event or memory.
	if strings.Contains(fmt.Sprintf("%+v", cf), item.Credential) || strings.Contains(r.allEvents(), item.Credential) {
		t.Fatal("the token value leaked into records or events")
	}
	mints := r.eventsOf("cf-mint")
	if len(mints) != 1 || !strings.Contains(mints[0], "Result:ok") || !strings.Contains(mints[0], "Mode:stored") ||
		!strings.Contains(mints[0], "Vault:"+storedVault) || !strings.Contains(mints[0], "Item:"+itemID) || !strings.Contains(mints[0], "TokenID:"+live[0].ID) {
		t.Fatalf("cf-mint = %v", mints)
	}
	// The minter is not kept for a stored token: its value lives in 1Password.
	if r.m.Held("main") {
		t.Fatal("the minter is still held")
	}
	// Daily refuses a stored approval.
	r.armed()
	if _, err := r.m.Daily(context.Background(), r.st.CF().Scopes[0]); err == nil {
		t.Fatal("Daily served a stored approval")
	}

	// Approving again updates the same item and retires the old token.
	if _, err := r.stored("/home/x/proj"); err != nil {
		t.Fatal(err)
	}
	items, calls = r.vault.snapshot()
	if len(items) != 1 || calls[len(calls)-1] != "update "+storedVault+" "+itemID || items[itemID].Credential == item.Credential {
		t.Fatalf("second write: items %+v, calls %v", items, calls)
	}
	if live2 := r.fake.Live(); len(live2) != 1 || live2[0].ID == live[0].ID {
		t.Fatalf("live after the second write = %+v", live2)
	}
	if toks := r.st.CF().Tokens; len(toks) != 1 || toks[0].ID == live[0].ID {
		t.Fatalf("records after the second write = %+v", toks)
	}
}

// A failed item write deletes the token just minted: nothing lives 90 days
// that opgate cannot name.
func TestStoredItemWriteFailureDeletesToken(t *testing.T) {
	r := newRig(t, allGroups...)
	r.storedApproval("/home/x/proj", "", 30)
	r.vault.failAll = &cfmint.WriteFailure{Class: "op exit 1"}
	_, err := r.stored("/home/x/proj")
	wantMintErr(t, err, "mint_failed", "1Password item could not be written (op exit 1)")
	if live := r.fake.Live(); len(live) != 0 {
		t.Fatalf("live = %+v", live)
	}
	cf := r.st.CF()
	if len(cf.Tokens) != 0 || cf.Scopes[0].StoredItem != "" || !strings.Contains(cf.Scopes[0].StoredError, "1Password") {
		t.Fatalf("state = %+v", cf)
	}
	if strings.Contains(cf.Scopes[0].StoredError, "ops_example") || strings.Contains(r.allEvents(), "ops_example") {
		t.Fatal("the service-account token reached a record or an event")
	}
	if mints := r.eventsOf("cf-mint"); len(mints) != 1 || !strings.Contains(mints[0], "Result:failed") {
		t.Fatalf("cf-mint = %v", mints)
	}
	if r.m.Held("main") {
		t.Fatal("the minter is still held")
	}
	// A writer error of any other kind is reported by a fixed text, never
	// its own.
	r.vault.failAll = errors.New("op item create: ops_example-service-account was refused")
	_, err = r.stored("/home/x/proj")
	wantMintErr(t, err, "mint_failed", "1Password item could not be written (the write failed)")
	if strings.Contains(err.Error(), "ops_example") || strings.Contains(r.allEvents(), "ops_example") {
		t.Fatal("the writer's error text was repeated")
	}
}

func TestStoredSurvivesLockAndCleanup(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	r.storedApproval("/home/x/proj", "", 90)
	if _, err := r.stored("/home/x/proj"); err != nil {
		t.Fatal(err)
	}
	id := r.fake.Live()[0].ID
	if err := r.m.Lock(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if err := r.m.Lock(context.Background(), id); err == nil {
		t.Fatal("Lock by ID reached a stored token")
	}
	r.bumpArm()
	r.bumpAll()
	r.m.Reconcile(context.Background())
	r.m.LoadForCleanup()
	if n := r.m.Cleanup(context.Background()); n != 0 {
		t.Fatalf("awaiting cleanup: %d", n)
	}
	if live := r.fake.Live(); len(live) != 1 || live[0].ID != id {
		t.Fatalf("live = %+v", live)
	}
	if toks := r.st.CF().Tokens; len(toks) != 1 || toks[0].ID != id || toks[0].Deleting {
		t.Fatalf("records = %+v", toks)
	}
	if snap := r.m.Snapshot(); len(snap.Tokens) != 0 || snap.AwaitingCleanup != 0 {
		t.Fatalf("snapshot = %+v", snap)
	}
}

// Stored needs no seal of its own: the caller loaded the minter, and Stored
// releases that hold when it is done.
func TestStoredNeedsNoSeal(t *testing.T) {
	r := newRig(t, allGroups...)
	r.storedApproval("/home/x/proj", "", 90)
	if err := r.m.Load("main", "commit"); err != nil {
		t.Fatal(err)
	}
	r.locked = true
	a := r.st.CF().Scopes[0]
	err := r.m.Stored(context.Background(), cfmint.StoredJob{Project: "/home/x/proj", Minter: "main", Hold: "commit", SAToken: []byte("ops_x"),
		ApprovedAt: a.ApprovedAt, Vault: a.Vault})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.fake.Live()) != 1 || r.m.Held("main") {
		t.Fatalf("live %d, held %v", len(r.fake.Live()), r.m.Held("main"))
	}
}

// A job for an approval that has since been replaced does nothing: no mint,
// no write, and no failure recorded on the approval that replaced it.
func TestStoredStaleJobNoop(t *testing.T) {
	r := newRig(t, allGroups...)
	old := r.storedApproval("/home/x/proj", "", 90)
	r.storedApproval("/home/x/proj", "", 30) // a second approval, later
	if err := r.m.Load("main", "stale"); err != nil {
		t.Fatal(err)
	}
	sa := []byte("ops_old-approval")
	err := r.m.Stored(context.Background(), cfmint.StoredJob{Project: "/home/x/proj", Minter: "main", Hold: "stale", SAToken: sa,
		ApprovedAt: old.ApprovedAt.Add(-time.Minute), Vault: old.Vault})
	if err != nil {
		t.Fatal(err)
	}
	_, calls := r.vault.snapshot()
	if r.posts() != 0 || len(calls) != 0 || r.st.CF().Scopes[0].StoredError != "" || len(r.eventsOf("cf-mint")) != 0 {
		t.Fatalf("a stale job acted: posts %d, calls %v, approval %+v", r.posts(), calls, r.st.CF().Scopes[0])
	}
	if r.m.Held("main") || strings.Trim(string(sa), "\x00") != "" {
		t.Fatal("a stale job kept its hold or its token")
	}
}
