package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/approve"
	"github.com/dszp/agent-gate/broker/internal/cfapi/cffake"
	"github.com/dszp/agent-gate/broker/internal/cfmint"
	"github.com/dszp/agent-gate/broker/internal/opcli"
	"github.com/dszp/agent-gate/broker/internal/store"
)

const (
	storedItemID = "ssssssssssssssssssssssssss"
	// secondVault is a second project vault the recording fake lists.
	secondVault = "eeeeeeeeeeeeeeeeeeeeeeeeee"
)

// useRecordingOp installs testdata/fake-op as the broker's op binary and
// returns the path of the log it writes.
func useRecordingOp(t *testing.T, f *fixture) string {
	t.Helper()
	src, err := os.ReadFile(filepath.Join("testdata", "fake-op"))
	if err != nil {
		t.Fatal(err)
	}
	putFile(t, f.b.cfg.OpBin, string(src), 0700)
	return filepath.Join(f.dir, "state", "ophome", "fake-op.log")
}

func storedSelection(row store.Pending, vault string, days int) map[string]any {
	return map[string]any{"cf": map[string]any{row.ID: map[string]any{"mode": "stored", "digest": row.Digest, "vault": vault, "days": days}}}
}

// storedApproved is cfScopeFixture with the deploy scope approved in stored
// mode into the fixture's project vault, and the item written. No daily arm
// is on at any point.
func storedApproved(t *testing.T) (*fixture, *cffake.Server, string) {
	t.Helper()
	f, fake, _ := cfScopeFixture(t, cfDeployScope)
	logPath := useRecordingOp(t, f)
	wantWord(t, cfToken(f), "not_approved")
	f.approve(f.key(), storedSelection(cfRows(f)[0], testVault, 30), nil)
	eventually(t, "the stored item was not written", func() bool {
		a, ok := f.b.cfApprovalLocked("/example")
		return ok && a.StoredItem != ""
	})
	return f, fake, logPath
}

func (b *broker) cfApprovalLocked(project string) (store.CFScopeApproval, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.cfApproval(project)
}

func TestStoredWithoutArm(t *testing.T) {
	f, fake, _ := storedApproved(t)
	if f.b.grants.Armed() {
		t.Fatal("the test armed the broker")
	}
	f.b.mu.Lock()
	unlocked := f.b.seal.Unlocked()
	f.b.mu.Unlock()
	if unlocked {
		t.Fatal("the seal stayed open after the approval")
	}
	live := fake.Live()
	if len(live) != 1 || live[0].Name != "opgate host-a example stored "+time.Now().UTC().Format("2006-01-02") {
		t.Fatalf("live = %+v", live)
	}
	a, _ := f.b.cfApprovalLocked("/example")
	if a.Mode != "stored" || a.Vault != testVault || a.Lifetime != 30*24*time.Hour || a.StoredItem != storedItemID || a.StoredError != "" {
		t.Fatalf("approval = %+v", a)
	}
	if want := a.ApprovedAt.Add(a.Lifetime); live[0].ExpiresOn.Unix() != want.Unix() {
		t.Fatalf("expires %v, want %v", live[0].ExpiresOn, want)
	}
	toks := f.b.store.CF().Tokens
	if len(toks) != 1 || toks[0].ID != live[0].ID || toks[0].Mode != "stored" {
		t.Fatalf("records = %+v", toks)
	}
	eventually(t, "the minter is still held after the stored mint", func() bool { return !f.b.cf.Held("main") })
	approves := eventsOf(t, f, "cf-scope-approve")
	if len(approves) != 1 || approves[0].CF.Mode != "stored" || approves[0].CF.Vault != testVault {
		t.Fatalf("cf-scope-approve = %+v", approves)
	}
	mints := eventsOf(t, f, "cf-mint")
	if len(mints) != 1 || mints[0].Result != "ok" || mints[0].CF.TokenID != live[0].ID || mints[0].CF.Vault != testVault ||
		mints[0].CF.Item != storedItemID || mints[0].CF.Expires.IsZero() {
		t.Fatalf("cf-mint = %+v", mints)
	}
	// A lock all leaves the stored token alone.
	wantOK(t, lockOp(f, "all"))
	if len(fake.Live()) != 1 {
		t.Fatal("lock all deleted the stored token")
	}
}

// The token reaches op only inside the item template on stdin: never its
// argv, and never the audit log or the state files.
func TestStoredNoArgvSecret(t *testing.T) {
	f, _, logPath := storedApproved(t)
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	var argv []string
	var tmpl struct {
		Title    string   `json:"title"`
		Category string   `json:"category"`
		Tags     []string `json:"tags"`
		Fields   []struct {
			ID, Type, Purpose, Value string
		} `json:"fields"`
	}
	for _, line := range strings.Split(string(data), "\n") {
		switch {
		case strings.HasPrefix(line, "ARGV "):
			argv = append(argv, line)
		case strings.HasPrefix(line, "STDIN "):
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "STDIN ")), &tmpl); err != nil {
				t.Fatalf("template: %v", err)
			}
		}
	}
	if len(argv) != 1 || argv[0] != "ARGV [item] [create] [--vault="+testVault+"] [--format=json] [-]" {
		t.Fatalf("op calls = %q", argv)
	}
	value, notes := "", ""
	for _, fl := range tmpl.Fields {
		switch fl.ID {
		case "credential":
			value = fl.Value
		case "notesPlain":
			notes = fl.Value
		}
	}
	if tmpl.Category != "API_CREDENTIAL" || tmpl.Title != "Cloudflare token: example" || strings.Join(tmpl.Tags, ",") != "opgate,cloudflare" ||
		notes != "project: /example\nminter: main" || len(value) < 20 {
		t.Fatalf("template = %+v", tmpl)
	}
	// The fake's own log, under the state directory's ophome, holds the
	// template it was given; the broker's state is everything else.
	state := strings.ReplaceAll(stateText(t, f), string(data), "")
	for what, text := range map[string]string{"op argv": strings.Join(argv, "\n"), "audit log": auditText(t, f), "state files": state} {
		if strings.Contains(text, value) {
			t.Errorf("the token value is in the %s", what)
		}
		if strings.Contains(text, "project-token") {
			t.Errorf("the service-account token is in the %s", what)
		}
	}
}

func TestCFTokenStoredUnsupported(t *testing.T) {
	f, fake, _ := storedApproved(t)
	f.arm()
	r := cfToken(f)
	wantWord(t, r, "unsupported")
	if r.Detail != "stored mode: list the token's ref in secrets and use opgate run" || len(r.Values) != 0 {
		t.Fatalf("cf-token = %+v", r)
	}
	if len(fake.Live()) != 1 {
		t.Fatalf("cf-token minted: %+v", fake.Live())
	}
}

// Only a project vault takes a stored token: a sensitive, shared or unknown
// vault is refused at approval, and nothing is recorded.
func TestStoredVaultMustBeProject(t *testing.T) {
	f, fake, _ := cfScopeFixture(t, cfDeployScope)
	useRecordingOp(t, f)
	wantWord(t, cfToken(f), "not_approved")
	row := cfRows(f)[0]
	const sharedVault = "dddddddddddddddddddddddddd"
	f.b.mu.Lock()
	f.b.writeRoutes[sharedVault] = map[string][]store.TokenRef{"shared": {{Account: "example", Set: "shared"}}}
	f.b.mu.Unlock()
	try := func(vault string, lifetime time.Duration) error {
		d := approve.CFDecision{ID: row.ID, Kind: "scope", Project: row.Project, Minter: row.CFMinter, Digest: row.Digest,
			Mode: "stored", Vault: vault, Lifetime: lifetime}
		return f.b.apply(time.Now(), approve.Payload{Action: "approve", Pending: []string{row.ID}, CF: []approve.CFDecision{d}}, f.key().pk, nil, "")
	}
	for name, vault := range map[string]string{"sensitive": testSensitive, "shared": sharedVault, "unknown": "ffffffffffffffffffffffffff", "none": ""} {
		if err := try(vault, 30*24*time.Hour); err == nil || !strings.Contains(err.Error(), "project vault") {
			t.Errorf("%s vault: err = %v", name, err)
		}
	}
	for _, lifetime := range []time.Duration{0, 12 * time.Hour, 366 * 24 * time.Hour, 36 * time.Hour} {
		if err := try(testVault, lifetime); err == nil {
			t.Errorf("lifetime %v accepted", lifetime)
		}
	}
	if len(f.b.store.CF().Scopes) != 0 || len(cfRows(f)) != 1 || len(fake.Live()) != 0 {
		t.Fatalf("a refused approval left state: %+v", f.b.store.CF())
	}
	// A daily decision names no vault and no lifetime.
	d := approve.CFDecision{ID: row.ID, Kind: "scope", Project: row.Project, Minter: row.CFMinter, Digest: row.Digest, Mode: "daily", Vault: testVault}
	if err := f.b.apply(time.Now(), approve.Payload{Action: "approve", Pending: []string{row.ID}, CF: []approve.CFDecision{d}}, f.key().pk, nil, ""); err == nil {
		t.Error("a daily decision with a vault was accepted")
	}
}

// opCalls is every argv the recording fake logged.
func opCalls(t *testing.T, logPath string) []string {
	t.Helper()
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "ARGV ") {
			out = append(out, line)
		}
	}
	return out
}

func hasCall(calls []string, want string) bool {
	for _, c := range calls {
		if c == want {
			return true
		}
	}
	return false
}

const deleteStoredItem = "ARGV [item] [delete] [" + storedItemID + "] [--vault=" + testVault + "]"

// approveNewScope changes the manifest to scope, queues the new row and
// approves it with sel.
func approveNewScope(t *testing.T, f *fixture, scope string, sel func(store.Pending) map[string]any) {
	t.Helper()
	setCFManifest(t, f, scope)
	wantWord(t, cfToken(f), "scope_changed")
	rows := cfRows(f)
	if len(rows) != 1 {
		t.Fatalf("rows = %+v", rows)
	}
	f.approve(f.key(), sel(rows[0]), nil)
}

// A narrower scope: the Worker alone, no route on the zone.
const cfNarrowScope = `{"minter":"main","workers":{"api":["Workers Editor"]}}`

func TestStoredRevokeDeletesTokenAndItem(t *testing.T) {
	f, fake, logPath := storedApproved(t)
	eventually(t, "the minter is still held", func() bool { return !f.b.cf.Held("main") })
	f.approve(f.key(), map[string]any{"cfRevoke": []string{"/example"}}, nil)
	eventually(t, "the stored token was not deleted", func() bool { return len(fake.Live()) == 0 })
	eventually(t, "the item was not deleted", func() bool { return hasCall(opCalls(t, logPath), deleteStoredItem) })
	eventually(t, "the record was not removed", func() bool { return len(f.b.store.CF().Tokens) == 0 })
	if cf := f.b.store.CF(); len(cf.Scopes) != 0 || len(cf.ItemsLeft) != 0 {
		t.Fatalf("state = %+v", cf)
	}
	eventually(t, "no item delete event", func() bool {
		for _, e := range eventsOf(t, f, "cf-delete") {
			if e.CF != nil && e.CF.Item == storedItemID && e.Result == "ok" {
				return true
			}
		}
		return false
	})
}

func TestStoredToDailyDeletesStored(t *testing.T) {
	f, fake, logPath := storedApproved(t)
	old := fake.Live()[0].ID
	approveNewScope(t, f, cfNarrowScope, cfSelection)
	eventually(t, "the stored token was not deleted", func() bool { return len(fake.Live()) == 0 })
	eventually(t, "the item was not deleted", func() bool { return hasCall(opCalls(t, logPath), deleteStoredItem) })
	eventually(t, "the stored record is still there", func() bool {
		for _, tok := range f.b.store.CF().Tokens {
			if tok.ID == old {
				return false
			}
		}
		return true
	})
	if a, _ := f.b.cfApprovalLocked("/example"); a.Mode != "daily" || a.StoredItem != "" {
		t.Fatalf("approval = %+v", a)
	}
}

func TestStoredNarrowedScopeRetiresOld(t *testing.T) {
	f, fake, logPath := storedApproved(t)
	old := fake.Live()[0].ID
	approveNewScope(t, f, cfNarrowScope, func(r store.Pending) map[string]any { return storedSelection(r, testVault, 30) })
	eventually(t, "the old stored token is still live", func() bool {
		live := fake.Live()
		return len(live) == 1 && live[0].ID != old
	})
	edit := "ARGV [item] [edit] [" + storedItemID + "] [--vault=" + testVault + "] [--format=json]"
	eventually(t, "the item was not updated", func() bool { return hasCall(opCalls(t, logPath), edit) })
	if calls := opCalls(t, logPath); hasCall(calls, deleteStoredItem) {
		t.Fatalf("op calls = %q", calls)
	}
	eventually(t, "the old record is still there", func() bool {
		toks := f.b.store.CF().Tokens
		return len(toks) == 1 && toks[0].ID != old
	})
}

func TestStoredVaultChangeDeletesOldItem(t *testing.T) {
	f, fake, logPath := storedApproved(t)
	f.b.mu.Lock()
	if err := f.b.seal.Unlock(nil, ""); err != nil {
		t.Fatal(err)
	}
	if err := f.b.discover(context.Background(), f.b.cfg, f.b.items); err != nil {
		t.Fatal(err)
	}
	f.b.seal.Lock()
	f.b.mu.Unlock()
	old := fake.Live()[0].ID
	approveNewScope(t, f, cfNarrowScope, func(r store.Pending) map[string]any { return storedSelection(r, secondVault, 30) })
	eventually(t, "the old item was not deleted", func() bool { return hasCall(opCalls(t, logPath), deleteStoredItem) })
	eventually(t, "the new item was not written", func() bool {
		a, _ := f.b.cfApprovalLocked("/example")
		return a.Vault == secondVault && a.StoredItem != ""
	})
	if !hasCall(opCalls(t, logPath), "ARGV [item] [create] [--vault="+secondVault+"] [--format=json] [-]") {
		t.Fatalf("op calls = %q", opCalls(t, logPath))
	}
	eventually(t, "the old token is still live", func() bool {
		live := fake.Live()
		return len(live) == 1 && live[0].ID != old
	})
}

func TestStoredItemDeleteFailureShown(t *testing.T) {
	f, fake, logPath := storedApproved(t)
	putFile(t, filepath.Join(filepath.Dir(logPath), "fail-delete"), "", 0600)
	f.approve(f.key(), map[string]any{"cfRevoke": []string{"/example"}}, nil)
	eventually(t, "the stored token was not deleted", func() bool { return len(fake.Live()) == 0 })
	eventually(t, "the failed item delete was not recorded", func() bool { return len(f.b.store.CF().ItemsLeft) == 1 })
	left := f.b.store.CF().ItemsLeft[0]
	if left.Project != "/example" || left.Vault != testVault || left.Item != storedItemID || left.Error != "op exit 3" {
		t.Fatalf("left = %+v", left)
	}
	var failed bool
	for _, e := range eventsOf(t, f, "cf-delete") {
		if e.CF != nil && e.CF.Item == storedItemID && e.Result == "failed" {
			failed = true
			if strings.Contains(e.Detail, "project-token") || strings.Contains(e.Detail, "refused") {
				t.Fatalf("op's output reached the audit detail: %q", e.Detail)
			}
		}
	}
	if !failed {
		t.Fatal("no failed cf-delete event for the item")
	}
	req := httptest.NewRequest(http.MethodGet, "https://"+testHost+"/api/state", nil)
	req.RemoteAddr = "100.64.0.9:41000"
	w := httptest.NewRecorder()
	f.b.page.ServeHTTP(w, req)
	if !strings.Contains(w.Body.String(), "op://"+testVault+"/"+storedItemID+"/credential") {
		t.Fatalf("the page does not show the item left behind: %s", w.Body.String())
	}
}

// An item left after a revoke is deleted by a later pass, once the seal is
// open: the pass reads the vault's project token itself, under b.mu, and
// finishes the revoke.
func TestStoredItemRetriedWithSealOpen(t *testing.T) {
	f, fake, logPath := storedApproved(t)
	failFile := filepath.Join(filepath.Dir(logPath), "fail-delete")
	putFile(t, failFile, "", 0600)
	f.approve(f.key(), map[string]any{"cfRevoke": []string{"/example"}}, nil)
	eventually(t, "the stored token was not deleted", func() bool { return len(fake.Live()) == 0 })
	eventually(t, "the failed item delete was not recorded", func() bool { return len(f.b.store.CF().ItemsLeft) == 1 })
	if err := os.Remove(failFile); err != nil {
		t.Fatal(err)
	}
	revoked := func() bool {
		for _, e := range eventsOf(t, f, "cf-scope-revoke") {
			if e.Detail == "the stored token and its 1Password item are deleted" {
				return true
			}
		}
		return false
	}
	f.b.mu.Lock()
	sealed := !f.b.seal.Unlocked()
	f.b.mu.Unlock()
	if !sealed {
		t.Fatal("the seal stayed open after the revoke")
	}
	f.b.cf.Reconcile(context.Background())
	if len(f.b.store.CF().ItemsLeft) != 1 || revoked() {
		t.Fatal("a pass deleted the item with the seal closed")
	}
	f.b.mu.Lock()
	if err := f.b.seal.Unlock(nil, ""); err != nil {
		f.b.mu.Unlock()
		t.Fatal(err)
	}
	f.b.mu.Unlock()
	f.b.cf.Reconcile(context.Background())
	f.b.mu.Lock()
	f.b.seal.Lock()
	f.b.mu.Unlock()
	if left := f.b.store.CF().ItemsLeft; len(left) != 0 || !revoked() {
		t.Fatalf("ItemsLeft = %+v, revoke done %v", left, revoked())
	}
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(log), "ARGV [item] [delete] ["+storedItemID+"] [--vault="+testVault+"]"); n != 2 {
		t.Fatalf("item deletes %d:\n%s", n, log)
	}
}

// Only a timeout leaves it unclear whether op wrote the item.
func TestOpClassUnclear(t *testing.T) {
	var wf *cfmint.WriteFailure
	for _, err := range []error{context.DeadlineExceeded, context.Canceled} {
		if !errors.As(opClass(err), &wf) || wf.Class != "op timed out" || !wf.Unclear {
			t.Fatalf("%v -> %+v", err, opClass(err))
		}
	}
	if !errors.As(opClass(&opcli.ExitError{Code: 1}), &wf) || wf.Class != "op exit 1" || wf.Unclear {
		t.Fatalf("exit 1 -> %+v", wf)
	}
}

// reapproveStored commits a re-approval of the project's stored scope that
// changes only the lifetime, as an approval's commit does: under b.mu, with
// the seal open.
func reapproveStored(t *testing.T, f *fixture, days int) {
	t.Helper()
	a, ok := f.b.cfApprovalLocked("/example")
	if !ok {
		t.Fatal("no approval")
	}
	plan := &applyPlan{cf: []cfApproved{{
		d: approve.CFDecision{ID: "re-" + a.Digest[:8], Kind: "scope", Project: a.Project, Minter: a.Minter, Digest: a.Digest,
			Mode: "stored", Vault: a.Vault, Lifetime: time.Duration(days) * 24 * time.Hour},
		origin: a.Origin, account: a.AccountID, scope: a.Scope, policies: a.Policies,
	}}}
	f.b.mu.Lock()
	defer f.b.mu.Unlock()
	if err := f.b.seal.Unlock(nil, ""); err != nil {
		t.Fatal(err)
	}
	defer f.b.seal.Lock()
	if err := f.b.commitCF(plan); err != nil {
		t.Fatal(err)
	}
}

// A shorter lifetime ends the old, longer-lived token at once, as a new
// scope would; the item stays and the new mint writes it.
func TestStoredShorterLifetimeRetiresOld(t *testing.T) {
	f, fake, logPath := storedApproved(t)
	old := fake.Live()[0].ID
	reapproveStored(t, f, 10)
	// Marked in the commit's own write: never served past the decision.
	for _, tok := range f.b.store.CF().Tokens {
		if tok.ID == old && !tok.Deleting {
			t.Fatal("the old token was not marked at commit")
		}
	}
	eventually(t, "the old token was not replaced", func() bool {
		live := fake.Live()
		a, _ := f.b.cfApprovalLocked("/example")
		return len(live) == 1 && live[0].ID != old && a.StoredToken == live[0].ID
	})
	a, _ := f.b.cfApprovalLocked("/example")
	if a.Lifetime != 10*24*time.Hour || a.StoredItem != storedItemID {
		t.Fatalf("approval = %+v", a)
	}
	if !fake.Live()[0].ExpiresOn.Before(a.ApprovedAt.Add(11 * 24 * time.Hour)) {
		t.Fatalf("new token expires %v", fake.Live()[0].ExpiresOn)
	}
	if calls := opCalls(t, logPath); hasCall(calls, deleteStoredItem) {
		t.Fatalf("the item was deleted: %q", calls)
	}
	eventually(t, "the old record is still there", func() bool {
		toks := f.b.store.CF().Tokens
		return len(toks) == 1 && toks[0].ID != old
	})
}

// If the shorter re-approval's mint fails, the old token is gone all the
// same and the item holds no live token: the next armed pass mints again.
func TestStoredShorterLifetimeFailedMintRetried(t *testing.T) {
	f, fake, _ := storedApproved(t)
	old := fake.Live()[0].ID
	fake.FailNextMethod("POST", 1, 502)
	reapproveStored(t, f, 10)
	eventually(t, "no mint failure recorded", func() bool {
		a, _ := f.b.cfApprovalLocked("/example")
		return strings.Contains(a.StoredError, "502")
	})
	eventually(t, "the old token is still live", func() bool { return len(fake.Live()) == 0 })
	// The approval's own mint is over: as if its timeout had passed.
	if err := f.b.store.UpdateCF(func(s *store.CFState) error {
		s.Scopes[0].ApprovedAt = s.Scopes[0].ApprovedAt.Add(-time.Hour)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.arm()
	f.b.mu.Lock()
	if err := f.b.seal.Unlock(nil, ""); err != nil {
		f.b.mu.Unlock()
		t.Fatal(err)
	}
	f.b.mu.Unlock()
	f.b.cf.Reconcile(context.Background())
	f.b.mu.Lock()
	f.b.seal.Lock()
	f.b.mu.Unlock()
	live := fake.Live()
	a, _ := f.b.cfApprovalLocked("/example")
	if len(live) != 1 || live[0].ID == old || a.StoredToken != live[0].ID || a.StoredError != "" || a.StoredItem != storedItemID {
		t.Fatalf("live %+v, approval %+v", live, a)
	}
}
