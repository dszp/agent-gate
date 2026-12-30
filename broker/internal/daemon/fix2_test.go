package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/approve"
	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/grants"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/store"
)

func TestDisplayRefreshCoversBacklogAndPreservesLabelsAfterRestart(t *testing.T) {
	f := newFixture(t)
	targets := map[string]store.Approval{}
	for i := range 6 {
		ref := fmt.Sprintf("op://%s/%026d/password", testVault, i)
		target := store.Approval{Project: "/example", Account: "example", Ref: ref}
		targets[refIdentity(target.Account, target.Ref)] = target
		if i < 5 {
			if _, err := f.b.store.AddPending(store.Pending{Kind: store.KindRef, Project: target.Project, Account: target.Account, Ref: target.Ref}); err != nil {
				t.Fatal(err)
			}
		} else if err := f.b.store.Approve(target); err != nil {
			t.Fatal(err)
		}
	}
	f.arm()
	keys := f.b.store.DisplayNames()
	for until := time.Now().Add(5 * time.Second); len(keys) != len(targets) && time.Now().Before(until); {
		time.Sleep(10 * time.Millisecond)
		keys = f.b.store.DisplayNames()
	}
	assertLabels := func(names map[string]string) {
		t.Helper()
		for key := range targets {
			if names[key] != "Example item / Password" {
				t.Fatalf("missing label for %q: %q", key, names[key])
			}
		}
	}
	assertLabels(keys)
	f.stop()
	f.start()
	assertLabels(f.b.store.DisplayNames())
	if f.b.seal.Unlocked() {
		t.Fatal("restart loaded the seal")
	}
}

func TestRefVerificationRejectsIDLookalikesAndReadsExactSection(t *testing.T) {
	f := newFixture(t)
	f.arm()
	field := strings.Repeat("f", 26)
	section := strings.Repeat("s", 26)
	otherSection := strings.Repeat("t", 26)
	item := strings.Repeat("i", 26)
	missingID := strings.Repeat("m", 26)
	target := fmt.Sprintf("op://%s/%s/%s/%s", testVault, item, section, field)
	bad := []string{
		fmt.Sprintf("op://%s/%s/%s/%s", testVault, missingID, section, field),
		fmt.Sprintf("op://%s/%s/%s/%s", testVault, item, missingID, field),
		fmt.Sprintf("op://%s/%s/%s/%s", testVault, item, section, missingID),
		fmt.Sprintf("op://%s/%s/%s", testVault, item, field),
	}
	putFile(t, f.manifest, fmt.Sprintf(`{"secrets":[%q,%q,%q,%q,%q]}`, target, bad[0], bad[1], bad[2], bad[3]), 0600)
	itemScript := func(valueItem string) string {
		return fmt.Sprintf(`#!/bin/sh
case "$1" in
item)
    [ "$2" = get ] && [ "$4" = "--vault=%s" ] && [ "$OP_SERVICE_ACCOUNT_TOKEN" = project-token ] || exit 1
    printf '%%s' '{"id":"%s","vault":{"id":"%s"},"title":"%s","fields":[{"id":"%s","label":"%s","section":{"id":"%s","label":"%s"},"value":"example-value"},{"id":"%s","section":{"id":"%s"},"value":"other-section"}]}' ;;
read) printf 'name-fallback';;
esac
`, testVault, valueItem, testVault, missingID, field, missingID, section, missingID, field, otherSection)
	}
	putFile(t, f.b.cfg.OpBin, itemScript(item), 0700)
	for i, text := range bad {
		r := <-f.request(text, 0)
		word := "not_found"
		if i == len(bad)-1 {
			word = "ambiguous"
		}
		wantWord(t, r, word)
		if r.RequestID != "" || r.Detail != "could not verify the 1Password reference" {
			t.Fatalf("resolution exposed an unverified target: %#v", r)
		}
	}
	r := <-f.request(target, 0)
	wantWord(t, r, "not_approved")
	if rows := f.b.store.Pending(); len(rows) != 1 || rows[0].Ref != target || !rows[0].VerifiedRef {
		t.Fatalf("wrong pending identity: %+v", rows)
	}
	f.approve(f.key(), map[string]any{"approve": []string{r.RequestID}}, nil)
	wantValue(t, <-f.request(target, 0))
	putFile(t, f.b.cfg.OpBin, itemScript(missingID), 0700)
	wantWord(t, <-f.request(target, 0), "not_found")
}

func TestNamedReferenceRequiresArmAndReturnsFixedResolutionDetail(t *testing.T) {
	f := newFixture(t)
	ref := "op://" + testVault + "/Example item/Example field"
	putFile(t, f.manifest, fmt.Sprintf(`{"secrets":[%q]}`, ref), 0600)
	wantWord(t, <-f.request(ref, 0), "locked")
	f.b.mu.Lock()
	f.b.cfg.RequireIDRefs = false
	f.b.mu.Unlock()
	wantWord(t, <-f.request(ref, 0), "locked")
	if len(f.b.store.Pending()) != 0 {
		t.Fatal("locked project request queued an approval")
	}
	f.arm()
	for _, msg := range []string{"item does not have a field Example field", "private backend error"} {
		putFile(t, f.b.cfg.OpBin, fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' %q >&2\nexit 1\n", msg), 0700)
		res := <-f.request(ref, 0)
		if res.RequestID != "" || res.Detail != "could not verify the 1Password reference" {
			t.Fatalf("unexpected named-reference failure: %+v", res)
		}
	}
}

func TestUnverifiedLegacyPendingCannotBecomeApproval(t *testing.T) {
	f := newFixture(t)
	key := f.key()
	row, err := f.b.store.AddPending(store.Pending{Kind: store.KindRef, Project: "/example", Account: "example", Ref: testRef})
	if err != nil {
		t.Fatal(err)
	}
	p := approve.Payload{Action: "approve", Pending: []string{row.ID}, Approvals: []store.Approval{{Project: row.Project, Ref: row.Ref, Account: row.Account}}}
	script, err := os.ReadFile(f.b.cfg.OpBin)
	if err != nil {
		t.Fatal(err)
	}
	// Approval verifies the row itself; while 1Password cannot answer, the
	// legacy row cannot become an approval.
	putFile(t, f.b.cfg.OpBin, strings.Replace(string(script), "item:*) if", "item:*) exit 1; if", 1), 0700)
	if err := f.b.apply(time.Now(), p, key.pk, nil, "ios"); err == nil || f.b.store.IsApprovedAccount(row.Project, row.Ref, row.Account) {
		t.Fatalf("legacy row authorized without being verified: %v", err)
	}
	putFile(t, f.b.cfg.OpBin, string(script), 0700)
	if err := f.b.apply(time.Now(), p, key.pk, nil, "ios"); err != nil || !f.b.store.IsApprovedAccount(row.Project, row.Ref, row.Account) {
		t.Fatalf("verified legacy row was not approved: %v", err)
	}
	f.arm()
	wantValue(t, <-f.request(testRef, 0))
}

type writeClock struct{ now time.Time }

func (c *writeClock) Now() time.Time { return c.now }

func TestCompletedOpenWriteWithEndedGrantWithholdsOutput(t *testing.T) {
	for _, end := range []string{"lock", "replace", "expire"} {
		t.Run(end, func(t *testing.T) {
			f := newFixture(t)
			fakeClock := &writeClock{now: time.Now()}
			f.b.mu.Lock()
			f.b.grants = grants.New(fakeClock, f.b.wake)
			f.b.mu.Unlock()
			f.approve(f.key(), map[string]any{"open": map[string]any{"duration": "1h", "sets": []string{"project"}}}, nil)
			putFile(t, f.b.cfg.OpBin, "#!/bin/sh\nprintf example-sensitive-output\n", 0700)
			f.b.mu.Lock()
			f.b.setWriteAudit(func(e audit.Event) error {
				if e.Type == "write-outcome" && e.Result == "completed" {
					switch end {
					case "lock":
						f.b.grants.Lock(grants.Tier("open"))
					case "replace":
						if err := f.b.grants.Apply(grants.Unlock{Open: time.Hour, OpenSets: []string{"project"}}, f.b.cfg.Tiers, f.b.items.Items); err != nil {
							t.Error(err)
						}
					case "expire":
						fakeClock.now = fakeClock.now.Add(time.Hour)
					}
				}
				return f.b.audit.Write(e)
			})
			f.b.mu.Unlock()
			r := f.b.openOp(context.Background(), audit.Caller{}, rpc.Req{Op: "item.edit", Args: []string{testItem, "--vault", testVault, "--set", "project", "--reveal"}})
			if !r.OK || len(r.Out) != 0 {
				t.Fatalf("late completion returned output or failed: %+v", r)
			}
			assertAudit(t, f, func(e audit.Event) bool {
				return e.Type == "write-outcome" && e.Result == "completed"
			})
		})
	}
}

func TestEnrollmentPreconditionsPreserveApprovedRequest(t *testing.T) {
	f := newFixture(t)
	key := f.key()
	req := f.adminRPC(0, AdminRequest{Op: "request", Payload: approve.Payload{Action: "admin", Admin: "enroll-token example project"}})
	parts := strings.Fields(req.Out)
	if req.Code != 0 || len(parts) != 2 {
		t.Fatalf("request: %+v", req)
	}
	f.approve(key, map[string]any{"approve": []string{parts[0]}}, nil)
	operation := AdminRequest{Op: "enroll-token", Args: []string{"example", "project"}, RequestID: parts[0], Token: parts[1]}
	poll := AdminRequest{Op: "approval-status", Args: parts}
	if r := f.adminRPC(0, operation); r.Code != 64 {
		t.Fatalf("empty token: %+v", r)
	}
	if r := f.adminRPC(0, poll); r.Code != 0 {
		t.Fatalf("invalid token consumed the approval: %+v", r)
	}
	prf := bytes.Repeat([]byte{0x21}, 32)
	f.b.mu.Lock()
	if err := f.b.unlockNow(key.pk, prf, "ios"); err != nil {
		t.Fatal(err)
	}
	if err := f.b.unlockNow(key.pk, prf, "macos"); err != nil {
		t.Fatal(err)
	}
	if err := f.b.seal.RequirePRF(f.b.store.PRFEvidence()); err != nil {
		t.Fatal(err)
	}
	f.b.seal.Lock()
	f.b.mu.Unlock()
	operation.Input = []byte("project-token")
	if r := f.adminRPC(0, operation); r.Code != 70 || !strings.Contains(r.Detail, "PRF-only mode started after the approval") {
		t.Fatalf("missing enrollment key: %+v", r)
	}
	if r := f.adminRPC(0, poll); r.Code != 0 {
		t.Fatalf("locked seal consumed the approval: %+v", r)
	}
	f.approve(key, map[string]any{"arm": "1h"}, prf)
	if r := f.adminRPC(0, operation); r.Code != 0 {
		t.Fatalf("corrected request could not redeem: %+v", r)
	}
}

func TestWraplessPasskeyApprovesWithoutOpeningSeal(t *testing.T) {
	f := newFixture(t)
	a, b := f.key(), f.key()
	prf := bytes.Repeat([]byte{0x21}, 32)
	f.b.mu.Lock()
	if err := f.b.unlockNow(a.pk, prf, "ios"); err != nil {
		t.Fatal(err)
	}
	if err := f.b.unlockNow(a.pk, prf, "macos"); err != nil {
		t.Fatal(err)
	}
	if err := f.b.seal.RequirePRF(f.b.store.PRFEvidence()); err != nil {
		t.Fatal(err)
	}
	f.b.seal.Lock()
	f.b.mu.Unlock()
	row, err := f.b.store.AddPending(store.Pending{Kind: store.KindRef, Project: "/example", Account: "example", Ref: onceRef, Sensitive: true, VerifiedRef: true})
	if err != nil {
		t.Fatal(err)
	}
	f.approve(b, map[string]any{"approve": []string{row.ID}}, bytes.Repeat([]byte{0x22}, 32))
	if !f.b.store.IsApprovedAccount(row.Project, row.Ref, row.Account) || f.b.seal.Unlocked() || f.b.seal.PRFWrapFingerprint(b.pk.ID) != "" {
		t.Fatal("standing approval opened the seal or failed to persist")
	}
}

func TestStartupPreservesWrapsAfterMissingOrMismatchedPasskeyRestore(t *testing.T) {
	f := newFixture(t)
	key := f.key()
	prf := bytes.Repeat([]byte{0x21}, 32)
	f.b.mu.Lock()
	if err := f.b.unlockNow(key.pk, prf, "ios"); err != nil {
		t.Fatal(err)
	}
	if err := f.b.unlockNow(key.pk, prf, "macos"); err != nil {
		t.Fatal(err)
	}
	if err := f.b.seal.RequirePRF(f.b.store.PRFEvidence()); err != nil {
		t.Fatal(err)
	}
	f.b.mu.Unlock()
	path := filepath.Join(f.dir, "state", "state", "passkeys.json")
	f.stop()
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	f.start()
	if f.b.seal.PRFWrapFingerprint(key.pk.ID) == "" {
		t.Fatal("startup without passkeys deleted the only wrap")
	}
	f.stop()
	putFile(t, path, `[{"ID":"other"}]`, 0600)
	f.start()
	if f.b.seal.PRFWrapFingerprint(key.pk.ID) == "" {
		t.Fatal("startup with an unproven registration deleted the only wrap")
	}
	assertAudit(t, f, func(e audit.Event) bool { return e.Type == "wrap-sweep-deferred" })
	f.stop()
	putFile(t, path, string(original), 0600)
	f.start()
	f.approve(key, map[string]any{"arm": "1h"}, prf)
}

func TestLegacyWrapFingerprintCannotAuthorizeRemovalUntilDurableRetry(t *testing.T) {
	f := newFixture(t)
	a, b := f.key(), f.key()
	first, second := bytes.Repeat([]byte{0x21}, 32), bytes.Repeat([]byte{0x22}, 32)
	f.b.mu.Lock()
	if err := f.b.unlockNow(a.pk, first, "ios"); err != nil {
		t.Fatal(err)
	}
	if err := f.b.unlockNow(a.pk, first, "macos"); err != nil {
		t.Fatal(err)
	}
	if err := f.b.seal.RequirePRF(f.b.store.PRFEvidence()); err != nil {
		t.Fatal(err)
	}
	if err := f.b.seal.AddPRFWrap(b.pk.ID, second); err != nil {
		t.Fatal(err)
	}
	bFingerprint := f.b.seal.PRFWrapFingerprint(b.pk.ID)
	f.b.mu.Unlock()
	f.stop()
	path := filepath.Join(f.dir, "state", "state", "passkeys.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// A previous release could record this visible fingerprint without a
	// successful wrap-directory fsync.
	prior := strings.Replace(string(data), fmt.Sprintf(`"ID": %q,`, b.pk.ID),
		fmt.Sprintf(`"ID": %q, "VerifiedWrap": %q,`, b.pk.ID, bFingerprint), 1)
	putFile(t, path, prior, 0600)
	f.start()
	remove := approve.Payload{Action: "admin", Admin: "remove-passkey " + a.pk.ID}
	if err := f.b.apply(time.Now(), remove, b.pk, nil, "ios"); err == nil {
		t.Fatal("unproven replacement permitted revocation")
	}
	f.approve(b, map[string]any{"arm": "1h"}, second)
	if err := f.b.apply(time.Now(), remove, b.pk, nil, "ios"); err != nil {
		t.Fatalf("durable retry did not permit revocation: %v", err)
	}
}

func TestExpiredOnceAuditSurvivesWaiterCleanupExactlyOnce(t *testing.T) {
	f := newFixture(t)
	row := store.Pending{ID: "once-request", Kind: store.KindAction, Project: "/example", Account: "example", Ref: onceRef, Reason: "private reason"}
	f.b.mu.Lock()
	w := f.b.addWaiter(row)
	f.b.answer(row.ID, "", true)
	g := f.b.onceKeys[w.key]
	g.expiry = time.Now().Add(-time.Second)
	f.b.onceKeys[w.key] = g
	f.b.mu.Unlock()
	f.b.releaseWaiter(row.ID, w)
	f.b.releaseWaiter(row.ID, w)
	events, err := f.b.audit.Tail(20)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range events {
		if e.Type == "grant-expire" && e.Tier == "once" {
			n++
			if e.Project != row.Project || e.Ref != row.Ref || e.Account != row.Account || e.Detail != row.ID || e.Reason != "" {
				t.Fatalf("invalid expiry audit: %+v", e)
			}
		}
	}
	if n != 1 {
		t.Fatalf("got %d one-time expiry audits", n)
	}
}

func TestLiveValidationFlagsIrreversiblePRFTransition(t *testing.T) {
	f := newFixture(t)
	key := f.key()
	prf := bytes.Repeat([]byte{0x21}, 32)
	f.approve(key, map[string]any{"arm": "1h"}, prf)
	f.b.mu.Lock()
	err := f.b.unlockNow(key.pk, prf, "macos")
	f.b.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	previous, err := os.ReadFile(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	data := append([]byte("require_prf = true\n"), previous...)
	req := AdminRequest{Op: "validate-config", Args: []string{"opgate"}, Input: data}
	if r := f.adminRPC(0, req); r.Code != 0 || strings.TrimSpace(r.Out) != "require-prf-transition" {
		t.Fatalf("transition not flagged: %+v", r)
	}
	putFile(t, f.cfg, string(data), 0600)
	hash := fmt.Sprintf("%x", sha256.Sum256(data))
	reload := AdminRequest{Op: "reload", Args: []string{"opgate", hash}}
	for range 2 {
		if r := f.adminRPC(0, reload); r.Code != 0 || strings.TrimSpace(r.Out) != hash {
			t.Fatalf("transition or retry could not confirm the digest: %+v", r)
		}
	}
	if _, err := os.Stat(filepath.Join(f.dir, "state", "sealed", "machine.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("machine key survived PRF transition: %v", err)
	}
	if n := countResult(t, f, "require-prf", "ok"); n != 1 {
		t.Fatalf("%d require-prf ok events for one switch and a retry", n)
	}
	assertAudit(t, f, func(e audit.Event) bool {
		return e.Type == "require-prf" && e.Result == "ok" && e.Detail == "switched to PRF-only on reload"
	})
}
