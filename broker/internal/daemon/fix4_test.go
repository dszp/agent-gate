package daemon

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/approve"
	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/grants"
	"github.com/dszp/agent-gate/broker/internal/store"
)

var (
	absentItem = strings.Repeat("m", 26)
	outageItem = strings.Repeat("n", 26)
	slowItem   = strings.Repeat("q", 26)
	absentRef  = "op://" + testVault + "/" + absentItem + "/password"
	outageRef  = "op://" + testVault + "/" + outageItem + "/password"
	slowRef    = "op://" + testVault + "/" + slowItem + "/password"
	userRef    = "op://" + testVault + "/" + testItem + "/username"
)

// scriptOp replaces the fixture's fake op. Item lookups are logged to
// <dir>/op.log; one item is absent, one fails like an outage, and one hangs
// after touching <dir>/slow.
func (f *fixture) scriptOp() string {
	f.t.Helper()
	log := filepath.Join(f.dir, "op.log")
	putFile(f.t, f.b.cfg.OpBin, `#!/bin/sh
case "$1:$OP_SERVICE_ACCOUNT_TOKEN" in
vault:project-token) printf '[{"id":"`+testVault+`","name":"Example project"}]';;
vault:sensitive-token) printf '[{"id":"`+testSensitive+`","name":"Example sensitive"}]';;
item:*) echo "$3" >>`+log+`
        case "$3" in
        `+absentItem+`) echo "\"x\" isn't an item in vault" >&2; exit 1;;
        `+outageItem+`) echo "connection refused" >&2; exit 1;;
        `+slowItem+`) touch `+filepath.Join(f.dir, "slow")+`; exec sleep 5;;
        esac
        printf '{"id":"%s","vault":{"id":"%s"},"title":"Example item","fields":[{"id":"password","label":"Password","value":"example-value"},{"id":"username","label":"Username","value":"example-user"}]}' "$3" "${4#--vault=}";;
read:*) printf 'example-value';;
*) exit 1;;
esac
`, 0700)
	return log
}

func lookups(t *testing.T, log, item string) int {
	t.Helper()
	data, err := os.ReadFile(log)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return strings.Count(string(data), item+"\n")
}

func (f *fixture) pendingIDs(refs ...string) []string {
	f.t.Helper()
	var ids []string
	for _, ref := range refs {
		res := <-f.request(ref, 0)
		if res.RequestID == "" {
			f.t.Fatalf("no pending row for %s: %+v", ref, res)
		}
		ids = append(ids, res.RequestID)
	}
	return ids
}

type verificationResponse struct {
	Error     string   `json:"error"`
	Failed    []string `json:"failedRequestIds"`
	Unchecked []string `json:"uncheckedRequestIds"`
}

// Fable Important 1: a sealed approve-only selection with a valid
// unverified row loads the key for the check and is approved.
func TestSealedApproveOnlyVerifiesAndApprovesValidRow(t *testing.T) {
	f := newFixture(t)
	key := f.key()
	ids := f.pendingIDs(testRef)
	w := f.page("/api/begin", map[string]any{"approve": ids})
	var begin struct{ PRFSalt string }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &begin) != nil || begin.PRFSalt == "" {
		t.Fatalf("unverified row did not request PRF: %d %s", w.Code, w.Body.String())
	}
	if w = f.finish(key, w, nil); w.Code != http.StatusOK {
		t.Fatalf("finish: %d %s", w.Code, w.Body.String())
	}
	if !f.b.store.IsApprovedAccount("example", testRef, "example") || f.b.seal.Unlocked() {
		t.Fatal("valid deferred row was not approved, or the seal stayed open")
	}
}

// Fable Important 1 (AP): absent and unchecked rows are reported apart,
// passing rows stay verified, and rows naming one item share one lookup.
func TestVerificationSeparatesAbsentFromUncheckedAndSharesLookups(t *testing.T) {
	f := newFixture(t)
	key := f.key()
	putFile(t, f.manifest, fmt.Sprintf(`{"secrets":[%q,%q,%q,%q]}`, testRef, userRef, absentRef, outageRef), 0600)
	log := f.scriptOp()
	ids := f.pendingIDs(testRef, userRef, absentRef, outageRef)
	if err := os.Remove(log); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	w := f.finish(key, f.page("/api/begin", map[string]any{"approve": ids, "arm": "1h"}), nil)
	var r verificationResponse
	if w.Code != http.StatusConflict || json.Unmarshal(w.Body.Bytes(), &r) != nil {
		t.Fatalf("finish: %d %s", w.Code, w.Body.String())
	}
	if !slices.Equal(r.Failed, ids[2:3]) || !slices.Equal(r.Unchecked, ids[3:4]) || !strings.Contains(r.Error, "Could not reach 1Password; nothing was changed") {
		t.Fatalf("absent %v unchecked %v (%s); want %v %v", r.Failed, r.Unchecked, r.Error, ids[2:3], ids[3:4])
	}
	if n := lookups(t, log, testItem); n != 1 {
		t.Fatalf("two rows naming one item took %d lookups", n)
	}
	for _, row := range f.b.store.Pending() {
		if row.VerifiedRef != (row.ID == ids[0] || row.ID == ids[1]) {
			t.Fatalf("row %s (%s) verified=%v after the refused batch", row.ID, row.Ref, row.VerifiedRef)
		}
	}
	if f.b.store.IsApprovedAccount("example", testRef, "example") {
		t.Fatal("refused batch recorded an approval")
	}
}

// Codex Important 2 (AP): lookups run without the broker mutex, each with its
// own timeout inside one request budget; a lock in the meantime refuses the
// commit.
func TestVerificationRunsOutsideMutexWithinOneBudget(t *testing.T) {
	budget, lookup := applyBudget, refLookupTimeout
	applyBudget, refLookupTimeout = 1500*time.Millisecond, 400*time.Millisecond
	t.Cleanup(func() { applyBudget, refLookupTimeout = budget, lookup })
	for _, lockMidway := range []bool{false, true} {
		f := newFixture(t)
		key := f.key()
		putFile(t, f.manifest, fmt.Sprintf(`{"secrets":[%q,%q]}`, testRef, slowRef), 0600)
		f.scriptOp()
		ids := f.pendingIDs(testRef, slowRef)
		begin := f.page("/api/begin", map[string]any{"approve": ids, "arm": "1h"})
		done := make(chan *httptest.ResponseRecorder, 1)
		start := time.Now()
		go func() { done <- f.finish(key, begin, nil) }()
		waitForFile(t, filepath.Join(f.dir, "slow"))
		if !f.b.mu.TryLock() {
			t.Fatal("broker mutex held during a 1Password lookup")
		}
		if lockMidway {
			if err := f.b.lock(grants.All()); err != nil {
				t.Fatal(err)
			}
		}
		f.b.mu.Unlock()
		w := <-done
		if elapsed := time.Since(start); elapsed > 1200*time.Millisecond {
			t.Fatalf("approval took %v; per-lookup timeout not applied", elapsed)
		}
		if lockMidway {
			if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "locked during the approval") || f.b.grants.Armed() {
				t.Fatalf("lock during verification: %d %s armed=%v", w.Code, w.Body.String(), f.b.grants.Armed())
			}
			continue
		}
		var r verificationResponse
		if w.Code != http.StatusConflict || json.Unmarshal(w.Body.Bytes(), &r) != nil || !slices.Equal(r.Unchecked, ids[1:]) || len(r.Failed) != 0 {
			t.Fatalf("slow lookup: %d %s", w.Code, w.Body.String())
		}
	}
}

func sensitiveRow(t *testing.T, f *fixture, reason string) store.Pending {
	t.Helper()
	row, err := f.b.store.AddPending(store.Pending{Kind: store.KindRef, Project: "example", Account: "example", Ref: onceRef, Reason: reason, Sensitive: true, VerifiedRef: true})
	if err != nil {
		t.Fatal(err)
	}
	return row
}

func standing(row store.Pending) approve.Payload {
	return approve.Payload{Action: "approve", Pending: []string{row.ID}, PRFRequested: true,
		Approvals: []store.Approval{{Project: row.Project, Ref: row.Ref, Account: row.Account}}}
}

func passkey(f *fixture, id string) store.Passkey {
	for _, pk := range f.b.store.Passkeys() {
		if pk.ID == id {
			return pk
		}
	}
	f.t.Fatalf("no passkey %s", id)
	return store.Passkey{}
}

// Fable Minor 1, Codex Important 3 (AO): a standing approval records PRF
// evidence only when the output opens the credential's own wrap.
func TestStandingApprovalEvidenceNeedsOwnWrapUnwrap(t *testing.T) {
	f := newFixture(t)
	a, b := f.key(), f.key()
	prfA, prfB := bytes.Repeat([]byte{0x41}, 32), bytes.Repeat([]byte{0x42}, 32)
	f.approve(a, map[string]any{"arm": "1h"}, prfA) // iOS, provisions A's wrap
	f.b.mu.Lock()
	if err := f.b.lock(grants.All()); err != nil {
		t.Fatal(err)
	}
	f.b.mu.Unlock()
	if err := f.b.apply(standing(sensitiveRow(t, f, "b")), b.pk, prfB, "macos"); err != nil {
		t.Fatal(err)
	}
	if f.b.store.PRFEvidence().MacOS || !passkey(f, b.pk.ID).PRFOutput["macos"] || f.b.seal.Unlocked() {
		t.Fatal("wrapless PRF output counted as macOS evidence")
	}
	if err := f.b.apply(standing(sensitiveRow(t, f, "wrong")), a.pk, prfB, "macos"); err != nil {
		t.Fatal(err)
	}
	if f.b.store.PRFEvidence().MacOS {
		t.Fatal("PRF output that does not open the wrap counted as evidence")
	}
	if err := f.b.apply(standing(sensitiveRow(t, f, "right")), a.pk, prfA, "macos"); err != nil {
		t.Fatal(err)
	}
	if !f.b.store.PRFEvidence().MacOS || f.b.seal.Unlocked() {
		t.Fatal("unwrap of the credential's own wrap was not recorded, or opened the seal")
	}
}

// T17 review Important 3 (AO) and the page's per-passkey wrap state: the
// PRF-only switch needs a proven wrap for every registered passkey.
func TestRequirePRFNeedsProvenWrapForEveryPasskey(t *testing.T) {
	f := newFixture(t)
	a, b, c := f.key(), f.key(), f.key()
	prfA, prfB := bytes.Repeat([]byte{0x41}, 32), bytes.Repeat([]byte{0x42}, 32)
	f.b.mu.Lock()
	for _, platform := range []string{"ios", "macos"} {
		if err := f.b.unlockVerified(a.pk, prfA, platform); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.b.seal.AddPRFWrap(c.pk.ID, bytes.Repeat([]byte{0x43}, 32)); err != nil {
		t.Fatal(err)
	}
	f.b.mu.Unlock()
	if got := wrapStates(t, f); got[a.pk.ID] != "proven" || got[b.pk.ID] != "none" || got[c.pk.ID] != "not yet" {
		t.Fatalf("page wrap states %v", got)
	}
	previous, err := os.ReadFile(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	candidate := AdminRequest{Op: "validate-config", Args: []string{"opgate"}, Input: append([]byte("require_prf = true\n"), previous...)}
	if r := f.adminRPC(0, candidate); r.Code != 78 || !strings.Contains(r.Detail, "proven PRF wrap") {
		t.Fatalf("switch accepted with unproven passkeys: %+v", r)
	}
	f.b.mu.Lock()
	err = f.b.unlockVerified(b.pk, prfB, "ios")
	if err == nil {
		err = f.b.unlockVerified(c.pk, bytes.Repeat([]byte{0x43}, 32), "ios")
	}
	f.b.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if r := f.adminRPC(0, candidate); r.Code != 0 {
		t.Fatalf("switch refused with every wrap proven: %+v", r)
	}
	if got := wrapStates(t, f); got[b.pk.ID] != "proven" || got[c.pk.ID] != "proven" {
		t.Fatalf("page wrap states after proof %v", got)
	}
}

func wrapStates(t *testing.T, f *fixture) map[string]string {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "https://"+testHost+"/api/state", nil)
	r.RemoteAddr = "100.64.0.9:41000"
	w := httptest.NewRecorder()
	f.b.page.ServeHTTP(w, r)
	var state struct {
		Passkeys []struct{ ID, Wrap string }
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &state) != nil {
		t.Fatalf("state: %d %s", w.Code, w.Body.String())
	}
	out := map[string]string{}
	for _, p := range state.Passkeys {
		out[p.ID] = p.Wrap
	}
	return out
}

// Codex Important 1 (AR): a reload that finds the PRF-only marker completes
// the transition and reports success only after the machine files are gone.
func TestReloadCompletesMarkedPRFTransitionBeforeSuccess(t *testing.T) {
	f := newFixture(t)
	key := f.key()
	prf := bytes.Repeat([]byte{0x21}, 32)
	f.approve(key, map[string]any{"arm": "1h"}, prf)
	sealed := filepath.Join(f.dir, "state", "sealed")
	previous, err := os.ReadFile(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	data := append([]byte("require_prf = true\n"), previous...)
	putFile(t, f.cfg, string(data), 0600)
	hash := fmt.Sprintf("%x", sha256.Sum256(data))
	reload := AdminRequest{Op: "reload", Args: []string{"opgate", hash}}
	// The marker rename landed; removing the machine files did not.
	putFile(t, filepath.Join(sealed, "require-prf"), "", 0600)
	machineKey := filepath.Join(sealed, "machine.key")
	if err := os.Remove(machineKey); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(machineKey, 0700); err != nil {
		t.Fatal(err)
	}
	if r := f.adminRPC(0, reload); r.Code == 0 || strings.TrimSpace(r.Out) == hash {
		t.Fatalf("reload confirmed a transition whose machine key survives: %+v", r)
	}
	if err := os.Remove(machineKey); err != nil {
		t.Fatal(err)
	}
	if r := f.adminRPC(0, reload); r.Code != 0 || strings.TrimSpace(r.Out) != hash {
		t.Fatalf("resumed transition not confirmed: %+v", r)
	}
	for _, p := range []string{machineKey, filepath.Join(sealed, "wraps", "machine.bin")} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s survived a confirmed transition: %v", p, err)
		}
	}
}

// T17 review Important 2 (AQ): enrolment never fails after the token is
// durably saved; a still-missing sensitive token is reported as pending.
func TestTokenEnrollmentSucceedsWhileSensitiveTokenIsMissing(t *testing.T) {
	f := newFixture(t)
	f.addSensitive()
	key := f.key()
	if err := os.Remove(filepath.Join(f.dir, "state", "sealed", "values", "sensitive.bin")); err != nil {
		t.Fatal(err)
	}
	enroll := func(set string) AdminResponse {
		req := f.adminRPC(0, AdminRequest{Op: "request", Payload: approve.Payload{Action: "admin", Admin: "enroll-token example " + set}})
		parts := strings.Fields(req.Out)
		if req.Code != 0 || len(parts) != 2 {
			t.Fatalf("request: %+v", req)
		}
		f.approve(key, map[string]any{"approve": parts[:1]}, nil)
		return f.adminRPC(0, AdminRequest{Op: "enroll-token", Args: []string{"example", set}, RequestID: parts[0], Token: parts[1], Input: []byte(set + "-token")})
	}
	const pending = "pending: token for set example/sensitive not enrolled"
	if r := enroll("project"); r.Code != 0 || !strings.Contains(r.Out, pending) {
		t.Fatalf("project enrolment before the sensitive token: %+v", r)
	}
	if r := f.adminRPC(0, AdminRequest{Op: "status"}); r.Code != 0 || !strings.Contains(r.Out, pending) {
		t.Fatalf("status does not report the missing token: %+v", r)
	}
	f.stop()
	f.start()
	if r := enroll("sensitive"); r.Code != 0 || strings.Contains(r.Out, "pending") {
		t.Fatalf("sensitive enrolment: %+v", r)
	}
	if r := f.adminRPC(0, AdminRequest{Op: "status"}); r.Code != 0 || strings.Contains(r.Out, "pending") {
		t.Fatalf("status after both tokens: %+v", r)
	}
}

// Fable Minor 4: a wrap published by an earlier failed attempt is audited
// when its fingerprint first becomes durable.
func TestPRFWrapAddAuditedWhenFirstProvenDurable(t *testing.T) {
	f := newFixture(t)
	key := f.key()
	prf := bytes.Repeat([]byte{0x21}, 32)
	f.b.mu.Lock()
	if err := f.b.seal.Unlock(nil, ""); err != nil {
		t.Fatal(err)
	}
	// The rename was visible but its directory sync failed, so no proof
	// was recorded.
	if err := f.b.seal.AddPRFWrap(key.pk.ID, prf); err != nil {
		t.Fatal(err)
	}
	f.b.seal.Lock()
	f.b.mu.Unlock()
	f.approve(key, map[string]any{"arm": "1h"}, prf)
	assertAudit(t, f, func(e audit.Event) bool { return e.Type == "prf-wrap-add" && e.Passkey == key.pk.ID })
}

// Fable Minor 2 (AP): an absent ref is answered from a short negative cache
// at intake and in the display worker.
func TestAbsentRefIsCachedForIntakeAndDisplay(t *testing.T) {
	f := newFixture(t)
	putFile(t, f.manifest, fmt.Sprintf(`{"secrets":[%q]}`, absentRef), 0600)
	log := f.scriptOp()
	f.arm()
	for range 3 {
		wantWord(t, <-f.request(absentRef, 0), "not_found")
	}
	if label := f.b.lookupDisplay(store.Approval{Project: "example", Ref: absentRef, Account: "example"}); label != "" {
		t.Fatalf("absent ref has a label %q", label)
	}
	if n := lookups(t, log, absentItem); n != 1 {
		t.Fatalf("absent ref looked up %d times", n)
	}
}
