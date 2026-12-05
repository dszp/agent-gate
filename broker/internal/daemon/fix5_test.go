package daemon

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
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

const secondHost = "opgate2.example.ts.net"

func shortBudget(t *testing.T, budget, lookup time.Duration) {
	t.Helper()
	b, l := applyBudget, refLookupTimeout
	applyBudget, refLookupTimeout = budget, lookup
	t.Cleanup(func() { applyBudget, refLookupTimeout = b, l })
}

// slowApproval starts an approval of testRef and slowRef with an arm while
// the broker is sealed, and returns once the slow lookup is running.
func (f *fixture) slowApproval(key softwareKey) <-chan *httptest.ResponseRecorder {
	f.t.Helper()
	putFile(f.t, f.manifest, fmt.Sprintf(`{"secrets":[%q,%q]}`, testRef, slowRef), 0600)
	f.scriptOp()
	ids := f.pendingIDs(testRef, slowRef)
	begin := f.page("/api/begin", map[string]any{"approve": ids, "arm": "1h"})
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- f.finish(key, begin, nil) }()
	waitForFile(f.t, filepath.Join(f.dir, "slow"))
	return done
}

// assertWaits runs fn while an approval is in flight and checks that fn
// completes only after the approval returned (Ruling AS).
func assertWaits(t *testing.T, approval <-chan *httptest.ResponseRecorder, fn func()) *httptest.ResponseRecorder {
	t.Helper()
	finished := make(chan struct{})
	go func() { fn(); close(finished) }()
	select {
	case <-finished:
		t.Fatal("operation completed while an approval held the broker")
	case <-time.After(100 * time.Millisecond):
	}
	w := <-approval
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("operation never completed after the approval")
	}
	return w
}

// Ruling AS, Codex Important 5: lookups run under the broker mutex; Lock
// waits for the approval, then unloads the key.
func TestLockWaitsForApprovalThenUnloadsKey(t *testing.T) {
	shortBudget(t, 5*time.Second, 400*time.Millisecond)
	f := newFixture(t)
	approval := f.slowApproval(f.key())
	if f.b.mu.TryLock() {
		f.b.mu.Unlock()
		t.Fatal("broker mutex released during a 1Password lookup")
	}
	w := assertWaits(t, approval, func() {
		f.b.mu.Lock()
		defer f.b.mu.Unlock()
		if err := f.b.lock(grants.All(), nil); err != nil {
			t.Error(err)
		}
	})
	if w.Code != http.StatusConflict {
		t.Fatalf("slow approval: %d %s", w.Code, w.Body.String())
	}
	if f.b.seal.Unlocked() || f.b.grants.Armed() {
		t.Fatal("Lock returned with the key loaded or the arm active")
	}
}

// Codex Important 2: a token enrolment waits for an in-flight approval.
func TestTokenReplacementWaitsForApproval(t *testing.T) {
	shortBudget(t, 5*time.Second, 400*time.Millisecond)
	f := newFixture(t)
	key := f.key()
	req := f.adminRPC(0, AdminRequest{Op: "request", Payload: approve.Payload{Action: "admin", Admin: "enroll-token example project"}})
	parts := strings.Fields(req.Out)
	if len(parts) != 2 {
		t.Fatalf("request: %+v", req)
	}
	f.approve(key, map[string]any{"approve": parts[:1]}, nil)
	approval := f.slowApproval(key)
	assertWaits(t, approval, func() {
		r := f.adminRPC(0, AdminRequest{Op: "enroll-token", Args: []string{"example", "project"}, RequestID: parts[0], Token: parts[1], Input: []byte("project-token")})
		if r.Code != 0 {
			t.Errorf("enrolment: %+v", r)
		}
	})
}

// Codex Important 4 / Fable Minor 1: a reload waits for an in-flight approval.
func TestReloadWaitsForApproval(t *testing.T) {
	shortBudget(t, 5*time.Second, 400*time.Millisecond)
	f := newFixture(t)
	approval := f.slowApproval(f.key())
	assertWaits(t, approval, func() {
		if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
			t.Error(err)
		}
	})
}

func (f *fixture) finishOn(host string, key softwareKey, begin *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	f.t.Helper()
	var x struct{ Challenge string }
	if err := json.Unmarshal(begin.Body.Bytes(), &x); err != nil {
		f.t.Fatal(err)
	}
	cd, _ := json.Marshal(map[string]string{"type": "webauthn.get", "challenge": x.Challenge, "origin": "https://" + host})
	rp := sha256.Sum256([]byte(host))
	ad := append(rp[:], 5, 0, 0, 0, 0)
	h := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte(nil), ad...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, key.key, digest[:])
	if err != nil {
		f.t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	return f.pageOn(host, "/api/finish", map[string]string{"id": key.pk.ID, "clientDataJSON": enc(cd), "authenticatorData": enc(ad), "signature": enc(sig)})
}

func (f *fixture) pageOn(host, path string, body any) *httptest.ResponseRecorder {
	data, _ := json.Marshal(body)
	r := httptest.NewRequest(http.MethodPost, "https://"+host+path, bytes.NewReader(data))
	r.RemoteAddr = "100.64.0.9:41000"
	r.Header.Set("Origin", "https://"+host)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("User-Agent", "iPhone")
	w := httptest.NewRecorder()
	f.b.page.ServeHTTP(w, r)
	return w
}

// Codex Important 3: a revoke from a second origin waits for an in-flight
// approval, and commit re-checks the asserting credential.
func TestSecondOriginRevokeWaitsAndCommitRechecksCredential(t *testing.T) {
	shortBudget(t, 5*time.Second, 400*time.Millisecond)
	f := newFixture(t)
	cfg, err := os.ReadFile(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	putFile(t, f.cfg, string(cfg)+"[[origin]]\norigin = \"https://"+secondHost+"\"\nrp_id = \""+secondHost+"\"\n", 0600)
	if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	a, b := f.key(), f.key()
	approval := f.slowApproval(a)
	begin := f.pageOn(secondHost, "/api/begin", map[string]any{"removePasskey": a.pk.ID})
	if begin.Code != http.StatusOK {
		t.Fatalf("begin on second origin: %d %s", begin.Code, begin.Body.String())
	}
	assertWaits(t, approval, func() {
		if w := f.finishOn(secondHost, b, begin); w.Code != http.StatusOK {
			t.Errorf("revoke: %d %s", w.Code, w.Body.String())
		}
	})
	if f.b.hasPasskey(a.pk.ID) {
		t.Fatal("revoke did not apply after the approval")
	}
	// A plan whose credential is gone, or whose key was replaced, cannot commit.
	f.b.mu.Lock()
	defer f.b.mu.Unlock()
	for _, pk := range []store.Passkey{a.pk, {ID: b.pk.ID, PublicKeySPKI: []byte("replaced")}} {
		if err := f.b.commitApply(&applyPlan{pk: pk, outcomes: map[string]refOutcome{}}); err == nil || !strings.Contains(err.Error(), "passkey was removed") {
			t.Fatalf("commit with credential %s: %v", pk.ID, err)
		}
	}
}

// Codex Important 4 / Fable Minor 2: the budget runs from the request's
// arrival, so a finish that waited behind another is refused with nothing
// changed instead of committing after its write deadline.
func TestBudgetIsAnchoredToRequestStart(t *testing.T) {
	shortBudget(t, 600*time.Millisecond, 2*time.Second)
	f := newFixture(t)
	key := f.key()
	// A lookup that would outlast the budget is cut off and refused.
	slow := <-f.slowApproval(key)
	// A finish that waited behind another decision gets only what remains
	// of its own budget.
	begin := f.page("/api/begin", map[string]any{"arm": "1h"})
	f.b.decisionMu.Lock()
	waited := make(chan *httptest.ResponseRecorder, 1)
	go func() { waited <- f.finish(key, begin, nil) }()
	time.Sleep(700 * time.Millisecond)
	f.b.decisionMu.Unlock()
	for _, w := range []*httptest.ResponseRecorder{slow, <-waited} {
		// Final review I2: the refusal names what an earlier step saved
		// rather than claiming nothing changed.
		if body := w.Body.String(); w.Code == http.StatusOK || !strings.Contains(body, "took too long;") ||
			(!strings.Contains(body, "nothing was changed") && !strings.Contains(body, "no approval, unlock or grant was recorded, but these were saved: PRF results for this passkey")) {
			t.Fatalf("over-budget approval: %d %s", w.Code, w.Body.String())
		}
	}
	if f.b.grants.Armed() || f.b.seal.Unlocked() || f.b.store.IsApprovedAccount("/example", testRef, "example") {
		t.Fatal("an over-budget approval changed state")
	}
}

// Codex Important 4: an approve-only selection verifies with persisted
// routes; an unrelated vault listing failure does not refuse it.
func TestApproveOnlyIgnoresUnrelatedDiscoveryFailure(t *testing.T) {
	f := newFixture(t)
	key := f.key()
	f.scriptOp()
	script, err := os.ReadFile(f.b.cfg.OpBin)
	if err != nil {
		t.Fatal(err)
	}
	putFile(t, f.b.cfg.OpBin, strings.Replace(string(script), "vault:sensitive-token) printf", "vault:sensitive-token) exit 1; printf", 1), 0700)
	ids := f.pendingIDs(testRef)
	f.approve(key, map[string]any{"approve": ids}, nil)
	if !f.b.store.IsApprovedAccount("/example", testRef, "example") {
		t.Fatal("valid row not approved")
	}
}

// Fable Important 1: a ref that exists but is not the canonical identity is
// reported as such and never negative-cached.
func TestNonCanonicalRefIsNotReportedMissingOrCached(t *testing.T) {
	f := newFixture(t)
	key := f.key()
	section := strings.Repeat("s", 26)
	script, err := os.ReadFile(f.b.cfg.OpBin)
	if err != nil {
		t.Fatal(err)
	}
	putFile(t, f.b.cfg.OpBin, strings.Replace(string(script), `"label":"Password"`, `"label":"Password","section":{"id":"`+section+`","label":"Main"}`, 1), 0700)
	ids := f.pendingIDs(testRef)
	w := f.finish(key, f.page("/api/begin", map[string]any{"approve": ids, "arm": "1h"}), nil)
	var r struct {
		Failed       []string `json:"failedRequestIds"`
		NonCanonical []string `json:"noncanonicalRequestIds"`
	}
	if w.Code != http.StatusConflict || json.Unmarshal(w.Body.Bytes(), &r) != nil || len(r.Failed) != 0 || !slices.Equal(r.NonCanonical, ids) {
		t.Fatalf("finish: %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "not in canonical form") || strings.Contains(w.Body.String(), "no such item") {
		t.Fatalf("misleading message: %s", w.Body.String())
	}
	res := <-f.request(testRef, 0)
	if res.Word == "not_found" {
		t.Fatalf("unlocked retry refused from the cache: %+v", res)
	}
}

func editPasskeys(t *testing.T, f *fixture, edit func([]map[string]any)) {
	t.Helper()
	path := filepath.Join(f.dir, "state", "state", "passkeys.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var pks []map[string]any
	if err := json.Unmarshal(data, &pks); err != nil {
		t.Fatal(err)
	}
	edit(pks)
	data, _ = json.Marshal(pks)
	putFile(t, path, string(data), 0600)
}

// Codex Important 1, Fable Minor 4, T17 Important 1 (Ruling AT): platform
// flags are bound to the wrap fingerprint they were proven against.
func TestPlatformFlagsAreBoundToTheProvenWrap(t *testing.T) {
	f := newFixture(t)
	key := f.key()
	prf := bytes.Repeat([]byte{0x41}, 32)
	f.approve(key, map[string]any{"arm": "1h"}, prf) // iOS unwrap, durable
	f.stop()
	// A pre-AO release wrote an output-only macOS success and no PRFWrap.
	editPasskeys(t, f, func(pks []map[string]any) {
		pks[0]["PRF"] = map[string]bool{"ios": true, "macos": true}
		delete(pks[0], "PRFWrap")
	})
	f.start()
	if ev := f.b.prfEvidence(); ev.IOS || ev.MacOS {
		t.Fatalf("legacy flags counted: %+v", ev)
	}
	if got := wrapStates(t, f); got[key.pk.ID] != "proven" {
		t.Fatalf("durable wrap not shown proven: %v", got)
	}
	f.approve(key, map[string]any{"arm": "1h"}, prf)
	if ev := f.b.prfEvidence(); !ev.IOS || ev.MacOS {
		t.Fatalf("fresh iOS unwrap: %+v", ev)
	}
	// A new wrap file (a sealed/ reset) is never proven by the old record.
	f.b.mu.Lock()
	if err := f.b.seal.AddPRFWrap(key.pk.ID, prf); err != nil {
		t.Fatal(err)
	}
	f.b.mu.Unlock()
	if got := wrapStates(t, f); got[key.pk.ID] != "not yet" || f.b.prfEvidence().IOS {
		t.Fatalf("replaced wrap still proven: %v", got)
	}
	before := countAudit(t, f, "prf-wrap-add", key.pk.ID)
	f.approve(key, map[string]any{"arm": "1h"}, prf)
	if got := wrapStates(t, f); got[key.pk.ID] != "proven" || countAudit(t, f, "prf-wrap-add", key.pk.ID) != before+1 {
		t.Fatalf("re-proof of a replaced wrap: %v, audit %d→%d", got, before, countAudit(t, f, "prf-wrap-add", key.pk.ID))
	}
}

func countAudit(t *testing.T, f *fixture, typ, passkey string) int {
	t.Helper()
	events, err := f.b.audit.Tail(200)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range events {
		if e.Type == typ && e.Passkey == passkey {
			n++
		}
	}
	return n
}

// Fable Minor 3: with require_prf configured before every passkey is ready,
// startup proceeds, a PRF unlock stands, and a new passkey can gain its wrap.
func TestConfiguredRequirePRFWaitsForEveryPasskey(t *testing.T) {
	f := newFixture(t)
	a := f.key()
	prfA, prfB := bytes.Repeat([]byte{0x41}, 32), bytes.Repeat([]byte{0x42}, 32)
	f.b.mu.Lock()
	for _, platform := range []string{"ios", "macos"} {
		if err := f.b.unlockNow(a.pk, prfA, platform); err != nil {
			t.Fatal(err)
		}
	}
	f.b.mu.Unlock()
	b := f.key()
	cfg, err := os.ReadFile(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	putFile(t, f.cfg, "require_prf = true\n"+string(cfg), 0600)
	f.stop()
	f.start()
	marker := filepath.Join(f.dir, "state", "sealed", "require-prf")
	f.approve(a, map[string]any{"arm": "1h"}, prfA)
	if _, err := os.Stat(marker); err == nil || !f.b.grants.Armed() {
		t.Fatal("unlock failed, or the switch ran with a wrapless passkey")
	}
	assertAudit(t, f, func(e audit.Event) bool { return e.Type == "require-prf" && e.Result == "deferred" })
	f.approve(b, map[string]any{"arm": "1h"}, prfB)
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("switch did not run once every passkey was proven: %v", err)
	}
	assertAudit(t, f, func(e audit.Event) bool {
		return e.Type == "require-prf" && e.Result == "ok" && e.Detail == "switched to PRF-only on approval"
	})
}

// Codex Minor 2: status reports a missing enrolled token even when the
// persisted inventory still routes its vault.
func TestStatusReportsMissingTokenDespiteStaleInventory(t *testing.T) {
	f := newFixture(t)
	f.addSensitive()
	if err := os.Remove(filepath.Join(f.dir, "state", "sealed", "values", "sensitive.bin")); err != nil {
		t.Fatal(err)
	}
	if r := f.adminRPC(0, AdminRequest{Op: "status"}); r.Code != 0 || !strings.Contains(r.Out, "pending: token for set example/sensitive not enrolled") {
		t.Fatalf("status: %+v", r)
	}
}
