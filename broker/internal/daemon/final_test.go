package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/approve"
	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/grants"
	"github.com/dszp/agent-gate/broker/internal/manifest"
	"github.com/dszp/agent-gate/broker/internal/opcli"
	"github.com/dszp/agent-gate/broker/internal/peer"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/sshagent"
	"github.com/dszp/agent-gate/broker/internal/store"
	"github.com/dszp/agent-gate/broker/internal/web"
)

// Final review I5: refused requests are rate-limited per UID and the
// suppressed count is recorded, so a refusal flood cannot rotate the log.
func TestRefusalFloodIsRateLimitedPerUID(t *testing.T) {
	f := newFixture(t)
	for range refusalsPerMinute + 50 {
		f.b.mu.Lock()
		f.b.logLimited(audit.Event{Type: "refused", Result: "refused", Caller: &audit.Caller{UID: 4242}})
		f.b.mu.Unlock()
	}
	f.b.mu.Lock()
	f.b.logLimited(audit.Event{Type: "refused", Result: "refused", Caller: &audit.Caller{UID: 4343}})
	// Open the next window for 4242 to flush its count.
	f.b.refusals[4242].start = f.b.refusals[4242].start.Add(-61e9)
	f.b.logLimited(audit.Event{Type: "refused", Result: "refused", Caller: &audit.Caller{UID: 4242}})
	f.b.mu.Unlock()
	events, err := f.b.audit.Tail(1000)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[int]int{}
	summary := ""
	for _, e := range events {
		if e.Type == "refused" && e.Caller != nil {
			counts[e.Caller.UID]++
		}
		if e.Type == "refused-summary" {
			summary = e.Detail
		}
	}
	if counts[4242] != refusalsPerMinute+1 || counts[4343] != 1 || !strings.HasPrefix(summary, "50 similar events suppressed") {
		t.Fatalf("counts %v, summary %q", counts, summary)
	}
}

// eventsOf returns the decision and serve events of typ, oldest first.
func eventsOf(t *testing.T, f *fixture, typ string) []audit.Event {
	t.Helper()
	events, err := f.b.audit.ActivitySince(time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	var out []audit.Event
	for _, e := range events {
		if e.Type == typ {
			out = append(out, e)
		}
	}
	return out
}

// Final review I6: approve, unlock, revoke and install events say what was
// decided.
func TestDecisionEventsSayWhatWasDecided(t *testing.T) {
	f := newFixture(t)
	r := <-f.request(testRef, 0)
	wantWord(t, r, "not_approved")
	key := f.key()
	f.approve(key, map[string]any{"approve": []string{r.RequestID}, "arm": "2h"}, nil)
	approved := eventsOf(t, f, "approve")
	if len(approved) != 1 || approved[0].Project != "/example" || approved[0].Ref != testRef || approved[0].Account != "example" || approved[0].Passkey != key.pk.ID {
		t.Fatalf("approve events %+v", approved)
	}
	unlocks := eventsOf(t, f, "unlock")
	if len(unlocks) != 1 || unlocks[0].Tier != "arm" || unlocks[0].Duration != 2*time.Hour {
		t.Fatalf("unlock events %+v", unlocks)
	}
	a := f.b.store.Approvals()[0]
	h := sha256.Sum256([]byte(a.Project + "\x00" + a.Ref + "\x00" + a.Account))
	f.approve(key, map[string]any{"revoke": []string{base64.RawURLEncoding.EncodeToString(h[:12])}}, nil)
	revoked := eventsOf(t, f, "revoke")
	if len(revoked) != 1 || revoked[0].Ref != testRef || revoked[0].Project != "/example" || revoked[0].Account != "example" {
		t.Fatalf("revoke events %+v", revoked)
	}

	commit, sum := strings.Repeat("a", 40), strings.Repeat("b", 64)
	resp := f.adminRPC(0, AdminRequest{Op: "request", Payload: approve.Payload{Action: "install", Install: &approve.Install{Commit: commit, SHA256: sum, Subject: "s", DiffStat: "d"}}})
	args := strings.Fields(resp.Out)
	f.approve(key, map[string]any{"approve": []string{args[0]}}, nil)
	if r := f.adminRPC(0, AdminRequest{Op: "consume", Args: args}); r.Code != 0 {
		t.Fatalf("consume %#v", r)
	}
	for _, typ := range []string{"approve", "admin-consume"} {
		evs := eventsOf(t, f, typ)
		last := evs[len(evs)-1]
		if !strings.Contains(last.Detail, commit) || !strings.Contains(last.Detail, sum) {
			t.Fatalf("%s event lacks commit and SHA-256: %+v", typ, last)
		}
	}
	// A queued request is in audit.jsonl only: anyone with the deploy key can
	// queue one, so it is not a decision.
	if evs := eventsOf(t, f, "admin-request"); len(evs) != 0 {
		t.Fatalf("admin-request reached the decisions: %+v", evs)
	}
	reqs := eventsOfAll(t, f, "admin-request")
	if len(reqs) == 0 || !strings.Contains(reqs[len(reqs)-1].Detail, commit) || !strings.Contains(reqs[len(reqs)-1].Detail, sum) {
		t.Fatalf("admin-request in audit.jsonl lacks commit and SHA-256: %+v", reqs)
	}
}

// Final review I9: the admin sheet shows a config diff as labelled,
// multi-line text with hidden characters marked, not one JSON string.
func TestAdminSheetShowsDiffAsLines(t *testing.T) {
	f := newFixture(t)
	f.key()
	sum := strings.Repeat("c", 64)
	diff := "--- a\n+++ b\n-op_bin = \"/usr/bin/op\"\n+op_bin = \"/tmp/op\"‮\x1b[2K\n\tindented"
	resp := f.adminRPC(0, AdminRequest{Op: "request", Payload: approve.Payload{Action: "config", Config: &approve.ConfigChange{File: "opgate", Diff: diff, NewSHA256: sum}}})
	args := strings.Fields(resp.Out)
	begin := f.page("/api/begin", map[string]any{"approve": []string{args[0]}})
	var got struct {
		Summary []struct {
			Admin struct{ File, SHA256, Diff string }
		}
	}
	if err := json.Unmarshal(begin.Body.Bytes(), &got); err != nil || len(got.Summary) != 1 {
		t.Fatalf("begin: %d %s", begin.Code, begin.Body.String())
	}
	a := got.Summary[0].Admin
	want := "--- a\n+++ b\n-op_bin = \"/usr/bin/op\"\n+op_bin = \"/tmp/op\"⟦U+202E⟧⟦U+001B⟧[2K\n\tindented"
	if a.File != "opgate" || a.SHA256 != sum || a.Diff != want {
		t.Fatalf("admin view %+v", a)
	}
}

// Final review I1: the daemon stores an approved passkey only while the
// signer is registered with the same public key, and revoke and admin
// actions check the key as well as the ID.
func TestSignerRecheckedByIDAndKey(t *testing.T) {
	f := newFixture(t)
	signer := f.key()
	impostor := signer.pk
	impostor.PublicKeySPKI = f.key().pk.PublicKeySPKI
	added := store.Passkey{ID: "new-passkey", PublicKeySPKI: impostor.PublicKeySPKI, Alg: approve.AlgES256}
	if err := f.b.addPasskey(impostor, added); err == nil {
		t.Fatal("stored a passkey approved by a key that is not registered under that ID")
	}
	f.b.mu.Lock()
	_, err := f.b.prepareApply(context.Background(), approve.Payload{Action: "revoke"}, impostor, nil, "ios")
	f.b.mu.Unlock()
	if err == nil {
		t.Fatal("revoke accepted a signer whose public key does not match")
	}
	if err := f.b.addPasskey(signer.pk, added); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) send(req rpc.Req) rpc.Resp {
	f.t.Helper()
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: f.sock, Net: "unix"})
	if err != nil {
		f.t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(8 * time.Second))
	mf, err := os.Open(f.manifest)
	if err != nil {
		f.t.Fatal(err)
	}
	defer mf.Close()
	if err = peer.SendFD(c, mf); err != nil {
		f.t.Fatal(err)
	}
	if req.ProjectLabel == "" {
		req.ProjectLabel, req.Reason = "/example", "example reason"
	}
	if err = json.NewEncoder(c).Encode(req); err != nil {
		f.t.Fatal(err)
	}
	var resp rpc.Resp
	if err := json.NewDecoder(c).Decode(&resp); err != nil {
		f.t.Fatal(err)
	}
	return resp
}

// Final review I8: a multi-ref run makes one op call per item to resolve
// and one to read, not two per ref.
func TestRunGroupsOpCallsPerItem(t *testing.T) {
	f := newFixture(t)
	userRef := "op://" + testVault + "/" + testItem + "/username"
	putFile(t, f.manifest, fmt.Sprintf(`{"secrets":[%q,%q]}`, testRef, userRef), 0600)
	log := f.scriptOp()
	ids := f.pendingIDs(testRef, userRef)
	f.approve(f.key(), map[string]any{"approve": ids, "arm": "1h"}, nil)
	// Let the display worker finish its own lookups first.
	for until := time.Now().Add(3 * time.Second); len(f.b.store.DisplayNames()) < 2 && time.Now().Before(until); {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	_ = os.Remove(log + ".args")
	if err := os.Remove(log); err != nil {
		t.Fatal(err)
	}
	r := f.send(rpc.Req{Op: "run", Env: map[string]string{"A": testRef, "B": userRef}})
	if !r.OK || r.Values["A"] != "example-value" || r.Values["B"] != "example-user" {
		t.Fatalf("run: %+v", r)
	}
	if n := lookups(t, log, testItem); n != 2 {
		args, _ := os.ReadFile(log + ".args")
		t.Fatalf("%d op item get calls for two refs of one item, want 2:\n%s", n, args)
	}
}

// Final review m2: a token replacement drops cached misses, and a lookup
// that started before it cannot insert one afterwards.
func TestMissCacheFollowsRouteGeneration(t *testing.T) {
	f := newFixture(t)
	f.b.mu.Lock()
	defer f.b.mu.Unlock()
	gen := f.b.routeGen
	f.b.rememberMissing("example", testRef, gen, nil)
	if !f.b.isMissing("example", testRef) {
		t.Fatal("miss not cached")
	}
	f.b.routesChanged()
	if f.b.isMissing("example", testRef) {
		t.Fatal("miss survived a route change")
	}
	f.b.rememberMissing("example", testRef, gen, nil)
	if f.b.isMissing("example", testRef) {
		t.Fatal("a lookup from before the change cached a miss")
	}
}

// discoveryOp makes the sensitive token's vault listing fail (or hang for
// delay seconds first) and logs every listing.
func (f *fixture) discoveryOp(failSensitive bool, delay string) string {
	f.t.Helper()
	log := filepath.Join(f.dir, "vault.log")
	fail := ""
	if failSensitive {
		fail = `echo "service account token revoked" >&2; exit 1;`
	}
	putFile(f.t, f.b.cfg.OpBin, `#!/bin/sh
case "$1:$OP_SERVICE_ACCOUNT_TOKEN" in
vault:project-token) echo vault >>`+log+`; sleep `+delay+`; printf '[{"id":"`+testVault+`","name":"Example project"}]';;
vault:sensitive-token) echo vault >>`+log+`; sleep `+delay+`; `+fail+` printf '[{"id":"`+testSensitive+`","name":"Example sensitive"}]';;
item:*) printf '{"id":"%s","vault":{"id":"%s"},"title":"Example item","fields":[{"id":"password","label":"Password","value":"example-value"}]}' "$3" "${4#--vault=}";;
*) exit 1;;
esac
`, 0700)
	return log
}

// Final review I7: one token's failed vault listing keeps its previous
// inventory, is reported as pending, and does not block the unlock.
func TestUnlockSurvivesOneTokensDiscoveryFailure(t *testing.T) {
	f := newFixture(t)
	f.discoveryOp(true, "0")
	f.approve(f.key(), map[string]any{"arm": "1h"}, nil)
	f.b.mu.Lock()
	defer f.b.mu.Unlock()
	if !f.b.grants.Armed() {
		t.Fatal("unlock refused")
	}
	if !f.b.names.SensitiveVaults[testSensitive] || f.b.names.Accounts[testSensitive].Set != "sensitive" {
		t.Fatalf("previous sensitive inventory dropped: %+v", f.b.names)
	}
	if p := strings.Join(f.b.pendingSetup(), "\n"); !strings.Contains(p, "vault discovery failed for example/sensitive") {
		t.Fatalf("pending setup: %q", p)
	}
	if evs := eventsOf(t, f, "vault-discovery"); len(evs) != 0 {
		t.Fatal("a failed discovery is not a decision event")
	}
}

// Final review I7: an unlock of a locally sealed SSH group only lists no
// vaults, and token listings run concurrently.
func TestDiscoveryScopeAndConcurrency(t *testing.T) {
	f := newFixture(t)
	putFile(t, f.items, `[item.local]
kind = "ssh-group"
mode = "budget"
uses = 2
default = "1h"
max = "1h"
storage = "sealed"
`, 0600)
	f.b.runDir = f.dir
	if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	defer f.b.closeSSH()
	log := f.discoveryOp(false, "0.4")
	f.approve(f.key(), map[string]any{"items": map[string]string{"local": "1h"}}, nil)
	if _, err := os.Stat(log); err == nil {
		t.Fatal("an SSH-only unlock listed vaults")
	}
	start := time.Now()
	f.approve(f.key(), map[string]any{"arm": "1h"}, nil)
	if took := time.Since(start); took > 750*time.Millisecond {
		t.Fatalf("two 0.4 s listings took %v; they ran in sequence", took)
	}
	if data, _ := os.ReadFile(log); strings.Count(string(data), "vault") != 2 {
		t.Fatalf("listings: %q", data)
	}
}

// unlockNow is unlockVerified followed by the transition commitApply would
// run, for tests that drive the unlock directly.
func (b *broker) unlockNow(pk store.Passkey, prf []byte, platform string) error {
	transition, err := b.unlockVerified(pk, prf, platform)
	if err != nil || !transition {
		return err
	}
	return b.seal.RequirePRF(b.prfEvidence())
}

// Final review I2: the switch to PRF-only runs only after the final budget
// check. An over-budget approval leaves machine recovery in place and names
// what it saved.
func TestTimedOutApprovalDoesNotSwitchToPRFOnly(t *testing.T) {
	shortBudget(t, 600*time.Millisecond, 2*time.Second)
	f := newFixture(t)
	a := f.key()
	prfA := bytes.Repeat([]byte{0x41}, 32)
	f.b.mu.Lock()
	for _, platform := range []string{"ios", "macos"} {
		if err := f.b.unlockNow(a.pk, prfA, platform); err != nil {
			t.Fatal(err)
		}
	}
	f.b.seal.Lock()
	f.b.cfg.RequirePRF = true
	f.b.mu.Unlock()
	putFile(t, f.manifest, fmt.Sprintf(`{"secrets":[%q,%q]}`, testRef, slowRef), 0600)
	f.scriptOp()
	ids := f.pendingIDs(testRef, slowRef)
	begin := f.page("/api/begin", map[string]any{"approve": ids, "arm": "1h"})
	w := f.finish(a, begin, prfA)
	if w.Code == http.StatusOK || !strings.Contains(w.Body.String(), "took too long;") {
		t.Fatalf("over-budget approval: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "nothing was changed") && !strings.Contains(w.Body.String(), "inventory") {
		// The arm refreshed the inventory before the slow lookup.
		t.Fatalf("refusal hides the refreshed inventory: %s", w.Body.String())
	}
	sealed := filepath.Join(f.dir, "state", "sealed")
	for _, path := range []string{"machine.key", filepath.Join("wraps", "machine.bin")} {
		if _, err := os.Stat(filepath.Join(sealed, path)); err != nil {
			t.Fatalf("%s gone after a refused approval: %v", path, err)
		}
	}
	if f.b.seal.RequirePRFEnabled() || f.b.grants.Armed() {
		t.Fatal("a refused approval switched to PRF-only or armed")
	}
}

// reclassifyOp fails the sensitive token's listing while the project token
// also lists the sensitive vault, the case where a listing failure could
// otherwise reclassify a sensitive vault.
func (f *fixture) reclassifyOp() {
	f.t.Helper()
	putFile(f.t, f.b.cfg.OpBin, `#!/bin/sh
case "$1:$OP_SERVICE_ACCOUNT_TOKEN" in
vault:project-token) printf '[{"id":"`+testVault+`","name":"Example project"},{"id":"`+testSensitive+`","name":"Example sensitive"}]';;
vault:sensitive-token) echo "service account token revoked" >&2; exit 1;;
item:*) printf '{"id":"%s","vault":{"id":"%s"},"title":"Example item","fields":[{"id":"password","label":"Password","value":"example-value"}]}' "$3" "${4#--vault=}";;
*) exit 1;;
esac
`, 0700)
}

// Security review of I7: when the sensitive token's listing fails after an
// earlier successful discovery, its vaults stay sensitive even with no
// saved routes, and are not served under the daily arm or open access.
func TestFailedSensitiveListingKeepsVaultsSensitive(t *testing.T) {
	f := newFixture(t)
	f.reclassifyOp()
	f.b.mu.Lock()
	f.b.writeRoutes, f.b.names.Routes = nil, nil
	f.b.mu.Unlock()
	f.approve(f.key(), map[string]any{"arm": "1h", "open": map[string]any{"duration": "1h", "sets": []string{"project"}}}, nil)
	f.b.mu.Lock()
	sensitive, route := f.b.names.SensitiveVaults[testSensitive], f.b.names.Accounts[testSensitive]
	f.b.mu.Unlock()
	if !sensitive {
		t.Fatalf("a failed listing made the sensitive vault non-sensitive (route %+v)", route)
	}
	if r := <-f.request(onceRef, 0); r.OK || r.Word == "" {
		t.Fatalf("sensitive vault served under the arm: %+v", r)
	}
	r := f.send(rpc.Req{Op: "item.get", Args: []string{testItem, "--vault=" + testSensitive}})
	if r.OK || r.Detail != "sensitive vault" {
		t.Fatalf("sensitive vault served under open access: %+v", r)
	}
}

// Security review of I7: with no earlier inventory, a failed sensitive
// listing leaves its account's vaults unclassified: arm and open access
// are refused and status says why.
func TestUnknownSensitiveInventoryRefusesArm(t *testing.T) {
	f := newFixture(t)
	f.reclassifyOp()
	f.b.mu.Lock()
	f.b.names, f.b.writeRoutes = store.NameCache{}, nil
	f.b.mu.Unlock()
	w := f.page("/api/begin", map[string]any{"arm": "1h"})
	if w = f.finish(f.key(), w, nil); w.Code == http.StatusOK || !strings.Contains(w.Body.String(), "cannot classify the sensitive vaults of account example") {
		t.Fatalf("arm with unknown sensitive inventory: %d %s", w.Code, w.Body.String())
	}
	f.b.mu.Lock()
	defer f.b.mu.Unlock()
	if !strings.Contains(w.Body.String(), "To re-enrol the sensitive token, run opgate-admin enroll-token") {
		t.Fatalf("refusal lacks the re-enrol guidance: %s", w.Body.String())
	}
	if f.b.grants.Armed() || !f.b.sensitiveUnknown("example") {
		t.Fatal("armed, or the unknown inventory was not recorded")
	}
	if p := strings.Join(f.b.pendingSetup(), "\n"); !strings.Contains(p, "sensitive vaults of account example are unknown") {
		t.Fatalf("pending setup: %q", p)
	}
	d := f.b.decide("", rpc.Req{Op: "read"}, nil, refRequest{ref: mustRef(t, testRef), target: mustRef(t, testRef), account: "example", route: opcli.TokenKey{Account: "example", Set: "project"}, tokenName: "project"}, false)
	if d.Allow || d.Word != "locked" {
		t.Fatalf("decision for a vault of an unclassified account: %+v", d)
	}
}

func mustRef(t *testing.T, s string) manifest.Ref {
	t.Helper()
	r, err := manifest.ParseRef(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// Final review I3: a page request that waits behind a reload or another
// decision gives up at its admission deadline, counted from arrival,
// instead of committing after the HTTP write deadline.
func TestAdmissionWaitsAreDeadlineAware(t *testing.T) {
	f := newFixture(t)
	key := f.key()
	old := web.AdmissionMax
	web.AdmissionMax = 300 * time.Millisecond
	t.Cleanup(func() { web.AdmissionMax = old })
	serve := func(path string, body any) *httptest.ResponseRecorder {
		data, _ := json.Marshal(body)
		r := httptest.NewRequest(http.MethodPost, "https://"+testHost+path, bytes.NewReader(data))
		r.RemoteAddr = "100.64.0.9:41000"
		r.Header.Set("Origin", "https://"+testHost)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		f.b.servePage(w, r)
		return w
	}
	begin := f.page("/api/begin", map[string]any{"arm": "1h"})
	f.b.webMu.Lock() // a reload in progress
	start := time.Now()
	w := serve("/api/finish", json.RawMessage(f.finishBody(key, begin)))
	f.b.webMu.Unlock()
	if w.Code != http.StatusServiceUnavailable || time.Since(start) > 2*time.Second {
		t.Fatalf("finish behind a reload: %d after %v", w.Code, time.Since(start))
	}
	f.b.decisionMu.Lock() // another decision in progress
	w = serve("/api/finish", json.RawMessage(f.finishBody(key, begin)))
	f.b.decisionMu.Unlock()
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "nothing was changed") {
		t.Fatalf("finish behind a decision: %d %s", w.Code, w.Body.String())
	}
	if f.b.grants.Armed() {
		t.Fatal("a request that timed out in admission armed the broker")
	}
	// Once free, the same challenge still works: nothing consumed it.
	if w = serve("/api/finish", json.RawMessage(f.finishBody(key, begin))); w.Code != http.StatusOK {
		t.Fatalf("finish after the waits: %d %s", w.Code, w.Body.String())
	}
}

// Final review m12: in machine mode a PRF wrap that no longer opens falls
// back to the machine wrap instead of failing the unlock.
func TestMachineModeFallsBackWhenPRFWrapDoesNotOpen(t *testing.T) {
	f := newFixture(t)
	key := f.key()
	f.approve(key, map[string]any{"arm": "1h"}, bytes.Repeat([]byte{0x51}, 32))
	f.b.mu.Lock()
	f.b.lock(grants.All(), nil)
	f.b.mu.Unlock()
	f.approve(key, map[string]any{"arm": "1h"}, bytes.Repeat([]byte{0x52}, 32))
	if !f.b.grants.Armed() {
		t.Fatal("unlock with a non-opening PRF wrap failed in machine mode")
	}
	assertAudit(t, f, func(e audit.Event) bool { return e.Type == "prf-wrap-unwrap" && e.Result == "failed" })
}

// Final review m3: require_prf configured before any passkey is ready does
// not lock the owner out; unlocks use the machine wrap until the switch.
func TestDeferredRequirePRFStillUnlocksWithMachineWrap(t *testing.T) {
	f := newFixture(t)
	f.b.mu.Lock()
	f.b.cfg.RequirePRF = true
	f.b.mu.Unlock()
	f.approve(f.key(), map[string]any{"arm": "1h"}, nil)
	if !f.b.grants.Armed() || f.b.seal.RequirePRFEnabled() {
		t.Fatal("deferred require_prf blocked a machine-wrap unlock")
	}
}

// Final review m4: an item-level read is refused at intake instead of
// queuing a row that can never be served, and check skips item-level
// manifest entries.
func TestItemLevelRefsRefusedAtIntake(t *testing.T) {
	f := newFixture(t)
	itemRef := "op://" + testVault + "/" + testItem
	putFile(t, f.manifest, fmt.Sprintf(`{"secrets":[%q]}`, itemRef), 0600)
	if r := <-f.request(itemRef, 0); r.Word != "unsupported" || r.Detail != "reference must name a field" {
		t.Fatalf("item-level read: %+v", r)
	}
	if len(f.b.store.Pending()) != 0 {
		t.Fatal("an item-level ref was queued")
	}
	if r := f.send(rpc.Req{Op: "check"}); r.Word != "unsupported" {
		t.Fatalf("check of an item-only manifest: %+v", r)
	}
	putFile(t, f.manifest, fmt.Sprintf(`{"secrets":[%q,%q]}`, itemRef, testRef), 0600)
	if r := f.send(rpc.Req{Op: "check"}); r.Word != "not_approved" {
		t.Fatalf("check with an item-level entry beside a field: %+v", r)
	}
}

// Final review m7: a panic while b.mu is held ends the process instead of
// being recovered into a wedged daemon.
func TestPanicUnderBrokerMutexExits(t *testing.T) {
	f := newFixture(t)
	got := make(chan any, 1)
	old := exitOnPanic
	// The real exit never returns; block the same way (the goroutine leaks).
	exitOnPanic = func(v any) { got <- v; select {} }
	t.Cleanup(func() { exitOnPanic = old })
	items := f.b.items
	f.b.items = nil // vault-pass reads it with b.mu held
	go f.b.Handle(context.Background(), audit.Caller{UID: 1}, rpc.Req{Op: "vault-pass"}, nil)
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("panic under b.mu did not reach the exit")
	}
	if f.b.mu.TryLock() {
		t.Fatal("test premise: the panic should have left b.mu held")
	}
	f.b.items = items
	f.b.mu.Unlock()
}

// Final review m8: a pending row nobody waits on expires after pendingTTL,
// so an agent cannot hold the queue full indefinitely.
func TestStalePendingRowsExpire(t *testing.T) {
	f := newFixture(t)
	old := pendingTTL
	pendingTTL = 50 * time.Millisecond
	t.Cleanup(func() { pendingTTL = old })
	r := <-f.request(testRef, 0)
	wantWord(t, r, "not_approved")
	f.b.mu.Lock()
	if next := f.b.expireStalePending(); next.IsZero() || len(f.b.store.Pending()) != 1 {
		f.b.mu.Unlock()
		t.Fatal("a fresh row expired, or no expiry was scheduled")
	}
	f.b.mu.Unlock()
	time.Sleep(60 * time.Millisecond)
	f.b.mu.Lock()
	f.b.expireStalePending()
	n := len(f.b.store.Pending())
	f.b.mu.Unlock()
	if n != 0 {
		t.Fatal("a stale row nobody waits on was kept")
	}
}

// Final review m9: a per-use SSH approval row names the remote user and,
// with hostbound auth, the host key the signature would authenticate to.
func TestSSHReasonNamesUserAndHost(t *testing.T) {
	if got := sshReason(sshagent.SignRequest{User: "deploy"}); got != `SSH authentication as "deploy"` {
		t.Fatal(got)
	}
	if got := sshReason(sshagent.SignRequest{User: "root", HostKey: "SHA256:abc"}); got != `SSH authentication to host key SHA256:abc as "root"` {
		t.Fatal(got)
	}
}

// Final review m13: the op HOME exists, private, from startup.
func TestOpHomeCreatedAtStartup(t *testing.T) {
	f := newFixture(t)
	home, err := os.Stat(filepath.Join(f.b.stateDir, "ophome"))
	if err != nil || !home.IsDir() || home.Mode().Perm() != 0o700 {
		t.Fatalf("ophome: %v %v", home, err)
	}
}

// Final review m14: open-access identifiers refuse private links, which
// would name their own vault; field assignments may still hold URLs.
func TestOpenAccessRefusesLinkIdentifiers(t *testing.T) {
	for _, req := range []rpc.Req{
		{Op: "item.get", Args: []string{"https://start.1password.com/open/i?a=x&v=y&i=z", "--vault=" + testVault}},
		{Op: "item.edit", Args: []string{"op://other/item", "--vault=" + testVault, "--set=shared", "a=b"}},
	} {
		if _, err := parseOpen(req); err == nil {
			t.Fatalf("%s accepted a link: %v", req.Op, req.Args)
		}
	}
	if _, err := parseOpen(rpc.Req{Op: "item.edit", Args: []string{"item", "--vault=" + testVault, "--set=shared", "website=https://example.com"}}); err != nil {
		t.Fatalf("URL in a field assignment refused: %v", err)
	}
}

// Final review m15: locking one item discards only that item's one-time
// grants.
func TestLockItemKeepsOtherOnceGrants(t *testing.T) {
	f := newFixture(t)
	f.addSensitive()
	until := time.Now().Add(time.Minute)
	f.b.mu.Lock()
	defer f.b.mu.Unlock()
	f.b.onceKeys["mine"] = onceGrant{expiry: until, target: audit.Event{Ref: onceRef}}
	f.b.onceKeys["other"] = onceGrant{expiry: until, target: audit.Event{Ref: testRef}}
	f.b.onceKeys["ssh"] = onceGrant{expiry: until, target: audit.Event{Item: "ssh-sign deploy"}}
	if err := f.b.lock(grants.Item("example"), nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.b.onceKeys["mine"]; ok {
		t.Fatal("the locked item's one-time grant survived")
	}
	if _, ok := f.b.onceKeys["other"]; !ok {
		t.Fatal("another ref's one-time grant was discarded")
	}
	if _, ok := f.b.onceKeys["ssh"]; !ok {
		t.Fatal("an SSH group's one-time grant was discarded")
	}
}

// Re-review Important 1: a flood of client locks, most of them no-ops,
// cannot rotate the earlier unlock out of decisions.jsonl; a lock that ends
// a grant is a decision event naming its caller.
func TestLockFloodKeepsDecisions(t *testing.T) {
	f := newFixture(t)
	small, err := audit.Open(t.TempDir(), 2000, 1)
	if err != nil {
		t.Fatal(err)
	}
	f.b.mu.Lock()
	f.b.audit = small
	f.b.setWriteAudit(small.Write)
	f.b.mu.Unlock()
	f.approve(f.key(), map[string]any{"arm": "1h"}, nil)
	old := lookupUser
	lookupUser = func(uid string) (*user.User, error) { return &user.User{Uid: uid, Username: "example"}, nil }
	t.Cleanup(func() { lookupUser = old })
	caller := audit.Caller{UID: 4242}
	for range 500 {
		if r, _ := f.b.Handle(context.Background(), caller, rpc.Req{Op: "lock", Args: []string{"arm"}}, nil); !r.OK {
			t.Fatalf("lock: %+v", r)
		}
	}
	decisions, err := small.TailDecisions(10000)
	if err != nil {
		t.Fatal(err)
	}
	var unlocks, locks int
	for _, e := range decisions {
		switch e.Type {
		case "unlock":
			unlocks++
		case "lock":
			locks++
			if e.Caller == nil || e.Caller.UID != 4242 || e.Tier != "arm" {
				t.Fatalf("lock event %+v", e)
			}
		}
	}
	if unlocks != 1 || locks != 1 {
		t.Fatalf("decisions after a lock flood: %d unlock, %d lock events", unlocks, locks)
	}
}

// Re-review Important 1: admin requests share the per-UID window.
func TestAdminRequestsRateLimited(t *testing.T) {
	f := newFixture(t)
	f.key()
	for range refusalsPerMinute + 10 {
		r := f.adminRPC(0, AdminRequest{Op: "request", Payload: approve.Payload{Action: "admin", Admin: "restart"}})
		args := strings.Fields(r.Out)
		if r.Code != 0 || len(args) != 2 {
			t.Fatalf("request %#v", r)
		}
		f.adminRPC(0, AdminRequest{Op: "cancel", Args: args[:1]})
	}
	if n := len(eventsOfAll(t, f, "admin-request")); n != refusalsPerMinute {
		t.Fatalf("%d admin-request events, want %d", n, refusalsPerMinute)
	}
}

// Re-review Minor 1: a vault first seen while the account's sensitive
// listing fails is treated as sensitive, never served through another set.
func TestFirstSeenVaultDuringSensitiveFailureIsSensitive(t *testing.T) {
	f := newFixture(t)
	const fresh = "dddddddddddddddddddddddddd"
	putFile(t, f.b.cfg.OpBin, `#!/bin/sh
case "$1:$OP_SERVICE_ACCOUNT_TOKEN" in
vault:project-token) printf '[{"id":"`+testVault+`","name":"Example project"},{"id":"`+fresh+`","name":"New"}]';;
vault:sensitive-token) echo "listing failed" >&2; exit 1;;
*) exit 1;;
esac
`, 0700)
	f.approve(f.key(), map[string]any{"arm": "1h"}, nil)
	f.b.mu.Lock()
	defer f.b.mu.Unlock()
	if !f.b.names.SensitiveVaults[fresh] || f.b.names.SensitiveVaults[testVault] {
		t.Fatalf("sensitive vaults %v", f.b.names.SensitiveVaults)
	}
}

// Re-review Minor 3: an unlock that fell back to the machine wrap never
// starts the configured switch, so the approval is not refused at commit.
func TestMachineFallbackDoesNotStartPRFSwitch(t *testing.T) {
	f := newFixture(t)
	a := f.key()
	prfA := bytes.Repeat([]byte{0x41}, 32)
	f.b.mu.Lock()
	for _, platform := range []string{"ios", "macos"} {
		if err := f.b.unlockNow(a.pk, prfA, platform); err != nil {
			t.Fatal(err)
		}
	}
	f.b.seal.Lock()
	f.b.cfg.RequirePRF = true
	f.b.mu.Unlock()
	// Wrong PRF output: the wrap does not open, the machine wrap is used.
	f.approve(a, map[string]any{"arm": "1h"}, bytes.Repeat([]byte{0x42}, 32))
	if !f.b.grants.Armed() || f.b.seal.RequirePRFEnabled() {
		t.Fatal("fallback unlock refused, or it switched to PRF-only")
	}
}
