package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/approve"
	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// Final review I5: refused requests are rate-limited per UID and the
// suppressed count is recorded, so a refusal flood cannot rotate the log.
func TestRefusalFloodIsRateLimitedPerUID(t *testing.T) {
	f := newFixture(t)
	for range refusalsPerMinute + 50 {
		f.b.mu.Lock()
		f.b.logRefusal(audit.Event{Type: "refused", Result: "refused", Caller: &audit.Caller{UID: 4242}})
		f.b.mu.Unlock()
	}
	f.b.mu.Lock()
	f.b.logRefusal(audit.Event{Type: "refused", Result: "refused", Caller: &audit.Caller{UID: 4343}})
	// Open the next window for 4242 to flush its count.
	f.b.refusals[4242].start = f.b.refusals[4242].start.Add(-61e9)
	f.b.logRefusal(audit.Event{Type: "refused", Result: "refused", Caller: &audit.Caller{UID: 4242}})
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
	if counts[4242] != refusalsPerMinute+1 || counts[4343] != 1 || !strings.HasPrefix(summary, "50 similar refusals suppressed") {
		t.Fatalf("counts %v, summary %q", counts, summary)
	}
}

func eventsOf(t *testing.T, f *fixture, typ string) []audit.Event {
	t.Helper()
	events, err := f.b.audit.TailDecisions(1000)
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
	if len(approved) != 1 || approved[0].Project != "example" || approved[0].Ref != testRef || approved[0].Account != "example" || approved[0].Passkey != key.pk.ID {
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
	if len(revoked) != 1 || revoked[0].Ref != testRef || revoked[0].Project != "example" || revoked[0].Account != "example" {
		t.Fatalf("revoke events %+v", revoked)
	}

	commit, sum := strings.Repeat("a", 40), strings.Repeat("b", 64)
	resp := f.adminRPC(0, AdminRequest{Op: "request", Payload: approve.Payload{Action: "install", Install: &approve.Install{Commit: commit, SHA256: sum, Subject: "s", DiffStat: "d"}}})
	args := strings.Fields(resp.Out)
	f.approve(key, map[string]any{"approve": []string{args[0]}}, nil)
	if r := f.adminRPC(0, AdminRequest{Op: "consume", Args: args}); r.Code != 0 {
		t.Fatalf("consume %#v", r)
	}
	for _, typ := range []string{"admin-request", "approve", "admin-consume"} {
		evs := eventsOf(t, f, typ)
		last := evs[len(evs)-1]
		if !strings.Contains(last.Detail, commit) || !strings.Contains(last.Detail, sum) {
			t.Fatalf("%s event lacks commit and SHA-256: %+v", typ, last)
		}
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
