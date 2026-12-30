package ghmint_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/ghmint"
)

func TestSealOpenedRevokesUnexpired(t *testing.T) {
	r := newRig(t)
	c1, c2 := r.addChange("c1", 3*time.Hour), r.addChange("c2", 3*time.Hour)
	for _, c := range []string{c1.ID, c2.ID} {
		if err := r.m.Load("main", ghmint.ChangeReason(c)); err != nil {
			t.Fatal(err)
		}
	}
	r.setLocked(true) // from here only SealedAlways answers
	old := must[ghmint.Served](t)(r.m.Change(t.Context(), c1.ID, project))
	r.advance(50 * time.Minute)
	young := must[ghmint.Served](t)(r.m.Change(t.Context(), c2.ID, project))

	// A crash: a new manager over the same records, nothing in memory.
	r.advance(15 * time.Minute) // old has expired; young has 35 minutes left
	r.build()
	r.m.SealOpened(t.Context()) // still sealed: only the expired record can go
	if toks := r.tokens(); len(toks) != 1 || toks[0].ID != young.RecordID || r.calls("DELETE") != 0 {
		t.Fatalf("records after a sealed SealOpened: %d (DELETEs %d)", len(toks), r.calls("DELETE"))
	}
	r.setLocked(false)
	r.m.SealOpened(t.Context())
	if r.isLive(young.Token) {
		t.Fatal("unexpired token from before the crash still live")
	}
	if n := r.calls("DELETE"); n != 1 {
		t.Fatalf("%d revokes sent, want 1 (none for the expired token)", n)
	}
	if !r.isLive(old.Token) {
		// The fake keeps expired tokens in Live; a revoke would remove it.
		t.Fatal("expired token was revoked")
	}
	if n := len(r.tokens()); n != 0 {
		t.Fatalf("%d records left", n)
	}
}

// SealOpened leaves this run's live tokens alone.
func TestSealOpenedKeepsLiveTokens(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	s := must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	r.m.SealOpened(t.Context())
	if !r.isLive(s.Token) {
		t.Fatal("SealOpened revoked a token this run serves")
	}
	if again := must[ghmint.Served](t)(r.m.Daily(t.Context(), a)); again != s {
		t.Fatal("token not served after SealOpened")
	}
}

// A value recovered from a box is never served, even when its record
// cannot be marked and its revoke fails; a pass revokes it later.
func TestSealOpenedRecoveredNeverServed(t *testing.T) {
	r := newRig(t)
	c := r.addChange("c1", 3*time.Hour)
	old := must[ghmint.Served](t)(r.m.Change(t.Context(), c.ID, project))
	r.build() // crash
	restore := ghmint.FailWrites(t, errors.New("injected write failure"))
	r.fake.FailNext(502)
	r.m.SealOpened(t.Context())
	restore()
	if !r.isLive(old.Token) {
		t.Fatal("the injected revoke failure did not happen")
	}
	if ghmint.Servable(r.m, old.RecordID) {
		t.Fatal("a recovered value is servable")
	}
	next := must[ghmint.Served](t)(r.m.Change(t.Context(), c.ID, project))
	if next.Token == old.Token {
		t.Fatal("a recovered value was served")
	}
	r.advance(ghmint.RetryEvery)
	r.m.Reconcile(t.Context())
	if r.isLive(old.Token) {
		t.Fatal("the pass did not retry the recovered token's revoke")
	}
	if _, ok := r.record(old.RecordID); ok {
		t.Fatal("recovered record kept after its revoke")
	}
	if !r.isLive(next.Token) {
		t.Fatal("the pass revoked the live token")
	}
}

// After a crash, a token whose approval is gone is still audited with
// the scope it granted.
func TestRecoveryAuditAfterApprovalRemoved(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	s := must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	if rec, _ := r.record(s.RecordID); !strings.Contains(rec.Scope, "repository example-repo") {
		t.Fatalf("record scope = %q", rec.Scope)
	}
	r.build() // crash
	if err := r.st.UpdateGH(func(g *ghStateAlias) error { g.Scopes = nil; return nil }); err != nil {
		t.Fatal(err)
	}
	r.m.SealOpened(t.Context())
	if r.isLive(s.Token) {
		t.Fatal("token not revoked")
	}
	var detail string
	for _, e := range r.eventsCopy() {
		if e.Type == "gh-revoke" && e.Result == "ok" {
			detail = e.Detail
		}
	}
	for _, want := range []string{"repository example-repo", "contents: write", "expires 2026-12-30T", s.RecordID} {
		if !strings.Contains(detail, want) {
			t.Errorf("recovery revoke event lacks %q: %s", want, detail)
		}
	}
}

func TestAuditNoTokenValue(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	c := r.addChange("c1", time.Hour)
	must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	must[ghmint.Served](t)(r.m.Change(t.Context(), c.ID, project))
	if strings.Contains(r.stateText(), fakePrefix) {
		t.Fatal("state files hold a token value while tokens are live")
	}
	r.advance(51 * time.Minute)
	must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	r.fake.FailNext(502)
	_, _ = r.m.LockAll(t.Context())
	if strings.Contains(r.stateText(), fakePrefix) {
		t.Fatal("state files hold a token value while a revoke is retried")
	}
	r.advance(ghmint.RetryEvery)
	r.m.Reconcile(t.Context())
	r.m.Shutdown(t.Context())

	if strings.Contains(r.auditJSON(), fakePrefix) {
		t.Fatal("audit events hold a token value")
	}
	if strings.Contains(r.stateText(), fakePrefix) {
		t.Fatal("state files hold a token value")
	}
	// Every mint and revoke names the scope and the expiry; the
	// verification names the installation and what it grants.
	seen := map[string]bool{}
	for _, e := range r.eventsCopy() {
		seen[e.Type] = true
		switch e.Type {
		case "gh-mint", "gh-revoke":
			for _, want := range []string{"repository example-repo", "contents: write", "expires 2026-12-30T", "minter main"} {
				if !strings.Contains(e.Detail, want) {
					t.Errorf("%s event (%s) lacks %q: %s", e.Type, e.Result, want, e.Detail)
				}
			}
		case "gh-minter-verify":
			for _, want := range []string{"installation 12345678", "Organization example-org", "contents: write"} {
				if !strings.Contains(e.Detail, want) {
					t.Errorf("verify event lacks %q: %s", want, e.Detail)
				}
			}
		}
	}
	for _, typ := range []string{"gh-mint", "gh-revoke", "gh-minter-verify"} {
		if !seen[typ] {
			t.Errorf("no %s event", typ)
		}
	}
}
