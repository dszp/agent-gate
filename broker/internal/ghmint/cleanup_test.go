package ghmint_test

import (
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

func TestAuditNoTokenValue(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	c := r.addChange("c1", time.Hour)
	must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	must[ghmint.Served](t)(r.m.Change(t.Context(), c.ID, project))
	r.advance(51 * time.Minute)
	must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	r.fake.FailNext(502)
	_, _ = r.m.LockAll(t.Context())
	r.advance(ghmint.RetryEvery)
	r.m.Reconcile(t.Context())
	r.m.Shutdown(t.Context())

	events := r.auditJSON()
	for _, typ := range []string{`"gh-mint"`, `"gh-revoke"`} {
		if !strings.Contains(events, typ) {
			t.Fatalf("no %s event in %s", typ, events)
		}
	}
	if strings.Contains(events, fakePrefix) {
		t.Fatalf("audit holds a token value: %s", events)
	}
	if strings.Contains(r.stateText(), fakePrefix) {
		t.Fatal("state files hold a token value")
	}
}
