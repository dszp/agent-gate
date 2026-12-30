package ghmint_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/ghmint"
)

// SealOpenedWith revokes an earlier run's tokens with a key the caller read
// while the seal was open, though the seal has closed since, and zeroes it.
func TestSealOpenedWithKeyReadEarlier(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	s := must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	r.build() // crash
	priv := slices.Clone(r.revPriv)
	r.setLocked(true)
	r.m.SealOpenedWith(t.Context(), priv)
	if r.isLive(s.Token) || len(r.tokens()) != 0 {
		t.Fatal("the earlier run's token was not revoked")
	}
	if slices.ContainsFunc(priv, func(b byte) bool { return b != 0 }) {
		t.Fatal("the revocation key was not zeroed")
	}
}

// Reload replaces a key a hold keeps in memory, so a re-enrolled key is
// the one used from then on.
func TestReloadReplacesHeldKey(t *testing.T) {
	r := newRig(t)
	if err := r.m.Load("main", "change c1"); err != nil {
		t.Fatal(err)
	}
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.sealed[ghmint.SealName("main")] = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
	r.mu.Unlock()
	if err := r.m.Reload("main", "enrol"); err != nil {
		t.Fatal(err)
	}
	// The fake knows only the first key: a JWT signed with the new one is refused.
	_, err = r.m.Verify(t.Context(), "main")
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("verify with the reloaded key = %v, want GitHub's 401", err)
	}
	r.m.Release("main", "enrol")
	if !r.m.Held("main") {
		t.Fatal("the change hold was lost")
	}
}

// Every token event carries its GitHub fields: minter, scope, mode, and
// for a minted token its record ID and expiry.
func TestAuditGHFields(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	s := must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	if _, err := r.m.LockAll(t.Context()); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range r.eventsCopy() {
		switch e.Type {
		case "gh-mint", "gh-revoke":
			g := e.GH
			if g == nil || g.TokenID != s.RecordID || g.Minter != "main" || g.Mode != "daily" ||
				!strings.Contains(g.Scope, "repository example-repo") || g.Expires.IsZero() {
				t.Errorf("%s event GH = %+v", e.Type, g)
			}
			seen[e.Type] = true
		case "gh-minter-verify":
			if e.GH == nil || e.GH.Minter != "main" {
				t.Errorf("verify event GH = %+v", e.GH)
			}
			seen[e.Type] = true
		}
	}
	if len(seen) != 3 {
		t.Fatalf("events seen: %v", seen)
	}
}

// A minter re-pointed since an approval or a change was granted mints
// nothing from either, and the pass revokes the approval's daily token.
func TestRepointedMinterRefusesApprovalAndChange(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	c := r.addChange("c1", time.Hour)
	s := must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	r.mu.Lock()
	mc := r.cfg.Minters["main"]
	mc.InstallationID++
	r.cfg.Minters["main"] = mc
	r.mu.Unlock()
	_, err := r.m.Daily(t.Context(), a)
	wantWord(t, err, "scope_changed")
	_, err = r.m.Change(t.Context(), c.ID, project)
	wantWord(t, err, "locked")
	r.m.Reconcile(t.Context())
	if r.isLive(s.Token) {
		t.Fatal("the re-pointed minter's daily token survived a pass")
	}
}

// WithdrawOrigin ends one remote's tokens and changes and no one else's,
// before any store write or revoke, and a pass revokes its tokens.
func TestWithdrawOrigin(t *testing.T) {
	r := newRig(t)
	c1 := r.addChange("c1", time.Hour)
	c2 := r.addChange("c2", time.Hour)
	if err := r.st.UpdateGH(func(g *ghStateAlias) error {
		for i := range g.Changes {
			if g.Changes[i].ID == c1.ID {
				g.Changes[i].Origin = "mac-dev"
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s1 := must[ghmint.Served](t)(r.m.Change(t.Context(), c1.ID, project))
	s2 := must[ghmint.Served](t)(r.m.Change(t.Context(), c2.ID, project))
	r.m.WithdrawOrigin("mac-dev")
	if ghmint.Servable(r.m, s1.RecordID) || !ghmint.Servable(r.m, s2.RecordID) {
		t.Fatal("WithdrawOrigin stopped serving the wrong tokens")
	}
	_, err := r.m.Change(t.Context(), c1.ID, project)
	wantWord(t, err, "locked")
	r.m.Reconcile(t.Context())
	if r.isLive(s1.Token) || !r.isLive(s2.Token) {
		t.Fatal("the pass after WithdrawOrigin revoked the wrong tokens")
	}
	if !r.change(c1.ID).Locked {
		t.Fatal("the pass did not record the withdrawn change as locked")
	}
}

// A daily mint in flight when its remote is withdrawn is refused in its
// record write and revoked: it never becomes servable, and nothing stays
// live at GitHub.
func TestWithdrawOriginDuringDailyMint(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	if err := r.st.UpdateGH(func(g *ghStateAlias) error { g.Scopes[0].Origin = "mac-dev"; return nil }); err != nil {
		t.Fatal(err)
	}
	a.Origin = "mac-dev"
	arrived, release := r.fake.BlockCreate()
	defer release()
	done := make(chan error, 1)
	go func() {
		_, err := r.m.Daily(t.Context(), a)
		done <- err
	}()
	<-arrived
	r.m.WithdrawOrigin("mac-dev")
	release()
	wantWord(t, <-done, "locked")
	if live := r.fake.Live(); len(live) != 0 {
		t.Fatalf("a token minted across the withdrawal is live: %d", len(live))
	}
	if len(r.tokens()) != 0 {
		t.Fatal("record kept for the revoked token")
	}
	// A remote defined later under the same name is not held back.
	must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
}

// The token record keeps the complete scope, so a recovery revoke audits
// every repository and permission.
func TestRecoveryRevokeAuditsFullScope(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	s := must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	rec, _ := r.record(s.RecordID)
	if len(rec.Canonical) == 0 {
		t.Fatal("the record has no canonical scope")
	}
	r.build() // crash
	r.m.SealOpened(t.Context())
	var got *audit.GH
	for _, e := range r.eventsCopy() {
		if e.Type == "gh-revoke" && e.Result == "ok" {
			got = e.GH
		}
	}
	if got == nil || !slices.Contains(got.Repositories, "example-repo") || got.Permissions["contents"] != "write" {
		t.Fatalf("recovery revoke audit: %+v", got)
	}
}
