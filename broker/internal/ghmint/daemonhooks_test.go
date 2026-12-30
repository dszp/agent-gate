package ghmint_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"slices"
	"strings"
	"testing"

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
