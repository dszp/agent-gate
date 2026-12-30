package approve

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

// goldenCFCanonical and goldenCFRevokeCanonical are Canonical(cfPayload())
// and the canonical bytes of a Cloudflare-only revoke, captured before any
// GitHub field existed. Payloads signed with Cloudflare content must keep
// these bytes, or their stored signatures stop verifying.
const (
	goldenCFCanonical       = `{"action":"approve","approvals":[],"unlock":null,"pending":["row-1"],"once":[],"deny":[],"install":null,"config":null,"new_passkey":null,"admin":"","cf":[{"id":"row-1","kind":"scope","project":"/work/p","minter":"main","digest":"aa11","mode":"daily","vault":"","lifetime_ns":0}],"exp":"2026-11-29T12:02:00Z","nonce":"AQI"}`
	goldenCFRevokeCanonical = `{"action":"revoke","approvals":[],"unlock":null,"pending":[],"once":[],"deny":[],"install":null,"config":null,"new_passkey":null,"admin":"","cf_revoke":["/work/p"],"exp":"2026-11-29T12:00:00Z","nonce":"AQ"}`
)

func TestPayloadCanonicalUnchanged(t *testing.T) {
	p := cfPayload()
	if got := string(Canonical(p)); got != goldenCFCanonical {
		t.Fatalf("Cloudflare payload bytes changed:\n got %s\nwant %s", got, goldenCFCanonical)
	}
	// Present but empty GitHub fields change nothing either.
	p.GH, p.GHRevoke = []GHDecision{}, []string{}
	if got := string(Canonical(p)); got != goldenCFCanonical {
		t.Fatalf("empty GitHub fields reached the canonical bytes:\n got %s", got)
	}
	rev := Payload{Action: "revoke", CFRevoke: []string{"/work/p"}, Exp: t0, Nonce: []byte{1}}
	if got := string(Canonical(rev)); got != goldenCFRevokeCanonical {
		t.Fatalf("Cloudflare revoke bytes changed:\n got %s\nwant %s", got, goldenCFRevokeCanonical)
	}
	if got := string(Canonical(goldenPayload())); got != goldenCanonical {
		t.Fatalf("pre-Cloudflare bytes changed:\n got %s", got)
	}
}

func ghPayload() Payload {
	return Payload{
		Action:  "approve",
		Pending: []string{"row-1", "row-2"},
		GH: []GHDecision{
			{ID: "row-1", Kind: "scope", Project: "/work/p", Minter: "personal", Digest: "bb11"},
			{ID: "row-2", Kind: "change", Project: "user:1000@host-a", Minter: "personal", Digest: "bb22", Window: 2 * time.Hour},
		},
		Exp:   t0.Add(2 * time.Minute),
		Nonce: []byte{1, 2},
	}
}

// Every field of a GitHub decision is signed: changing any one of them
// changes the canonical bytes, so a signature cannot be moved to another
// scope, project or window.
func TestCanonGHSigned(t *testing.T) {
	base := Canonical(ghPayload())
	if !bytes.Contains(base, []byte(`"gh":[{"id":"row-1","kind":"scope","project":"/work/p","minter":"personal","digest":"bb11","window_ns":0}`)) {
		t.Fatalf("decision missing from canonical bytes: %s", base)
	}
	for name, edit := range map[string]func(*GHDecision){
		"id":      func(d *GHDecision) { d.ID = "row-3" },
		"kind":    func(d *GHDecision) { d.Kind = "scope" },
		"project": func(d *GHDecision) { d.Project = "/work/q" },
		"minter":  func(d *GHDecision) { d.Minter = "other" },
		"digest":  func(d *GHDecision) { d.Digest = "bb23" },
		"window":  func(d *GHDecision) { d.Window = time.Hour },
	} {
		p := ghPayload()
		edit(&p.GH[1])
		if bytes.Equal(Canonical(p), base) {
			t.Errorf("%s: a changed decision gives the same canonical bytes", name)
		}
	}
	// Decision order does not matter.
	p := ghPayload()
	p.GH[0], p.GH[1] = p.GH[1], p.GH[0]
	if !bytes.Equal(Canonical(p), base) {
		t.Error("decision order changed the canonical bytes")
	}
	rev := Payload{Action: "revoke", GHRevoke: []string{"/work/p"}, Exp: t0, Nonce: []byte{1}}
	rev2 := rev
	rev2.GHRevoke = []string{"/work/q"}
	if bytes.Equal(Canonical(rev), Canonical(rev2)) || !bytes.Contains(Canonical(rev), []byte(`"gh_revoke":["/work/p"]`)) {
		t.Errorf("revoke list not signed: %s", Canonical(rev))
	}
}

func TestGHDecisionValidate(t *testing.T) {
	if err := ghPayload().Validate(); err != nil {
		t.Fatalf("valid payload refused: %v", err)
	}
	for name, edit := range map[string]func(*Payload){
		"id not pending":  func(p *Payload) { p.Pending = []string{"row-2"} },
		"unknown kind":    func(p *Payload) { p.GH[0].Kind = "wide" },
		"control char":    func(p *Payload) { p.GH[0].Project = "/work/\x00p" },
		"bad utf-8":       func(p *Payload) { p.GH[0].Digest = "\xff" },
		"duplicate":       func(p *Payload) { p.GH = append(p.GH, p.GH[0]) },
		"negative window": func(p *Payload) { p.GH[1].Window = -time.Hour },
		"window on scope": func(p *Payload) { p.GH[0].Window = time.Hour },
		"also a CF row":   func(p *Payload) { p.CF = []CFDecision{{ID: "row-1", Kind: "scope"}} },
		"on a revoke":     func(p *Payload) { p.Action = "revoke" },
	} {
		p := ghPayload()
		edit(&p)
		if !errors.Is(p.Validate(), ErrInvalidPayload) {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := (Payload{Action: "revoke", GHRevoke: []string{"/work/p"}}).Validate(); err != nil {
		t.Errorf("a revoke of one GitHub scope is a component on its own: %v", err)
	}
	for name, p := range map[string]Payload{
		"revoke list on approve": {Action: "approve", Pending: []string{"x"}, GHRevoke: []string{"/work/p"}},
		"control char":           {Action: "revoke", GHRevoke: []string{"/work/\np"}},
		"empty project":          {Action: "revoke", GHRevoke: []string{""}},
	} {
		if !errors.Is(p.Validate(), ErrInvalidPayload) {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAdminNeedsSealGHMinter(t *testing.T) {
	if !AdminNeedsSeal("enroll-gh-minter personal") {
		t.Fatal("a GitHub minter enrolment writes sealed data")
	}
}
