package cfmint

import (
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/store"
)

func TestMinterProblems(t *testing.T) {
	now := time.Now()
	st := store.CFState{
		Tokens: []store.CFToken{
			{ID: "t1", Minter: "acct", Mode: "daily", Project: "/a", Account: "old-account"},
			// From before Account: the approval's account stands in.
			{ID: "t2", Minter: "acct", Mode: "daily", Project: "/b"},
		},
		Scopes: []store.CFScopeApproval{
			{Project: "/b", Minter: "acct", AccountID: "old-account"},
			{Project: "/c", Minter: "gone", AccountID: "some-account"},
		},
		Changes: []store.CFChange{
			{ID: "c1", Minter: "gone", Until: now.Add(time.Hour), Locked: true},
			{ID: "c2", Minter: "gone", Until: now.Add(-time.Hour)},
			{ID: "c3", Minter: "fine", AccountID: "new-account", Until: now.Add(time.Hour)},
		},
		ItemsLeft: []store.CFItemLeft{{Minter: "acct", Vault: "v", Item: "i"}},
	}
	cfg := &config.Cloudflare{Minters: map[string]config.CFMinter{
		"acct": {Name: "acct", Kind: "account", AccountID: "new-account"},
		"fine": {Name: "fine", Kind: "account", AccountID: "new-account"},
	}}
	got := MinterProblems(cfg, st, now)
	if len(got) != 2 {
		t.Fatalf("problems: %+v", got)
	}
	if p := got[0]; p.Minter != "acct" || p.Missing || p.Use != (MinterUse{Tokens: 2, Scopes: 1}) || p.Use.String() != "2 tokens, 1 approved scope" {
		t.Fatalf("moved minter: %+v %q", p, p.Use.String())
	}
	// The locked change and the ended one count for nothing.
	if p := got[1]; p.Minter != "gone" || !p.Missing || p.Use != (MinterUse{Scopes: 1}) {
		t.Fatalf("missing minter: %+v", p)
	}
	if len(MinterProblems(nil, store.CFState{}, now)) != 0 {
		t.Fatal("empty records flagged")
	}
	if n := len(MinterProblems(nil, st, now)); n != 3 {
		t.Fatalf("with no Cloudflare section, %d problems, want 3", n)
	}
}
