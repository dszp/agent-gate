package cfmint

import (
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/cfapi"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/store"
)

func TestMinterProblems(t *testing.T) {
	now := time.Now()
	st := store.CFState{
		Tokens: []store.CFToken{
			{ID: "t1", Minter: "acct", Mode: "daily", Project: "/a", MinterKind: "account", Account: "old-account"},
			// From before MinterKind: unknown, counted only when strict.
			{ID: "t2", Minter: "acct", Mode: "daily", Project: "/b"},
			{ID: "t3", Minter: "fine", Mode: "daily", Project: "/d", MinterKind: "user"},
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
	if len(got) != 3 {
		t.Fatalf("problems: %+v", got)
	}
	if p := got[0]; p.Minter != "acct" || p.Missing || p.Use != (MinterUse{Tokens: 1, Scopes: 1}) || p.Use.String() != "1 token, 1 approved scope" {
		t.Fatalf("moved minter: %+v %q", p, p.Use.String())
	}
	if u := MinterMismatch(st, "acct", cfg.Minters["acct"], now, true); u.Tokens != 2 {
		t.Fatalf("strict: %+v", u)
	}
	// A token minted by a user minter that is now an account minter.
	if p := got[1]; p.Minter != "fine" || p.Missing || p.Use != (MinterUse{Tokens: 1}) {
		t.Fatalf("kind changed: %+v", p)
	}
	// The locked change and the ended one count for nothing.
	if p := got[2]; p.Minter != "gone" || !p.Missing || p.Use != (MinterUse{Scopes: 1}) {
		t.Fatalf("missing minter: %+v", p)
	}
	if len(MinterProblems(nil, store.CFState{}, now)) != 0 {
		t.Fatal("empty records flagged")
	}
	if n := len(MinterProblems(nil, st, now)); n != 3 {
		t.Fatalf("with no Cloudflare section, %d problems, want 3 (acct, fine, gone)", n)
	}
}

// A record with an account but no kind was minted by an account minter in
// that account; only a record with neither is unknown.
func TestReachesAccountWithoutKind(t *testing.T) {
	rec := store.CFToken{Minter: "main", Account: "old-account"}
	if ok, known := Reaches(cfapi.KindAccount, "new-account", rec); ok || !known {
		t.Fatalf("moved: ok %v known %v", ok, known)
	}
	if ok, known := Reaches(cfapi.KindUser, "", rec); ok || !known {
		t.Fatalf("now a user minter: ok %v known %v", ok, known)
	}
	if ok, known := Reaches(cfapi.KindAccount, "old-account", rec); !ok || !known {
		t.Fatalf("same account: ok %v known %v", ok, known)
	}
	if _, known := Reaches(cfapi.KindUser, "", store.CFToken{Minter: "main"}); known {
		t.Fatal("a record with neither field is known")
	}
}
