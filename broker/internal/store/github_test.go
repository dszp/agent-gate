package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/ghbox"
)

func sampleGH() GHState {
	t0 := time.Date(2026, 12, 29, 9, 0, 0, 0, time.UTC)
	return GHState{
		Scopes: []GHScopeApproval{{
			Project: "/work/p", Minter: "personal", Digest: "d1", Scope: json.RawMessage(`{"k":1}`), ApprovedAt: t0, Passkey: "pk",
			Identity: GHIdentity{Account: "example-org", ClientID: "Iv1.0000000000example", InstallationID: 12345678},
		}},
		Tokens: []GHToken{{
			ID: "t1", Minter: "personal", Project: "/work/p", Change: "c1", Mode: "change",
			ExpiresAt: t0.Add(time.Hour), WindowEnd: t0.Add(2 * time.Hour), GraceUntil: t0.Add(15 * time.Minute),
			ArmEpoch: 3, AllEpoch: 2, Revoking: true, Digest: "d1", Scope: "contents: write; repository r", Box: []byte{1, 2, 3},
			Canonical: json.RawMessage(`{"k":3}`),
		}},
		Changes: []GHChange{{
			ID: "c1", Project: "/work/p", Minter: "personal", Digest: "d2", Scope: json.RawMessage(`{"k":2}`),
			Window: 2 * time.Hour, ApprovedAt: t0, Until: t0.Add(2 * time.Hour), Passkey: "pk", NoProject: true, AllEpoch: 2, Locked: true, MintError: "boom",
			Identity: GHIdentity{Account: "example-org", ClientID: "Iv1.0000000000example", InstallationID: 12345678},
		}},
		Minters: map[string]GHMinterStatus{"personal": {
			OK: true, Account: "<account-login>", AccountType: "User", Selection: "selected",
			Permissions: map[string]string{"contents": "write"}, Checked: t0, LastMintError: "earlier",
		}},
	}
}

// compactGH strips the indentation the file encoder adds inside RawMessage
// fields, as compactCF does.
func compactGH(g GHState) GHState {
	g = g.clone()
	for i := range g.Scopes {
		g.Scopes[i].Scope = compact(g.Scopes[i].Scope)
	}
	for i := range g.Changes {
		g.Changes[i].Scope = compact(g.Changes[i].Scope)
	}
	for i := range g.Tokens {
		g.Tokens[i].Canonical = compact(g.Tokens[i].Canonical)
	}
	return g
}

func TestGHStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	want := sampleGH()
	if err := s.UpdateGH(func(g *GHState) error { *g = want; return nil }); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "github.json")
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("github.json mode = %v, want 0600", info.Mode())
	}
	boom := errors.New("boom")
	err = s.UpdateGH(func(g *GHState) error { g.Tokens = nil; return boom })
	if !errors.Is(err, boom) {
		t.Fatalf("UpdateGH error = %v, want f's error", err)
	}
	if got := s.GH(); !reflect.DeepEqual(got, want) {
		t.Fatalf("state changed after failed update:\n got %+v\nwant %+v", got, want)
	}
	after, err := os.ReadFile(file)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("github.json changed after failed update (err %v)", err)
	}
	if got := compactGH(open(t, dir).GH()); !reflect.DeepEqual(got, want) {
		t.Fatalf("reloaded state:\n got %+v\nwant %+v", got, want)
	}
}

func TestGHCloneDeep(t *testing.T) {
	s := open(t, t.TempDir())
	if err := s.UpdateGH(func(g *GHState) error { *g = sampleGH(); return nil }); err != nil {
		t.Fatal(err)
	}
	mutate := func(g *GHState) {
		g.Scopes[0].Scope[2] = 'x'
		g.Scopes[0].Project = "mutated"
		g.Tokens[0].Box[0] = 9
		g.Tokens[0].ID = "mutated"
		g.Changes[0].Scope[2] = 'x'
		g.Changes[0].ID = "mutated"
		g.Minters["personal"].Permissions["contents"] = "mutated"
		g.Minters["other"] = GHMinterStatus{}
	}
	got := s.GH()
	mutate(&got)
	if got := s.GH(); !reflect.DeepEqual(got, sampleGH()) {
		t.Fatalf("mutating a returned copy changed the store: %+v", got)
	}
	_ = s.UpdateGH(func(g *GHState) error { mutate(g); return errors.New("no") })
	if got := s.GH(); !reflect.DeepEqual(got, sampleGH()) {
		t.Fatalf("a failed update changed the store: %+v", got)
	}
}

func TestAddPendingGHKinds(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	add := func(p Pending) Pending {
		t.Helper()
		got, err := s.AddPending(p)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	for _, kind := range []string{KindGHScope, KindGHChange} {
		base := Pending{Kind: kind, Project: "/work/p", GHMinter: "personal", Digest: "d1", GHScope: json.RawMessage(`{"k":1}`), GHWindow: time.Hour}
		first := add(base)
		if again := add(base); again.ID != first.ID || again.Count != 2 {
			t.Errorf("%s: identical request did not merge: %+v", kind, again)
		}
		other := base
		other.GHMinter = "org"
		if got := add(other); got.ID == first.ID {
			t.Errorf("%s: a different minter merged into the row", kind)
		}
		none := base
		none.GHNoProject = true
		if got := add(none); got.ID == first.ID {
			t.Errorf("%s: a no-project request merged into a project's row", kind)
		}
	}

	// A different window is a different request: merged, it would keep the
	// first window under the latest reason.
	long := Pending{Kind: KindGHChange, Project: "/work/w", GHMinter: "personal", Digest: "d1", GHWindow: 12 * time.Hour, Reason: "long"}
	short := long
	short.GHWindow, short.Reason = time.Hour, "short"
	first, second := add(long), add(short)
	if second.ID == first.ID || second.Count != 1 || second.GHWindow != time.Hour {
		t.Errorf("a 1h request merged into a 12h row: %+v", second)
	}
	if again := add(long); again.ID != first.ID || again.Count != 2 || again.GHWindow != 12*time.Hour || again.Reason != "long" {
		t.Errorf("identical 12h request did not merge into its own row: %+v", again)
	}

	rows := s.Pending()
	rows[0].GHScope[2] = 'x'
	if got := string(s.Pending()[0].GHScope); got != `{"k":1}` {
		t.Errorf("mutating a returned row changed the store: %s", got)
	}

	row := open(t, dir).Pending()[0]
	if row.GHMinter != "personal" || string(compact(row.GHScope)) != `{"k":1}` || row.GHWindow != time.Hour {
		t.Errorf("reloaded row = %+v", row)
	}
}

func TestStateNeverHoldsTokenValue(t *testing.T) {
	const canary = "ghs_fake_canary"
	priv, pub, err := ghbox.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	box, err := ghbox.Seal(pub, []byte(canary))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	s := open(t, dir)
	if err := s.UpdateGH(func(g *GHState) error {
		g.Tokens = []GHToken{{ID: "t1", Minter: "personal", Box: box}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "github.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte(canary)) {
		t.Fatal("github.json holds the token value")
	}
	// The record on disk is still usable for revoking after a restart.
	tokens := open(t, dir).GH().Tokens
	if len(tokens) != 1 {
		t.Fatalf("reloaded %d tokens, want 1", len(tokens))
	}
	if got, err := ghbox.Open(priv, tokens[0].Box); err != nil || string(got) != canary {
		t.Fatalf("reloaded box does not open to the token (err %v)", err)
	}
}

func TestGHIdentityMatches(t *testing.T) {
	a := GHIdentity{Account: "example-org", ClientID: "Iv1.0000000000example", InstallationID: 12345678}
	if !a.Matches(GHIdentity{Account: "Example-Org", ClientID: a.ClientID, InstallationID: a.InstallationID}) {
		t.Fatal("account case made a difference")
	}
	for _, b := range []GHIdentity{
		{Account: "example-user", ClientID: a.ClientID, InstallationID: a.InstallationID},
		{Account: a.Account, ClientID: "Iv1.0000000000other", InstallationID: a.InstallationID},
		{Account: a.Account, ClientID: a.ClientID, InstallationID: 87654321},
		{},
	} {
		if a.Matches(b) {
			t.Fatalf("%+v matches %+v", a, b)
		}
	}
}
