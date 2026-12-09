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
)

func sampleCF() CFState {
	t0 := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	return CFState{
		Scopes: []CFScopeApproval{{
			Project: "/work/p", Origin: "", Minter: "main", Digest: "d1", AccountID: "<account-id>",
			Mode: "daily", Scope: json.RawMessage(`{"k":1}`), Policies: json.RawMessage(`[{"p":1}]`),
			Lifetime: 24 * time.Hour, ApprovedAt: t0, Passkey: "pk",
		}},
		Tokens: []CFToken{{ID: "t1", Minter: "main", Name: "n", Project: "/work/p", Expires: t0.Add(time.Hour), ArmEpoch: 3, AllEpoch: 2}},
		Changes: []CFChange{{
			ID: "c1", Project: "/work/p", Minter: "main", Digest: "d2", Scope: json.RawMessage(`{"k":2}`), Policies: json.RawMessage(`[]`),
			Lifetime: 2 * time.Hour, ApprovedAt: t0, Until: t0.Add(2 * time.Hour), MintError: "boom",
		}},
		Minters: map[string]CFMinterStatus{"main": {
			Status: "ok", VerifiedAt: t0, Expires: t0.Add(24 * time.Hour),
			Groups: []CFGroup{{ID: "g1", Name: "Workers Editor", Scopes: []string{"com.cloudflare.api.account"}}},
		}},
	}
}

// compact strips the indentation the file encoder adds inside RawMessage
// fields; the stored JSON is equal, the bytes are not.
func compact(m json.RawMessage) json.RawMessage {
	var b bytes.Buffer
	if len(m) == 0 || json.Compact(&b, m) != nil {
		return m
	}
	return b.Bytes()
}

func compactCF(c CFState) CFState {
	c = c.clone()
	for i := range c.Scopes {
		c.Scopes[i].Scope, c.Scopes[i].Policies = compact(c.Scopes[i].Scope), compact(c.Scopes[i].Policies)
	}
	for i := range c.Changes {
		c.Changes[i].Scope, c.Changes[i].Policies = compact(c.Changes[i].Scope), compact(c.Changes[i].Policies)
	}
	return c
}

func TestUpdateCFAtomic(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	want := sampleCF()
	if err := s.UpdateCF(func(c *CFState) error { *c = want; return nil }); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "cloudflare.json")
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	err = s.UpdateCF(func(c *CFState) error {
		c.Tokens = nil
		c.Scopes[0].Project = "mutated"
		c.Minters["main"] = CFMinterStatus{Status: "mutated"}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("UpdateCF error = %v, want f's error", err)
	}
	if got := s.CF(); !reflect.DeepEqual(got, want) {
		t.Fatalf("in-memory state changed after failed update:\n got %+v\nwant %+v", got, want)
	}
	after, _ := os.ReadFile(file)
	if string(before) != string(after) {
		t.Fatal("file changed after failed update")
	}
	if ents, _ := filepath.Glob(filepath.Join(dir, "*.tmp")); len(ents) != 0 {
		t.Fatalf("temp files left behind: %v", ents)
	}
}

func TestCFReturnsDeepCopy(t *testing.T) {
	s := open(t, t.TempDir())
	want := sampleCF()
	if err := s.UpdateCF(func(c *CFState) error { *c = want; return nil }); err != nil {
		t.Fatal(err)
	}
	got := s.CF()
	got.Scopes[0].Scope[0] = 'X'
	got.Changes[0].Policies = nil
	got.Minters["main"].Groups[0].Scopes[0] = "mutated"
	got.Minters["other"] = CFMinterStatus{}
	got.Tokens[0].ID = "mutated"
	if again := s.CF(); !reflect.DeepEqual(again, want) {
		t.Fatalf("mutating a returned copy changed the store:\n got %+v\nwant %+v", again, want)
	}
}

func TestCFSurvivesReopen(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	if got := s.CF(); len(got.Scopes)+len(got.Tokens)+len(got.Changes)+len(got.Minters) != 0 {
		t.Fatalf("fresh store has Cloudflare state: %+v", got)
	}
	want := sampleCF()
	if err := s.UpdateCF(func(c *CFState) error { *c = want; return nil }); err != nil {
		t.Fatal(err)
	}
	if got := compactCF(open(t, dir).CF()); !reflect.DeepEqual(got, want) {
		t.Fatalf("after reopen:\n got %+v\nwant %+v", got, want)
	}
	fi, err := os.Stat(filepath.Join(dir, "cloudflare.json"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("cloudflare.json mode = %v, %v; want 0600", fi, err)
	}
}

func TestPendingCFKindsMergeByDigest(t *testing.T) {
	for _, kind := range []string{KindCFScope, KindCFChange} {
		s := open(t, t.TempDir())
		mk := func(digest, minter string) Pending {
			return Pending{Kind: kind, Project: "/work/p", Digest: digest, CFMinter: minter,
				CFScope: json.RawMessage(`{"k":1}`), CFLifetime: 2 * time.Hour}
		}
		a, err := s.AddPending(mk("d1", "main"))
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		b, err := s.AddPending(mk("d2", "main"))
		if err != nil {
			t.Fatal(err)
		}
		if a.ID == b.ID || len(s.Pending()) != 2 {
			t.Fatalf("%s: different digests merged: %d rows", kind, len(s.Pending()))
		}
		c, err := s.AddPending(mk("d1", "main"))
		if err != nil {
			t.Fatal(err)
		}
		if c.ID != a.ID || len(s.Pending()) != 2 || c.Count != 2 {
			t.Fatalf("%s: equal digests did not merge: id %v vs %v, rows %d, count %d", kind, c.ID, a.ID, len(s.Pending()), c.Count)
		}
		d, err := s.AddPending(mk("d1", "other"))
		if err != nil {
			t.Fatal(err)
		}
		if d.ID == a.ID || len(s.Pending()) != 3 {
			t.Fatalf("%s: different minters merged", kind)
		}
	}
}

func TestPendingCFScopeCloned(t *testing.T) {
	s := open(t, t.TempDir())
	in := Pending{Kind: KindCFScope, Project: "/work/p", Digest: "d", CFMinter: "main", CFScope: json.RawMessage(`{"k":1}`), CFLifetime: time.Hour}
	if _, err := s.AddPending(in); err != nil {
		t.Fatal(err)
	}
	in.CFScope[2] = 'X' // caller's buffer
	rows := s.Pending()
	if string(rows[0].CFScope) != `{"k":1}` {
		t.Fatalf("store aliases the caller's CFScope: %s", rows[0].CFScope)
	}
	rows[0].CFScope[2] = 'Y'
	if got := s.Pending()[0]; string(got.CFScope) != `{"k":1}` {
		t.Fatalf("Pending() returned an alias: %s", got.CFScope)
	}
	if got := open(t, s.dir).Pending()[0]; got.CFMinter != "main" || got.CFLifetime != time.Hour || string(compact(got.CFScope)) != `{"k":1}` {
		t.Fatalf("CF fields lost on reopen: %+v", got)
	}
}
