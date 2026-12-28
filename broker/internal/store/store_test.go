package store

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/seal"
)

func open(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return s
}

func TestApproveRevokePersists(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s := open(t, dir)
	a := Approval{Project: "proj", Ref: "ref1", Account: "acct", ApprovedAt: time.Unix(1700000000, 0).UTC(), Passkey: "pk1"}
	if err := s.Approve(a); err != nil {
		t.Fatal(err)
	}
	if err := s.Approve(Approval{Project: "proj", Ref: "ref2", Account: "acct"}); err != nil {
		t.Fatal(err)
	}
	s2 := open(t, dir)
	if !s2.IsApprovedAccount("proj", "ref1", "acct") || !s2.IsApprovedAccount("proj", "ref2", "acct") {
		t.Fatal("approvals lost on reopen")
	}
	if s2.IsApproved("other", "ref1") {
		t.Fatal("approval leaked across projects")
	}
	if err := s2.Revoke("proj", "ref1"); err != nil {
		t.Fatal(err)
	}
	s3 := open(t, dir)
	if s3.IsApprovedAccount("proj", "ref1", "acct") || !s3.IsApprovedAccount("proj", "ref2", "acct") {
		t.Fatal("revoke did not persist correctly")
	}
	if got := s3.Approvals(); len(got) != 1 || got[0].Ref != "ref2" {
		t.Fatalf("Approvals() = %+v", got)
	}
}

func TestApprovalsSeparateAccounts(t *testing.T) {
	s := open(t, t.TempDir())
	_ = s.Approve(Approval{Project: "p", Ref: "r", Account: "one"})
	_ = s.Approve(Approval{Project: "p", Ref: "r", Account: "two"})
	got := s.Approvals()
	if len(got) != 2 || !s.IsApprovedAccount("p", "r", "one") || !s.IsApprovedAccount("p", "r", "two") {
		t.Fatalf("Approvals() = %+v", got)
	}
}

func TestFilePermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s := open(t, dir)
	_ = s.Approve(Approval{Project: "p", Ref: "r"})
	_ = s.AddPasskey(Passkey{ID: "k"})
	_, _ = s.AddPending(Pending{Kind: "ref", Project: "p", Ref: "r"})
	_ = s.Deny("p", "r", time.Now().Add(time.Hour))
	_ = s.SetNames(NameCache{Vaults: map[string]string{"a": "b"}, Items: map[string]string{"a/i": "name"}})
	di, err := os.Stat(dir)
	if err != nil || di.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode = %v err=%v", di.Mode().Perm(), err)
	}
	for _, f := range []string{"decisions.json", "passkeys.json", "names.json", "vaults.json"} {
		fi, err := os.Stat(filepath.Join(dir, f))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %v", f, fi.Mode().Perm())
		}
	}
}

func TestPendingDedup(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	t1 := time.Unix(1700000000, 0).UTC()
	t2 := t1.Add(time.Minute)
	p1, err := s.AddPending(Pending{Kind: "ref", Project: "p", Ref: "r", Reason: "first", First: t1, Last: t1})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := s.AddPending(Pending{Kind: "ref", Project: "p", Ref: "r", Reason: "second", First: t2, Last: t2})
	if err != nil {
		t.Fatal(err)
	}
	if p2.ID != p1.ID {
		t.Fatalf("ID changed: %q -> %q", p1.ID, p2.ID)
	}
	if p2.Count != 2 {
		t.Fatalf("Count = %d", p2.Count)
	}
	if !p2.First.Equal(t1) || !p2.Last.Equal(t2) {
		t.Fatalf("First/Last = %v/%v", p2.First, p2.Last)
	}
	if p2.Reason != "second" {
		t.Fatalf("Reason = %q", p2.Reason)
	}

	list := open(t, dir).Pending()
	if len(list) != 1 || list[0].Count != 2 {
		t.Fatalf("persisted pending = %+v", list)
	}
}

func TestPendingDedupKeys(t *testing.T) {
	s := open(t, t.TempDir())
	add := func(p Pending) Pending {
		t.Helper()
		got, err := s.AddPending(p)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	a := add(Pending{Kind: "ref", Project: "p", Ref: "r"})
	b := add(Pending{Kind: "ref", Project: "q", Ref: "r"})
	c := add(Pending{Kind: "ref", Project: "p", Ref: "r2"})
	d := add(Pending{Kind: "action", Project: "p", Action: "deploy"})
	e := add(Pending{Kind: "action", Project: "p", Action: "deploy"})
	f := add(Pending{Kind: "action", Project: "p", Action: "other"})
	ids := map[string]bool{a.ID: true, b.ID: true, c.ID: true, d.ID: true, f.ID: true}
	if len(ids) != 5 {
		t.Fatalf("distinct keys collapsed: %d ids", len(ids))
	}
	if e.ID != d.ID || e.Count != 2 {
		t.Fatalf("action dedup failed: %+v vs %+v", d, e)
	}
	if len(s.Pending()) != 5 {
		t.Fatalf("Pending len = %d", len(s.Pending()))
	}
}

func TestPendingIDsAreURLSafe(t *testing.T) {
	re := regexp.MustCompile(`^[A-Za-z0-9_-]{16,}$`)
	s := open(t, t.TempDir())
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		p, err := s.AddPending(Pending{Kind: "action", Project: string(rune('a' + i/10)), Action: string(rune('a'+i%26)) + string(rune('a'+i/26))})
		if err != nil {
			t.Fatal(err)
		}
		if !re.MatchString(p.ID) {
			t.Fatalf("bad ID %q", p.ID)
		}
		if seen[p.ID] {
			t.Fatalf("duplicate ID %q", p.ID)
		}
		seen[p.ID] = true
	}
}

func TestRemovePending(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	p, _ := s.AddPending(Pending{Kind: "ref", Project: "p", Ref: "r"})
	if err := s.RemovePending(p.ID); err != nil {
		t.Fatal(err)
	}
	if len(open(t, dir).Pending()) != 0 {
		t.Fatal("pending survived removal")
	}
	// removing a missing ID is not an error
	if err := s.RemovePending("nope"); err != nil {
		t.Fatalf("RemovePending(missing): %v", err)
	}
}

func TestRecordPRFEvidence(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	_ = s.AddPasskey(Passkey{ID: "a"})
	_ = s.AddPasskey(Passkey{ID: "b"})
	if got := s.PRFEvidence(); got != (seal.PRFEvidence{}) {
		t.Fatalf("empty evidence = %+v", got)
	}
	// A flag without a proven wrap fingerprint never counts (Ruling AT).
	if err := s.RecordPRF("a", "ios", true); err != nil {
		t.Fatal(err)
	}
	if got := s.PRFEvidence(); got != (seal.PRFEvidence{}) {
		t.Fatalf("unbound flag counted: %+v", got)
	}
	if err := s.RecordPRFWrap("a", "ios", true, "fp-a"); err != nil {
		t.Fatal(err)
	}
	if got := s.PRFEvidence(); got != (seal.PRFEvidence{IOS: true}) {
		t.Fatalf("evidence = %+v", got)
	}
	if err := s.RecordPRFWrap("b", "macos", true, "fp-b"); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordPRFWrap("b", "linux", true, "fp-b"); err != nil { // ignored for evidence
		t.Fatal(err)
	}
	want := seal.PRFEvidence{IOS: true, MacOS: true}
	if got := open(t, dir).PRFEvidence(); got != want {
		t.Fatalf("evidence after reopen = %+v", got)
	}
	// a later failure on the only ios key clears ios evidence
	_ = s.RecordPRF("a", "ios", false)
	if got := s.PRFEvidence(); got != (seal.PRFEvidence{MacOS: true}) {
		t.Fatalf("evidence after failure = %+v", got)
	}
	if err := s.RecordPRF("missing", "ios", true); err == nil {
		t.Fatal("RecordPRF on unknown passkey should error")
	}
}

func TestPasskeyAddRemove(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	_ = s.AddPasskey(Passkey{ID: "a", Label: "one", PublicKeySPKI: []byte{1}, Alg: -7})
	_ = s.AddPasskey(Passkey{ID: "b", Label: "two"})
	if err := s.AddPasskey(Passkey{ID: "a"}); err == nil {
		t.Fatal("duplicate passkey ID accepted")
	}
	if err := s.RemovePasskey("a"); err != nil {
		t.Fatal(err)
	}
	got := open(t, dir).Passkeys()
	if len(got) != 1 || got[0].ID != "b" {
		t.Fatalf("Passkeys() = %+v", got)
	}
}

func TestAtomicWriteSurvivesCrash(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s := open(t, dir)
	_ = s.Approve(Approval{Project: "p", Ref: "r"})
	// Simulate a crash mid-write: truncated temp files left beside the real ones.
	junk := []string{"approvals.json.123.tmp", ".passkeys.json-999.tmp", "pending.tmp"}
	for _, j := range junk {
		if err := os.WriteFile(filepath.Join(dir, j), []byte("{garbage"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s2 := open(t, dir)
	if !s2.IsApproved("p", "r") {
		t.Fatal("real state lost")
	}
	for _, j := range junk {
		if _, err := os.Stat(filepath.Join(dir, j)); !os.IsNotExist(err) {
			t.Fatalf("%s not removed (err=%v)", j, err)
		}
	}
	// no stray temp files after normal writes either
	_ = s2.Approve(Approval{Project: "p", Ref: "r2"})
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if filepath.Ext(e.Name()) == ".tmp" {
			t.Fatalf("leftover %s", e.Name())
		}
	}
}

func TestMissingFilesAreEmptyState(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "a", "b"))
	if len(s.Approvals()) != 0 || len(s.Passkeys()) != 0 || len(s.Pending()) != 0 {
		t.Fatal("non-empty fresh state")
	}
	if !s.DeniedUntil("p", "r").IsZero() {
		t.Fatal("fresh deny not zero")
	}
	n := s.Names()
	if len(n.Vaults) != 0 || len(n.Accounts) != 0 || len(n.Items) != 0 {
		t.Fatalf("fresh names = %+v", n)
	}
}

func TestCorruptFileFailsOpen(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "approvals.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("corrupt approvals.json should fail Open")
	}
}

func TestDenyCooldown(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	until := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	if err := s.Deny("p", "r", until); err != nil {
		t.Fatal(err)
	}
	if got := s.DeniedUntil("p", "r"); !got.Equal(until) {
		t.Fatalf("DeniedUntil = %v", got)
	}
	if !s.DeniedUntil("p", "other").IsZero() || !s.DeniedUntil("q", "r").IsZero() {
		t.Fatal("deny leaked to other key")
	}
	if got := open(t, dir).DeniedUntil("p", "r"); !got.Equal(until) {
		t.Fatalf("after reopen DeniedUntil = %v", got)
	}
	// expired entries read as none and are pruned on the next write
	if err := s.Deny("p", "old", time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if !s.DeniedUntil("p", "old").IsZero() {
		t.Fatal("expired deny should read as zero")
	}
	if err := s.Deny("p", "r2", until); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "denies.json"))
	if bytes.Contains(raw, []byte(`"old"`)) {
		t.Fatalf("expired entry not pruned: %s", raw)
	}
}

func TestNamesCachePersists(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	nc := NameCache{
		Vaults:   map[string]string{"v1": "Vault One"},
		Accounts: map[string]TokenRef{"acct1": {Account: "example", Set: "default"}},
		Items:    map[string]string{"v1/i1": "Item One", "v1/i1/f1": "Field One"},
	}
	if err := s.SetNames(nc); err != nil {
		t.Fatal(err)
	}
	got := open(t, dir).Names()
	if got.Vaults["v1"] != "Vault One" || got.Accounts["acct1"] != (TokenRef{Account: "example", Set: "default"}) ||
		got.Items["v1/i1/f1"] != "Field One" || len(got.Items) != 2 {
		t.Fatalf("Names() = %+v", got)
	}
}

func TestGettersReturnCopies(t *testing.T) {
	s := open(t, t.TempDir())
	_ = s.Approve(Approval{Project: "p", Ref: "r", Account: "orig"})
	_ = s.AddPasskey(Passkey{ID: "k", PublicKeySPKI: []byte{1, 2}, PRF: map[string]bool{"ios": true}})
	pend, _ := s.AddPending(Pending{Kind: "ref", Project: "p", Ref: "r"})
	_ = s.SetNames(NameCache{Vaults: map[string]string{"v": "n"}})

	s.Approvals()[0].Account = "mutated"
	pk := s.Passkeys()[0]
	pk.PublicKeySPKI[0] = 99
	pk.PRF["ios"] = false
	pk.PRF["macos"] = true
	s.Pending()[0].Reason = "modified"
	pend.Reason = "modified"
	_ = pend // AddPending returns a value
	nc := s.Names()
	nc.Vaults["v"] = "mutated"
	nc.Vaults["x"] = "y"

	if got := s.Approvals()[0].Account; got != "orig" {
		t.Fatalf("approval mutated: %q", got)
	}
	pk = s.Passkeys()[0]
	if pk.PublicKeySPKI[0] != 1 || !pk.PRF["ios"] || pk.PRF["macos"] {
		t.Fatalf("passkey mutated: %+v", pk)
	}
	if got := s.Pending()[0].Reason; got != "" {
		t.Fatalf("pending hash mutated: %v", got)
	}
	if got := s.Names(); got.Vaults["v"] != "n" || len(got.Vaults) != 1 {
		t.Fatalf("names mutated: %+v", got)
	}
	// inputs are copied on the way in as well
	in := NameCache{Vaults: map[string]string{"v": "n"}}
	_ = s.SetNames(in)
	in.Vaults["v"] = "changed"
	if s.Names().Vaults["v"] != "n" {
		t.Fatal("SetNames kept caller's map")
	}
}

func TestConcurrentUse(t *testing.T) {
	s := open(t, t.TempDir())
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func(i int) {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 10; j++ {
				_, _ = s.AddPending(Pending{Kind: "ref", Project: "p", Ref: "r"})
				_ = s.Approve(Approval{Project: "p", Ref: "r"})
				_ = s.Approvals()
				_ = s.Pending()
			}
		}(i)
	}
	for i := 0; i < 8; i++ {
		<-done
	}
	if p := s.Pending(); len(p) != 1 || p[0].Count != 80 {
		t.Fatalf("pending = %+v", p)
	}
}

func TestPendingDedupKeepsSensitiveAndNewest(t *testing.T) {
	s := open(t, t.TempDir())
	newer := time.Now()
	row, err := s.AddPending(Pending{Kind: KindRef, Project: "example", Ref: "ref", Last: newer, Reason: "newer"})
	if err != nil {
		t.Fatal(err)
	}
	merged, err := s.AddPending(Pending{Kind: KindRef, Project: "example", Ref: "ref", Last: newer.Add(-time.Minute), Reason: "older", Sensitive: true})
	if err != nil {
		t.Fatal(err)
	}
	if merged.ID != row.ID || merged.Count != 2 || !merged.Last.Equal(newer) || merged.Reason != "newer" || !merged.Sensitive {
		t.Fatalf("incorrect merge: %#v", merged)
	}
	merged, err = s.AddPending(Pending{Kind: KindRef, Project: "example", Ref: "ref", Last: newer.Add(time.Minute)})
	if err != nil || !merged.Sensitive || !merged.Last.Equal(newer.Add(time.Minute)) {
		t.Fatalf("incorrect subsequent merge: %#v, %v", merged, err)
	}
}

func TestDecisionBatchRejectsStaleRows(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	p, err := s.AddPending(Pending{Kind: KindRef, Project: "example", Ref: "ref", DenyKey: "vault/item"})
	if err != nil {
		t.Fatal(err)
	}
	for _, cooldown := range []time.Duration{0, time.Minute} {
		if err := s.ResolvePending([]string{p.ID, "missing"}, []Approval{{Project: p.Project, Ref: p.Ref}}, cooldown); err == nil {
			t.Fatal("accepted stale pending selection")
		}
		if len(s.Pending()) != 1 || s.IsApproved(p.Project, p.Ref) || !s.DeniedUntil(p.Project, p.DenyKey).IsZero() {
			t.Fatal("partial pending decision")
		}
	}
	if err := s.ResolvePending([]string{p.ID}, nil, time.Minute); err != nil {
		t.Fatal(err)
	}
	s = open(t, dir)
	if len(s.Pending()) != 0 || s.DeniedUntil(p.Project, p.DenyKey).IsZero() {
		t.Fatal("denial did not persist atomically")
	}
}

// Two git-sign rows for one item and one tag, asked by different origins,
// stay separate: approving one must not serve the other.
func TestSamePendingOrigin(t *testing.T) {
	row := func(origin string) Pending {
		return Pending{Kind: KindAction, Action: "git-sign tags", Digest: "abc", Origin: origin}
	}
	if !samePending(row(""), row("")) || !samePending(row("mac-dev"), row("mac-dev")) {
		t.Error("rows from the same origin do not merge")
	}
	if samePending(row(""), row("mac-dev")) || samePending(row("mac-dev"), row("mac-two")) {
		t.Error("rows from different origins merged")
	}
}

// RefreshDisplays keeps a cached label when a lookup found none, unless
// the key is in drop.
func TestRefreshDisplaysDrop(t *testing.T) {
	s := open(t, t.TempDir())
	targets := map[string]Approval{"a": {Ref: "op://a/b/c"}, "b": {Ref: "op://a/b/d"}}
	if err := s.RefreshDisplays(targets, map[string]string{"a": "A", "b": "B"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.RefreshDisplays(targets, map[string]string{}, map[string]bool{"a": true}); err != nil {
		t.Fatal(err)
	}
	got := s.DisplayNames()
	if got["a"] != "" || got["b"] != "B" {
		t.Fatalf("after drop: %v", got)
	}
}
