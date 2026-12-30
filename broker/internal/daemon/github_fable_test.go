package daemon

import (
	"strings"
	"testing"

	"github.com/dszp/agent-gate/broker/internal/store"
)

// Approving for a minter re-pointed since its last good verification
// verifies it again first: here the new installation does not exist, so
// the approval is refused and nothing is recorded.
func TestGHApprovalReverifiesRepointedMinter(t *testing.T) {
	f, _ := ghScopeFixture(t, ghProjectScope)
	moved := strings.Replace(ghItems, "installation_id = 12345678", "installation_id = 12345679", 1)
	putFile(t, f.items, moved, 0600)
	if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	before := len(eventsOf(t, f, "gh-minter-verify"))
	wantWord(t, ghToken(f), "not_approved")
	err := ghApply(f, f.key(), nil, ghDecision(ghRows(f, store.KindGHScope)[0]))
	if err == nil {
		t.Fatal("approved for a minter verified against another installation")
	}
	if n := len(eventsOf(t, f, "gh-minter-verify")) - before; n != 1 {
		t.Fatalf("%d verifications at approval, want 1", n)
	}
	if s := f.b.store.GH().Scopes; len(s) != 0 {
		t.Fatalf("a scope was recorded: %+v", s)
	}
}

// The credential helper asking for a repository the manifest's scope does
// not reach is refused without queueing a scope approval that could not
// serve it; one the scope reaches still queues.
func TestGHHelperUncoveredRepoQueuesNothing(t *testing.T) {
	f, _ := ghScopeFixture(t, ghProjectScope)
	wantWord(t, ghToken(f, "repo", ghAccount+"/not-covered"), "not_approved")
	wantWord(t, ghToken(f, "repo", "another-account/"+ghRepo), "not_approved")
	if rows := ghRows(f, store.KindGHScope); len(rows) != 0 {
		t.Fatalf("an uncovered repository queued %d scope requests", len(rows))
	}
	wantWord(t, ghToken(f, "repo", ghAccount+"/"+ghRepo), "not_approved")
	if rows := ghRows(f, store.KindGHScope); len(rows) != 1 {
		t.Fatalf("a covered repository queued %d scope requests, want 1", len(rows))
	}
}
