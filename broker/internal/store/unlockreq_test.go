package store

import "testing"

func TestUnlockRequestsMergePerItemAndClear(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	a, err := s.AddPending(Pending{Kind: KindUnlock, Action: "unlock ssh-a", Reason: "first", DenyKey: "unlock ssh-a"})
	if err != nil {
		t.Fatal(err)
	}
	again, _ := s.AddPending(Pending{Kind: KindUnlock, Action: "unlock ssh-a", Reason: "second", DenyKey: "unlock ssh-a"})
	if again.ID != a.ID || again.Count != 2 || again.Reason != "second" {
		t.Fatalf("repeat request = %+v, want merged into %s with count 2 and the newer reason", again, a.ID)
	}
	b, _ := s.AddPending(Pending{Kind: KindUnlock, Action: "unlock vault", DenyKey: "unlock vault"})
	if b.ID == a.ID {
		t.Fatal("requests for different items merged")
	}
	ref, _ := s.AddPending(Pending{Kind: KindRef, Project: "p", Ref: "r"})

	removed, err := s.ClearUnlockRequests([]string{"ssh-a", "other"})
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 1 || removed[0] != a.ID {
		t.Fatalf("removed = %v, want [%s]", removed, a.ID)
	}
	left := map[string]bool{}
	for _, p := range open(t, dir).Pending() {
		left[p.ID] = true
	}
	if left[a.ID] || !left[b.ID] || !left[ref.ID] {
		t.Fatalf("after clear, pending = %v; want only %s and %s", left, b.ID, ref.ID)
	}
	if removed, _ := s.ClearUnlockRequests([]string{"ssh-a"}); len(removed) != 0 {
		t.Fatalf("second clear removed %v", removed)
	}
}
