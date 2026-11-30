package store

import (
	"path/filepath"
	"testing"
)

// The approval page is pinged after every committed change, including a new
// pending row and its removal.
func TestOnChangeAfterEveryCommittedWrite(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "state"))
	calls := 0
	s.SetOnChange(func() { calls++ })
	row, err := s.AddPending(Pending{Kind: KindRef, Project: "proj", Ref: "op://v/i/f"})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("after AddPending: %d calls", calls)
	}
	if err := s.RemovePending(row.ID); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("after RemovePending: %d calls", calls)
	}
	if err := s.AddPasskey(Passkey{ID: "pk"}); err != nil {
		t.Fatal(err)
	}
	if calls != 3 {
		t.Fatalf("after AddPasskey: %d calls", calls)
	}
}
