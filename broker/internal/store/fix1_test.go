package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPendingCapacityPreservesAdminAdmissionAndDuplicateOwnerMetadata(t *testing.T) {
	s := open(t, t.TempDir())
	owner, err := s.AddPending(Pending{Kind: KindAction, Ref: "canonical", Action: "read canonical", Reason: "owner", DenyKey: "original", Waiting: 1})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 19; i++ {
		if _, err := s.AddPending(Pending{Kind: KindRef, Ref: fmt.Sprint(i)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.AddPending(Pending{Kind: KindRef, Ref: "overflow"}); !errors.Is(err, ErrPendingFull) {
		t.Fatalf("per-project capacity: %v", err)
	}
	row, err := s.AddPending(Pending{Kind: KindAction, Ref: "canonical", Action: "read canonical", Reason: "duplicate", DenyKey: "replacement", Waiting: 1})
	if err != nil || row.ID != owner.ID || row.Reason != owner.Reason || row.DenyKey != owner.DenyKey || row.Count != 2 {
		t.Fatalf("duplicate changed live approval: %+v, %v", row, err)
	}
	if _, err := s.AddPending(Pending{ID: "admin-empty-project", Kind: KindAction, Admin: &AdminApproval{}}); err != nil {
		t.Fatalf("project-less backlog blocked admin approval: %v", err)
	}
	for i := 0; i < 180; i++ {
		if _, err := s.AddPending(Pending{Kind: KindRef, Project: fmt.Sprint(i / 20), Ref: fmt.Sprint(i)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.AddPending(Pending{Kind: KindRef, Project: "new", Ref: "overflow"}); !errors.Is(err, ErrPendingFull) {
		t.Fatalf("total capacity: %v", err)
	}
	if _, err := s.AddPending(Pending{ID: "admin-full-queue", Kind: KindAction, Admin: &AdminApproval{}}); err != nil {
		t.Fatalf("full agent backlog blocked admin approval: %v", err)
	}
}

func TestConsumeAdminWithholdsSuccessOnDirectorySyncFailure(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	row, err := s.AddPending(Pending{Kind: KindAction, Admin: &AdminApproval{Status: AdminApproved}})
	if err != nil {
		t.Fatal(err)
	}
	ioErr := errors.New("directory sync failed")
	s.syncDirectory = func(*os.File) error { return ioErr }
	published, err := s.ConsumeAdmin(row.ID)
	if !published || !errors.Is(err, ioErr) {
		t.Fatalf("consume should withhold success for a published but uncertain snapshot: %t, %v", published, err)
	}
	if len(s.AdminRequests()) != 0 || len(open(t, dir).AdminRequests()) != 0 {
		t.Fatal("memory and the visible directory entry diverged")
	}
	if _, err := s.ConsumeAdmin(row.ID); err == nil {
		t.Fatal("same process allowed redemption again")
	}
}

func TestDenyLegacyPendingBackfillsCooldown(t *testing.T) {
	dir := t.TempDir()
	vault := "aaaaaaaaaaaaaaaaaaaaaaaaaa"
	item := "bbbbbbbbbbbbbbbbbbbbbbbbbb"
	old := fmt.Sprintf(`[{"ID":"legacy","Kind":"ref","Project":"example","Ref":"op://%s/%s/password"}]`, vault, item)
	if err := os.WriteFile(filepath.Join(dir, filePending), []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	s := open(t, dir)
	if err := s.ResolvePending([]string{"legacy"}, nil, time.Minute); err != nil {
		t.Fatal(err)
	}
	if !open(t, dir).DeniedUntil("example", vault+"/"+item).After(time.Now()) {
		t.Fatal("denying a recoverable legacy ref did not apply cooldown")
	}
}

// The project-less cap of 20 is per origin: a remote filling it does not
// refuse this host's project-less rows, and the reverse.
func TestProjectlessCapacityPerOrigin(t *testing.T) {
	s := open(t, t.TempDir())
	for i := 0; i < 20; i++ {
		if _, err := s.AddPending(Pending{Kind: KindAction, Action: fmt.Sprint("read ", i), Origin: "mac-dev"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.AddPending(Pending{Kind: KindAction, Action: "read overflow", Origin: "mac-dev"}); !errors.Is(err, ErrPendingFull) {
		t.Fatalf("remote's own cap: %v", err)
	}
	if _, err := s.AddPending(Pending{Kind: KindAction, Action: "read local"}); err != nil {
		t.Fatalf("a remote's full queue refused a local row: %v", err)
	}
	if _, err := s.AddPending(Pending{Kind: KindAction, Action: "read other", Origin: "build-2"}); err != nil {
		t.Fatalf("one remote's full queue refused another's row: %v", err)
	}
}
