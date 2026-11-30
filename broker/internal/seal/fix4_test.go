package seal

import (
	"errors"
	"os"
	"testing"
)

func TestCompleteRequirePRFResumesAPartialTransition(t *testing.T) {
	s, dir := openStore(t)
	// The marker was renamed into place, then the transition stopped before
	// either machine recovery file was removed.
	if err := os.WriteFile(s.path(requirePRFFile), nil, fileMode); err != nil {
		t.Fatal(err)
	}
	injected := errors.New("injected directory sync failure")
	s.syncStoreDir = func(string) error { return injected }
	if _, err := s.CompleteRequirePRF(); !errors.Is(err, injected) {
		t.Fatalf("unsynced marker reported complete: %v", err)
	}
	s.syncStoreDir = syncDir
	// A machine key that cannot be shredded must not report success.
	if err := os.Remove(s.path(machineKeyFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(s.path(machineKeyFile), dirMode); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CompleteRequirePRF(); err == nil {
		t.Fatal("transition with a surviving machine key reported complete")
	}
	if err := os.Remove(s.path(machineKeyFile)); err != nil {
		t.Fatal(err)
	}
	if done, err := s.CompleteRequirePRF(); err != nil || !done {
		t.Fatalf("first verified completion: done=%v err=%v", done, err)
	}
	if done, err := s.CompleteRequirePRF(); err != nil || done {
		t.Fatalf("repeat completion: done=%v err=%v", done, err)
	}
	for _, p := range []string{s.path(machineKeyFile), s.wrapPath(machineWrapName)} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s survived the transition: %v", p, err)
		}
	}
	if _, err := Open(dir); err != nil {
		t.Fatal(err)
	}
}

func TestCheckPRFWrapProvesTheWrapWithoutLoadingTheKey(t *testing.T) {
	s, _ := openStore(t)
	unlockMachine(t, s)
	if err := s.AddPRFWrap("cred-a", prfBytes(1)); err != nil {
		t.Fatal(err)
	}
	s.Lock()
	if err := s.CheckPRFWrap("cred-a", prfBytes(1)); err != nil {
		t.Fatalf("matching PRF output rejected: %v", err)
	}
	if s.Unlocked() {
		t.Fatal("checking a wrap loaded the data key")
	}
	if err := s.CheckPRFWrap("cred-a", prfBytes(2)); err == nil {
		t.Fatal("wrong PRF output accepted")
	}
	if err := s.CheckPRFWrap("cred-b", prfBytes(1)); err == nil {
		t.Fatal("credential without a wrap accepted")
	}
}

func TestSweepDefersCleanupWhenRegisteredWrapsAreUnproven(t *testing.T) {
	s, _ := openStore(t)
	unlockMachine(t, s)
	for id, b := range map[string]byte{"cred-a": 1, "cred-b": 2} {
		if err := s.AddPRFWrap(id, prfBytes(b)); err != nil {
			t.Fatal(err)
		}
	}
	proofB := s.PRFWrapFingerprint("cred-b")
	// A partial restore registers B with a corrupt wrap of the right length;
	// A's usable wrap is orphaned.
	corrupt := make([]byte, 12+keyLen+16)
	if err := os.WriteFile(s.wrapPath(prfWrapName("cred-b")), corrupt, fileMode); err != nil {
		t.Fatal(err)
	}
	for _, proofs := range []map[string]string{{"cred-b": proofB}, {"cred-b": ""}} {
		deferred, err := s.SweepPRFWraps(proofs)
		if err != nil || !deferred {
			t.Fatalf("inconsistent state was swept: deferred=%v err=%v", deferred, err)
		}
		if s.PRFWrapFingerprint("cred-a") == "" {
			t.Fatal("sweep deleted the last usable wrap")
		}
	}
	// With B's wrap matching its durable proof, A's orphan is removed.
	if err := s.AddPRFWrap("cred-b", prfBytes(2)); err != nil {
		t.Fatal(err)
	}
	deferred, err := s.SweepPRFWraps(map[string]string{"cred-b": s.PRFWrapFingerprint("cred-b")})
	if err != nil || deferred || s.PRFWrapFingerprint("cred-a") != "" {
		t.Fatalf("consistent sweep: deferred=%v err=%v orphan=%q", deferred, err, s.PRFWrapFingerprint("cred-a"))
	}
}

func TestHasReportsAnEnrolledValueWhileLocked(t *testing.T) {
	s, _ := openStore(t)
	unlockMachine(t, s)
	if err := s.Put("project", []byte("example")); err != nil {
		t.Fatal(err)
	}
	s.Lock()
	if !s.Has("project") || s.Has("sensitive") || s.Has("../x") {
		t.Fatal("Has misreports enrolled values")
	}
}

func TestOpenReportsResumedRequirePRF(t *testing.T) {
	s, dir := openStore(t)
	if err := os.WriteFile(s.path(requirePRFFile), nil, fileMode); err != nil {
		t.Fatal(err)
	}
	resumed, err := Open(dir)
	if err != nil || !resumed.ResumedRequirePRF() {
		t.Fatalf("interrupted transition not reported: %v", err)
	}
	if done, err := resumed.CompleteRequirePRF(); err != nil || done {
		t.Fatalf("completion reported twice: done=%v err=%v", done, err)
	}
	again, err := Open(dir)
	if err != nil || again.ResumedRequirePRF() {
		t.Fatalf("finished transition reported as resumed: %v", err)
	}
}
