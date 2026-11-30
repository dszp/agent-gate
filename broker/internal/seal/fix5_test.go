package seal

import (
	"os"
	"testing"
)

// Codex Minor 1: an empty registry, or a proven wrap that is now missing,
// is inconsistent; Fable Minor 5: machine mode needs no proven survivor.
func TestSweepDefersOnlyForInconsistentOrLastKeyStates(t *testing.T) {
	setup := func(t *testing.T) *Store {
		s, _ := openStore(t)
		unlockMachine(t, s)
		for id, b := range map[string]byte{"orphan": 1, "kept": 2} {
			if err := s.AddPRFWrap(id, prfBytes(b)); err != nil {
				t.Fatal(err)
			}
		}
		return s
	}
	t.Run("empty registry", func(t *testing.T) {
		s := setup(t)
		if deferred, err := s.SweepPRFWraps(nil); err != nil || !deferred || s.PRFWrapFingerprint("orphan") == "" {
			t.Fatalf("deferred=%v err=%v", deferred, err)
		}
	})
	t.Run("proven wrap missing", func(t *testing.T) {
		s := setup(t)
		proofs := map[string]string{"kept": s.PRFWrapFingerprint("kept"), "gone": "recorded-proof"}
		if deferred, err := s.SweepPRFWraps(proofs); err != nil || !deferred || s.PRFWrapFingerprint("orphan") == "" {
			t.Fatalf("deferred=%v err=%v", deferred, err)
		}
	})
	t.Run("machine mode without a proven survivor", func(t *testing.T) {
		s := setup(t)
		if err := os.Remove(s.wrapPath(prfWrapName("kept"))); err != nil {
			t.Fatal(err)
		}
		if deferred, err := s.SweepPRFWraps(map[string]string{"kept": ""}); err != nil || deferred || s.PRFWrapFingerprint("orphan") != "" {
			t.Fatalf("machine-mode orphan kept: deferred=%v err=%v", deferred, err)
		}
	})
}
