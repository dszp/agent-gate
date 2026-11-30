package seal

import (
	"os"
	"testing"
)

// Final review I4: a machine wrap that machine.key no longer opens (a
// partial restore) is not recovery, so the sweep keeps an orphan PRF wrap
// that may be the last way into the store.
func TestSweepKeepsOrphanWhenMachineWrapDoesNotOpen(t *testing.T) {
	for _, tc := range []struct {
		name   string
		break_ func(t *testing.T, s *Store)
	}{
		{"machine key missing", func(t *testing.T, s *Store) {
			if err := os.Remove(s.path(machineKeyFile)); err != nil {
				t.Fatal(err)
			}
		}},
		{"machine key replaced", func(t *testing.T, s *Store) {
			if err := os.WriteFile(s.path(machineKeyFile), make([]byte, keyLen), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := openStore(t)
			unlockMachine(t, s)
			if err := s.AddPRFWrap("orphan", prfBytes(1)); err != nil {
				t.Fatal(err)
			}
			if err := s.AddPRFWrap("kept", prfBytes(2)); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(s.wrapPath(prfWrapName("kept"))); err != nil {
				t.Fatal(err)
			}
			tc.break_(t, s)
			deferred, err := s.SweepPRFWraps(map[string]string{"kept": ""})
			if err != nil || !deferred || s.PRFWrapFingerprint("orphan") == "" {
				t.Fatalf("deferred=%v err=%v orphan kept=%v", deferred, err, s.PRFWrapFingerprint("orphan") != "")
			}
		})
	}
}
