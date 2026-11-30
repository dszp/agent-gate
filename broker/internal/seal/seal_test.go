package seal

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func openStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "sealed")
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return s, dir
}

func unlockMachine(t *testing.T, s *Store) {
	t.Helper()
	if err := s.Unlock(nil, ""); err != nil {
		t.Fatalf("Unlock(machine): %v", err)
	}
}

func prfBytes(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

// unlockViaPRF adds a PRF wrap to an unlocked store, then re-unlocks through it.
func unlockViaPRF(t *testing.T, s *Store, credID string, prf []byte) {
	t.Helper()
	if err := s.AddPRFWrap(credID, prf); err != nil {
		t.Fatalf("AddPRFWrap: %v", err)
	}
	s.Lock()
	if err := s.Unlock(prf, credID); err != nil {
		t.Fatalf("Unlock(prf): %v", err)
	}
}

func TestPutGetRoundTripMachine(t *testing.T) {
	s, dir := openStore(t)
	unlockMachine(t, s)
	if err := s.Put("tok.one", []byte("secret-value")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, err := s.Get("tok.one")
	if err != nil || string(got) != "secret-value" {
		t.Fatalf("Get = %q, %v", got, err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "values", "tok.one.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("secret-value")) {
		t.Fatal("plaintext found on disk")
	}
	// A reopened store unlocked via the machine wrap reads the same value.
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	unlockMachine(t, s2)
	if got, err := s2.Get("tok.one"); err != nil || string(got) != "secret-value" {
		t.Fatalf("reopen Get = %q, %v", got, err)
	}
}

func TestStartsLockedAndGetWhileLockedErrLocked(t *testing.T) {
	s, _ := openStore(t)
	if _, err := s.Get("x"); !errors.Is(err, ErrLocked) {
		t.Fatalf("fresh store Get err = %v, want ErrLocked", err)
	}
	if err := s.Put("x", []byte("v")); !errors.Is(err, ErrLocked) {
		t.Fatalf("Put err = %v, want ErrLocked", err)
	}
	unlockMachine(t, s)
	if err := s.Put("x", []byte("v")); err != nil {
		t.Fatal(err)
	}
	s.Lock()
	s.Lock() // second call is safe
	if _, err := s.Get("x"); !errors.Is(err, ErrLocked) {
		t.Fatalf("after Lock err = %v, want ErrLocked", err)
	}
}

func TestGetWhileLockedErrLocked(t *testing.T) { TestStartsLockedAndGetWhileLockedErrLocked(t) }

func TestPRFWrapUnlocks(t *testing.T) {
	s, dir := openStore(t)
	if err := s.AddPRFWrap("cred_A-1", prfBytes(1)); !errors.Is(err, ErrLocked) {
		t.Fatalf("AddPRFWrap while locked = %v, want ErrLocked", err)
	}
	unlockMachine(t, s)
	if err := s.Put("v", []byte("data")); err != nil {
		t.Fatal(err)
	}
	if err := s.AddPRFWrap("cred_A-1", prfBytes(1)); err != nil {
		t.Fatalf("AddPRFWrap: %v", err)
	}
	s.Lock()
	if err := s.Unlock(prfBytes(2), "cred_A-1"); err == nil {
		t.Fatal("wrong PRF unlocked")
	}
	if _, err := s.Get("v"); !errors.Is(err, ErrLocked) {
		t.Fatalf("data key loaded after failed unlock: %v", err)
	}
	if err := s.Unlock(prfBytes(1), "unknown"); err == nil {
		t.Fatal("unknown credID unlocked")
	}
	if err := s.Unlock(prfBytes(1), "cred_A-1"); err != nil {
		t.Fatalf("PRF unlock: %v", err)
	}
	if got, err := s.Get("v"); err != nil || string(got) != "data" {
		t.Fatalf("Get = %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "wraps", "prf-cred_A-1.bin")); err != nil {
		t.Fatal(err)
	}
}

func TestInvalidNamesAndCredIDs(t *testing.T) {
	s, _ := openStore(t)
	unlockMachine(t, s)
	for _, n := range []string{"", "../x", "A", "a/b", ".a", "-a", string(bytes.Repeat([]byte("a"), 65))} {
		if err := s.Put(n, []byte("v")); !errors.Is(err, ErrInvalidName) {
			t.Errorf("Put(%q) = %v, want ErrInvalidName", n, err)
		}
		if _, err := s.Get(n); !errors.Is(err, ErrInvalidName) && !errors.Is(err, ErrLocked) {
			t.Errorf("Get(%q) = %v", n, err)
		}
		if err := s.PutAlways(n, []byte("v")); !errors.Is(err, ErrInvalidName) {
			t.Errorf("PutAlways(%q) = %v, want ErrInvalidName", n, err)
		}
	}
	for _, c := range []string{"", "../x", "a/b", "a.b", "machine/../x", string(bytes.Repeat([]byte("a"), 341))} {
		if err := s.AddPRFWrap(c, prfBytes(1)); !errors.Is(err, ErrInvalidCredID) {
			t.Errorf("AddPRFWrap(%q) = %v, want ErrInvalidCredID", c, err)
		}
	}
	if err := s.Unlock(prfBytes(1), "../x"); !errors.Is(err, ErrInvalidCredID) {
		t.Errorf("Unlock bad credID = %v", err)
	}
	if _, err := s.Get("missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get missing = %v, want ErrNotFound", err)
	}
}

func TestRequirePRFRefusedWithoutEvidence(t *testing.T) {
	s, dir := openStore(t)
	unlockMachine(t, s)
	unlockViaPRF(t, s, "c1", prfBytes(1))
	for _, ev := range []PRFEvidence{{}, {IOS: true}, {MacOS: true}} {
		if err := s.RequirePRF(ev); err == nil {
			t.Fatalf("RequirePRF(%+v) succeeded", ev)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "machine.key")); err != nil {
		t.Fatalf("machine.key missing after refused RequirePRF: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "wraps", "machine.bin")); err != nil {
		t.Fatalf("machine wrap missing after refused RequirePRF: %v", err)
	}
}

func TestRequirePRFRefusedWhenUnlockedViaMachine(t *testing.T) {
	s, dir := openStore(t)
	unlockMachine(t, s)
	if err := s.RequirePRF(PRFEvidence{IOS: true, MacOS: true}); err == nil {
		t.Fatal("RequirePRF succeeded with no PRF wrap")
	}
	if err := s.AddPRFWrap("c1", prfBytes(1)); err != nil {
		t.Fatal(err)
	}
	if err := s.RequirePRF(PRFEvidence{IOS: true, MacOS: true}); err == nil {
		t.Fatal("RequirePRF succeeded while unlocked via machine wrap")
	}
	// Locked: also refused.
	s.Lock()
	if err := s.RequirePRF(PRFEvidence{IOS: true, MacOS: true}); err == nil {
		t.Fatal("RequirePRF succeeded while locked")
	}
	// Lock clears the PRF-unlock record: machine re-unlock is refused again.
	if err := s.Unlock(prfBytes(1), "c1"); err != nil {
		t.Fatal(err)
	}
	s.Lock()
	unlockMachine(t, s)
	if err := s.RequirePRF(PRFEvidence{IOS: true, MacOS: true}); err == nil {
		t.Fatal("RequirePRF succeeded after PRF unlock was cleared by Lock")
	}
	for _, f := range []string{"machine.key", filepath.Join("wraps", "machine.bin")} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRequirePRFRemovesMachine(t *testing.T) {
	s, dir := openStore(t)
	unlockMachine(t, s)
	if err := s.Put("v", []byte("data")); err != nil {
		t.Fatal(err)
	}
	unlockViaPRF(t, s, "c1", prfBytes(7))
	if err := s.RequirePRF(PRFEvidence{IOS: true, MacOS: true}); err != nil {
		t.Fatalf("RequirePRF: %v", err)
	}
	s.Lock()
	if err := s.Unlock(nil, ""); err == nil {
		t.Fatal("machine unlock still works")
	}
	for _, p := range []string{"machine.key", filepath.Join("wraps", "machine.bin")} {
		if _, err := os.Stat(filepath.Join(dir, p)); !os.IsNotExist(err) {
			t.Fatalf("%s still present: %v", p, err)
		}
	}
	if err := s.Unlock(prfBytes(7), "c1"); err != nil {
		t.Fatalf("PRF unlock: %v", err)
	}
	if got, err := s.Get("v"); err != nil || string(got) != "data" {
		t.Fatalf("Get = %q, %v", got, err)
	}
	// A fresh Open must not recreate the machine key or wrap.
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "machine.key")); !os.IsNotExist(err) {
		t.Fatalf("Open recreated machine.key: %v", err)
	}
	if err := s2.Unlock(nil, ""); err == nil {
		t.Fatal("machine unlock works after reopen")
	}
	if err := s2.Unlock(prfBytes(7), "c1"); err != nil {
		t.Fatalf("PRF unlock after reopen: %v", err)
	}
}

func TestFilesAre0600(t *testing.T) {
	s, dir := openStore(t)
	unlockMachine(t, s)
	if err := s.Put("v", []byte("d")); err != nil {
		t.Fatal(err)
	}
	if err := s.PutAlways("pushover", []byte("p")); err != nil {
		t.Fatal(err)
	}
	unlockViaPRF(t, s, "c1", prfBytes(1))
	if err := s.RequirePRF(PRFEvidence{IOS: true, MacOS: true}); err != nil {
		t.Fatal(err)
	}
	n := 0
	err := filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		n++
		want := os.FileMode(0o600)
		if fi.IsDir() {
			want = 0o700
		}
		if got := fi.Mode().Perm(); got != want {
			t.Errorf("%s mode %v, want %v", p, got, want)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n < 8 {
		t.Fatalf("walked only %d entries", n)
	}
	// No temp files left behind.
	matches, _ := filepath.Glob(filepath.Join(dir, "*", ".tmp-*"))
	if len(matches) != 0 {
		t.Fatalf("leftover temp files: %v", matches)
	}
}

func TestTamperedCiphertextFails(t *testing.T) {
	s, dir := openStore(t)
	unlockMachine(t, s)
	if err := s.Put("v", []byte("data")); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "values", "v.bin")
	raw, _ := os.ReadFile(p)
	raw[len(raw)-1] ^= 1
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get("v"); err == nil {
		t.Fatal("tampered value decrypted")
	}
	if err := os.WriteFile(p, raw[:5], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get("v"); err == nil {
		t.Fatal("truncated value decrypted")
	}
	// Tampered wrap fails unlock.
	wp := filepath.Join(dir, "wraps", "machine.bin")
	w, _ := os.ReadFile(wp)
	w[20] ^= 1
	os.WriteFile(wp, w, 0o600)
	s.Lock()
	if err := s.Unlock(nil, ""); err == nil {
		t.Fatal("tampered wrap unlocked")
	}
}

func TestRenamedValueFileFailsToDecrypt(t *testing.T) {
	s, dir := openStore(t)
	unlockMachine(t, s)
	if err := s.Put("alpha", []byte("A")); err != nil {
		t.Fatal(err)
	}
	if err := s.Put("beta", []byte("B")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "values", "alpha.bin"), filepath.Join(dir, "values", "beta.bin")); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Get("beta"); err == nil {
		t.Fatalf("swapped file decrypted under another name: %q", got)
	}
}

func TestAlwaysReadableWhileLockedAndAfterRequirePRF(t *testing.T) {
	s, dir := openStore(t)
	if err := s.PutAlways("pushover", []byte("po-token")); err != nil {
		t.Fatalf("PutAlways while locked: %v", err)
	}
	if got, err := s.GetAlways("pushover"); err != nil || string(got) != "po-token" {
		t.Fatalf("GetAlways locked = %q, %v", got, err)
	}
	if _, err := s.GetAlways("nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetAlways missing = %v", err)
	}
	unlockMachine(t, s)
	unlockViaPRF(t, s, "c1", prfBytes(3))
	if err := s.RequirePRF(PRFEvidence{IOS: true, MacOS: true}); err != nil {
		t.Fatal(err)
	}
	s.Lock()
	if got, err := s.GetAlways("pushover"); err != nil || string(got) != "po-token" {
		t.Fatalf("GetAlways after RequirePRF = %q, %v", got, err)
	}
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s2.GetAlways("pushover"); err != nil || string(got) != "po-token" {
		t.Fatalf("GetAlways after reopen = %q, %v", got, err)
	}
	// always/ and values/ are bound to distinct contexts.
	raw, _ := os.ReadFile(filepath.Join(dir, "always", "pushover.bin"))
	if err := os.MkdirAll(filepath.Join(dir, "values"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "values", "pushover.bin"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s2.Unlock(prfBytes(3), "c1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Get("pushover"); err == nil {
		t.Fatal("always ciphertext decrypted as a value")
	}
}

func TestLockZeroesDataKey(t *testing.T) {
	s, _ := openStore(t)
	unlockMachine(t, s)
	s.mu.Lock()
	key := s.dataKey
	s.mu.Unlock()
	if len(key) != 32 {
		t.Fatalf("data key len %d", len(key))
	}
	s.Lock()
	if !bytes.Equal(key, make([]byte, 32)) {
		t.Fatal("data key bytes not zeroed")
	}
	if s.dataKey != nil {
		t.Fatal("reference not dropped")
	}
}

func TestConcurrentPutGetLock(t *testing.T) {
	s, _ := openStore(t)
	unlockMachine(t, s)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			name := fmt.Sprintf("n%d", i)
			for j := 0; j < 20; j++ {
				if err := s.Put(name, []byte("v")); err != nil && !errors.Is(err, ErrLocked) {
					t.Errorf("Put: %v", err)
				}
				if _, err := s.Get(name); err != nil && !errors.Is(err, ErrLocked) {
					t.Errorf("Get: %v", err)
				}
				if i == 0 && j == 10 {
					s.Lock()
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestCredIDMachineCannotTouchMachineWrap(t *testing.T) {
	s, dir := openStore(t)
	unlockMachine(t, s)
	mp := filepath.Join(dir, "wraps", "machine.bin")
	before, _ := os.ReadFile(mp)
	if err := s.AddPRFWrap("machine", prfBytes(4)); err != nil {
		t.Fatalf("AddPRFWrap(machine): %v", err)
	}
	after, _ := os.ReadFile(mp)
	if !bytes.Equal(before, after) {
		t.Fatal("credID \"machine\" overwrote the machine wrap")
	}
	if _, err := os.Stat(filepath.Join(dir, "wraps", "prf-machine.bin")); err != nil {
		t.Fatal(err)
	}
	s.Lock()
	unlockMachine(t, s) // machine wrap still intact
	s.Lock()
	if err := s.Unlock(prfBytes(4), "machine"); err != nil {
		t.Fatalf("PRF unlock with credID machine: %v", err)
	}
	if err := s.RequirePRF(PRFEvidence{IOS: true, MacOS: true}); err != nil {
		t.Fatalf("RequirePRF: %v", err)
	}
	// The PRF wrap named "machine" survives the shredding of the machine wrap.
	s.Lock()
	if err := s.Unlock(prfBytes(4), "machine"); err != nil {
		t.Fatalf("PRF wrap lost after RequirePRF: %v", err)
	}
}

func TestPRFWrapBoundToCredID(t *testing.T) {
	s, dir := openStore(t)
	unlockMachine(t, s)
	if err := s.AddPRFWrap("a", prfBytes(5)); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "wraps", "prf-a.bin"))
	if err := os.WriteFile(filepath.Join(dir, "wraps", "prf-b.bin"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	s.Lock()
	if err := s.Unlock(prfBytes(5), "b"); err == nil {
		t.Fatal("wrap copied to another credID unlocked")
	}
}

func TestPRFLengthEnforced(t *testing.T) {
	s, _ := openStore(t)
	unlockMachine(t, s)
	for _, n := range []int{0, 1, 31, 33, 64} {
		prf := bytes.Repeat([]byte{9}, n)
		if err := s.AddPRFWrap("c1", prf); !errors.Is(err, ErrInvalidPRF) {
			t.Errorf("AddPRFWrap len %d = %v, want ErrInvalidPRF", n, err)
		}
		if n > 0 {
			if err := s.Unlock(prf, "c1"); !errors.Is(err, ErrInvalidPRF) {
				t.Errorf("Unlock len %d = %v, want ErrInvalidPRF", n, err)
			}
		}
	}
	if err := s.Unlock([]byte{}, "c1"); !errors.Is(err, ErrInvalidPRF) {
		t.Errorf("Unlock empty = %v", err)
	}
}

func TestOpenFailsClosedOnMarkerStatError(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sealed")
	if _, err := Open(dir); err != nil {
		t.Fatal(err)
	}
	// A symlink loop makes Stat fail with ELOOP (not ErrNotExist), even as root.
	if err := os.Symlink("require-prf", filepath.Join(dir, "require-prf")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("Open succeeded although the marker could not be checked")
	}
	if _, err := os.Stat(filepath.Join(dir, "machine.key")); err != nil {
		t.Fatalf("machine.key disturbed: %v", err)
	}
}

func TestOpenRefusesToRekeyWithValuesButNoWraps(t *testing.T) {
	s, dir := openStore(t)
	unlockMachine(t, s)
	if err := s.Put("v", []byte("data")); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(dir, "wraps", "machine.bin"))
	os.Remove(filepath.Join(dir, "machine.key"))
	if _, err := Open(dir); err == nil {
		t.Fatal("Open re-keyed a store that has values but no wraps")
	}
	if _, err := os.Stat(filepath.Join(dir, "wraps", "machine.bin")); !os.IsNotExist(err) {
		t.Fatalf("machine wrap recreated: %v", err)
	}
}

func TestOpenRefusesToRecreateAlwaysKeyWithAlwaysData(t *testing.T) {
	s, dir := openStore(t)
	if err := s.PutAlways("pushover", []byte("p")); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(dir, "machine-always.key"))
	if _, err := Open(dir); err == nil {
		t.Fatal("Open recreated machine-always.key over existing always data")
	}
	if _, err := os.Stat(filepath.Join(dir, "machine-always.key")); !os.IsNotExist(err) {
		t.Fatalf("always key recreated: %v", err)
	}
}

func TestPRFWrapRetryRequiresDirectorySyncAfterFailedRenamePublication(t *testing.T) {
	s, _ := openStore(t)
	unlockMachine(t, s)
	injected := errors.New("injected wrap directory sync failure")
	s.syncWrapDir = func(string) error { return injected }
	prf := prfBytes(0x21)
	if err := s.AddPRFWrap("replacement", prf); !errors.Is(err, injected) {
		t.Fatalf("expected post-rename sync failure: %v", err)
	}
	visible := s.PRFWrapFingerprint("replacement")
	if visible == "" {
		t.Fatal("fault did not leave a visible wrap")
	}
	s.Lock()
	if err := s.UnlockWithPRF(prf, "replacement", false); err != nil {
		t.Fatalf("could not open the visible wrap on retry: %v", err)
	}
	if proof, err := s.SyncPRFWrap("replacement"); proof != "" || !errors.Is(err, injected) {
		t.Fatalf("unsynced wrap certified: proof=%q err=%v", proof, err)
	}
	s.syncWrapDir = syncDir
	if proof, err := s.SyncPRFWrap("replacement"); proof != visible || err != nil {
		t.Fatalf("durable proof does not identify the same wrap: proof=%q err=%v", proof, err)
	}
}
