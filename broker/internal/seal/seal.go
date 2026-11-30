// Package seal encrypts opgate's long-lived secrets at rest.
//
// Layout under the store directory (dirs 0700, files 0600):
//
//	machine.key          32 random bytes; KEK for wraps/machine.bin; removed by RequirePRF
//	machine-always.key   32 random bytes; permanent; seals always/* only, never the data key
//	require-prf          empty marker; once present Open never recreates machine.key
//	wraps/machine.bin    data key sealed under machine.key
//	wraps/prf-<credID>.bin data key sealed under HKDF(PRF output) for one passkey credential
//	values/<name>.bin    secrets sealed under the data key
//	always/<name>.bin    secrets sealed under machine-always.key (readable while locked)
//
// Every ciphertext is AES-256-GCM with a fresh random 12-byte nonce prefixed
// to the output. The additional data is a fixed context string plus the
// logical name of the file, so a file moved onto another name or into another
// directory fails authentication. Random 96-bit nonces are safe here because
// each key seals a small number of messages (far below 2^32).
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

const (
	dirMode  = 0o700
	fileMode = 0o600
	keyLen   = 32

	machineKeyFile  = "machine.key"
	alwaysKeyFile   = "machine-always.key"
	requirePRFFile  = "require-prf"
	machineWrapName = "machine"
	prfKEKInfo      = "opgate prf kek v1"

	adWrap    = "opgate wrap v1|"
	adPRFWrap = "opgate prf wrap v1|"
	prfLen    = 32
	adValue   = "opgate value v1|"
	adAlways  = "opgate always v1|"
)

var (
	// ErrLocked means the data key is not loaded.
	ErrLocked = errors.New("seal: locked")
	// ErrNotFound means no sealed file exists under that name.
	ErrNotFound = errors.New("seal: not found")
	// ErrInvalidName means a value name failed validation.
	ErrInvalidName = errors.New("seal: invalid name")
	// ErrInvalidCredID means a credential ID failed validation.
	ErrInvalidCredID = errors.New("seal: invalid credential id")
	// ErrUnlockFailed covers an unknown credential and a wrong key alike.
	ErrUnlockFailed = errors.New("seal: unlock failed")
	// ErrInvalidPRF means a PRF output was not exactly 32 bytes.
	ErrInvalidPRF = errors.New("seal: prf output must be 32 bytes")
	// ErrRequirePRF means RequirePRF refused to remove the machine wrap.
	ErrRequirePRF = errors.New("seal: require-prf refused")

	nameRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	credIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,340}$`)
)

// PRFEvidence records which platforms have shown a working PRF unlock.
type PRFEvidence struct{ IOS, MacOS bool }

// Store is a directory of sealed secrets. It is safe for concurrent use.
type Store struct {
	dir string

	mu           sync.RWMutex
	dataKey      []byte // nil while locked
	prfUnlock    bool   // current unlock went through a PRF wrap; cleared by Lock
	alwaysKey    []byte
	syncWrapDir  func(string) error
	syncStoreDir func(string) error
	// prfComplete: a PRF-only transition was verified complete in this
	// process. resumedAtOpen: Open found an interrupted one and finished it.
	prfComplete, resumedAtOpen bool
}

// Open prepares dir, creating it on first use. A fresh store gets a data key
// and a machine wrap, then starts locked. Once require-prf is set, Open never
// recreates machine.key.
func Open(dir string) (*Store, error) {
	s := &Store{dir: dir, syncWrapDir: syncDir, syncStoreDir: syncDir}
	for _, d := range []string{dir, s.path("wraps"), s.path("values"), s.path("always")} {
		if err := os.MkdirAll(d, dirMode); err != nil {
			return nil, fmt.Errorf("seal: create %s: %w", filepath.Base(d), err)
		}
		if err := os.Chmod(d, dirMode); err != nil {
			return nil, fmt.Errorf("seal: chmod %s: %w", filepath.Base(d), err)
		}
	}

	ak, err := s.loadOrCreateAlwaysKey()
	if err != nil {
		return nil, err
	}
	s.alwaysKey = ak

	required, err := exists(s.path(requirePRFFile))
	if err != nil {
		return nil, fmt.Errorf("seal: check %s: %w", requirePRFFile, err)
	}
	if required {
		// Finish a RequirePRF that crashed part-way.
		interrupted := false
		for _, p := range []string{s.wrapPath(machineWrapName), s.path(machineKeyFile)} {
			if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
				interrupted = true
			}
		}
		if err := s.completeRequirePRF(); err != nil {
			return nil, err
		}
		s.resumedAtOpen = interrupted
		return s, nil
	}

	fresh, err := s.noWraps()
	if err != nil {
		return nil, err
	}
	if fresh {
		// A store with sealed data but no wraps is damaged; minting a new
		// data key would orphan that data and hide the damage.
		if has, err := dirHasEntries(s.path("values")); err != nil {
			return nil, err
		} else if has {
			return nil, errors.New("seal: values/ is non-empty but no wraps exist; refusing to re-key")
		}
		if err := s.initFresh(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// initFresh creates the data key and the machine wrap. The data key never
// leaves this function; the store stays locked.
func (s *Store) initFresh() error {
	mk := make([]byte, keyLen)
	dk := make([]byte, keyLen)
	defer zero(mk)
	defer zero(dk)
	if _, err := rand.Read(mk); err != nil {
		return fmt.Errorf("seal: random: %w", err)
	}
	if _, err := rand.Read(dk); err != nil {
		return fmt.Errorf("seal: random: %w", err)
	}
	// machine.key first: a crash before the wrap lands leaves a store that
	// looks fresh and is simply re-initialised.
	if err := writeAtomic(s.path(machineKeyFile), mk); err != nil {
		return err
	}
	blob, err := encrypt(mk, dk, adWrap+machineWrapName)
	if err != nil {
		return err
	}
	return writeAtomic(s.wrapPath(machineWrapName), blob)
}

// Unlock loads the data key. prf == nil with credID == "" uses the machine
// wrap; otherwise the KEK is derived from prf and the wrap for credID opens.
// On failure the previous lock state is unchanged.
func (s *Store) Unlock(prf []byte, credID string) error {
	var kek []byte
	var wrapName, ad string
	prfPath := false
	if prf == nil && credID == "" {
		mk, err := os.ReadFile(s.path(machineKeyFile))
		if err != nil {
			return ErrUnlockFailed
		}
		kek, wrapName, ad = mk, machineWrapName, adWrap+machineWrapName
	} else {
		if !credIDRE.MatchString(credID) {
			return ErrInvalidCredID
		}
		if len(prf) != prfLen {
			return ErrInvalidPRF
		}
		k, err := deriveKEK(prf)
		if err != nil {
			return err
		}
		kek, wrapName, ad, prfPath = k, prfWrapName(credID), adPRFWrap+credID, true
	}
	defer zero(kek)

	blob, err := os.ReadFile(s.wrapPath(wrapName))
	if err != nil {
		return ErrUnlockFailed
	}
	dk, err := decrypt(kek, blob, ad)
	if err != nil || len(dk) != keyLen {
		zero(dk)
		return ErrUnlockFailed
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	zero(s.dataKey)
	s.dataKey = dk
	s.prfUnlock = prfPath
	return nil
}

// Lock zeroes and drops the data key. It is safe to call repeatedly.
func (s *Store) Lock() {
	s.mu.Lock()
	defer s.mu.Unlock()
	zero(s.dataKey)
	s.dataKey = nil
	s.prfUnlock = false
}

// Put seals value under the data key as values/<name>.bin.
func (s *Store) Put(name string, value []byte) error {
	if !nameRE.MatchString(name) {
		return ErrInvalidName
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.dataKey == nil {
		return ErrLocked
	}
	blob, err := encrypt(s.dataKey, value, adValue+name)
	if err != nil {
		return err
	}
	return writeAtomic(s.path("values", name+".bin"), blob)
}

// Get returns the value stored under name, or ErrLocked.
func (s *Store) Get(name string) ([]byte, error) {
	if !nameRE.MatchString(name) {
		return nil, ErrInvalidName
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.dataKey == nil {
		return nil, ErrLocked
	}
	return openFile(s.path("values", name+".bin"), s.dataKey, adValue+name)
}

// PutAlways seals value under machine-always.key as always/<name>.bin. It
// works while locked and survives RequirePRF; use it only for material the
// daemon must reach unattended (the Pushover token).
func (s *Store) PutAlways(name string, value []byte) error {
	if !nameRE.MatchString(name) {
		return ErrInvalidName
	}
	blob, err := encrypt(s.alwaysKey, value, adAlways+name)
	if err != nil {
		return err
	}
	return writeAtomic(s.path("always", name+".bin"), blob)
}

// GetAlways reads a value written by PutAlways.
func (s *Store) GetAlways(name string) ([]byte, error) {
	if !nameRE.MatchString(name) {
		return nil, ErrInvalidName
	}
	return openFile(s.path("always", name+".bin"), s.alwaysKey, adAlways+name)
}

// AddPRFWrap seals the loaded data key under a KEK derived from prf, as
// wraps/<credID>.bin. The store must be unlocked.
func (s *Store) AddPRFWrap(credID string, prf []byte) error {
	if !credIDRE.MatchString(credID) {
		return ErrInvalidCredID
	}
	if len(prf) != prfLen {
		return ErrInvalidPRF
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dataKey == nil {
		return ErrLocked
	}
	kek, err := deriveKEK(prf)
	if err != nil {
		return err
	}
	defer zero(kek)
	blob, err := encrypt(kek, s.dataKey, adPRFWrap+credID)
	if err != nil {
		return err
	}
	return writeAtomicSync(s.wrapPath(prfWrapName(credID)), blob, s.syncWrapDir)
}

// RequirePRF removes the machine wrap and machine.key so only a PRF wrap can
// unlock the store. It refuses unless both iOS and macOS have shown PRF
// working, and unless at least one PRF wrap exists. The marker is written
// first so a crash part-way cannot bring machine.key back.
func (s *Store) RequirePRF(ev PRFEvidence) error {
	if !ev.IOS || !ev.MacOS {
		return fmt.Errorf("%w: need PRF evidence from both iOS and macOS", ErrRequirePRF)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Only a PRF unlock proves a PRF wrap opens; without it the machine wrap
	// could be shredded while the PRF wraps are unusable.
	if s.dataKey == nil || !s.prfUnlock {
		return fmt.Errorf("%w: store must be unlocked via a PRF wrap", ErrRequirePRF)
	}
	has, err := s.hasPRFWrap()
	if err != nil {
		return err
	}
	if !has {
		return fmt.Errorf("%w: no PRF wrap exists", ErrRequirePRF)
	}
	if err := s.syncWrapDir(s.path("wraps")); err != nil {
		return err
	}
	if err := writeAtomic(s.path(requirePRFFile), nil); err != nil {
		return err
	}
	return s.completeRequirePRF()
}

// CompleteRequirePRF finishes a transition whose marker exists: it makes the
// marker durable, shreds machine.key and the machine wrap, and returns nil
// only after both are verified absent and the removal is synced. It is
// idempotent and a no-op without the marker. done reports that this call
// is the first in this process to verify the transition complete.
func (s *Store) CompleteRequirePRF() (done bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.RequirePRFEnabled() {
		return false, nil
	}
	was := s.prfComplete
	if err := s.completeRequirePRF(); err != nil {
		return false, err
	}
	return !was, nil
}

// ResumedRequirePRF reports that Open found an interrupted PRF-only
// transition (machine files still present) and completed it.
func (s *Store) ResumedRequirePRF() bool { return s.resumedAtOpen }

func (s *Store) completeRequirePRF() error {
	if err := s.syncStoreDir(s.dir); err != nil {
		return err
	}
	for _, p := range []string{s.wrapPath(machineWrapName), s.path(machineKeyFile)} {
		if err := shred(p); err != nil {
			return err
		}
	}
	if err := s.syncStoreDir(s.path("wraps")); err != nil {
		return err
	}
	if err := s.syncStoreDir(s.dir); err != nil {
		return err
	}
	for _, p := range []string{s.wrapPath(machineWrapName), s.path(machineKeyFile)} {
		if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%w: %s still present", ErrRequirePRF, filepath.Base(p))
		}
	}
	s.prfComplete = true
	return nil
}

// Has reports whether a value is enrolled under name. It works while locked
// and reads no ciphertext.
func (s *Store) Has(name string) bool {
	if !nameRE.MatchString(name) {
		return false
	}
	st, err := os.Lstat(s.path("values", name+".bin"))
	return err == nil && st.Mode().IsRegular()
}

// CheckPRFWrap proves that prf opens credID's own wrap. The decrypted data
// key is discarded; the lock state does not change.
func (s *Store) CheckPRFWrap(credID string, prf []byte) error {
	if !credIDRE.MatchString(credID) {
		return ErrInvalidCredID
	}
	if len(prf) != prfLen {
		return ErrInvalidPRF
	}
	kek, err := deriveKEK(prf)
	if err != nil {
		return err
	}
	defer zero(kek)
	s.mu.RLock()
	defer s.mu.RUnlock()
	blob, err := os.ReadFile(s.wrapPath(prfWrapName(credID)))
	if err != nil {
		return ErrUnlockFailed
	}
	dk, err := decrypt(kek, blob, adPRFWrap+credID)
	defer zero(dk)
	if err != nil || len(dk) != keyLen {
		return ErrUnlockFailed
	}
	return nil
}

func (s *Store) hasPRFWrap() (bool, error) {
	ents, err := os.ReadDir(s.path("wraps"))
	if err != nil {
		return false, fmt.Errorf("seal: read wraps: %w", err)
	}
	for _, e := range ents {
		if e.Type().IsRegular() && strings.HasPrefix(e.Name(), prfWrapPrefix) && filepath.Ext(e.Name()) == ".bin" {
			return true, nil
		}
	}
	return false, nil
}

func (s *Store) noWraps() (bool, error) {
	ents, err := os.ReadDir(s.path("wraps"))
	if err != nil {
		return false, fmt.Errorf("seal: read wraps: %w", err)
	}
	for _, e := range ents {
		if filepath.Ext(e.Name()) == ".bin" {
			return false, nil
		}
	}
	return true, nil
}

func (s *Store) loadOrCreateAlwaysKey() ([]byte, error) {
	const file = alwaysKeyFile
	p := s.path(file)
	if b, err := os.ReadFile(p); err == nil {
		if len(b) != keyLen {
			return nil, fmt.Errorf("seal: %s has wrong length", file)
		}
		return b, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("seal: read %s: %w", file, err)
	}
	if has, err := dirHasEntries(s.path("always")); err != nil {
		return nil, err
	} else if has {
		return nil, errors.New("seal: machine-always.key missing but always/ has data; refusing to re-key")
	}
	k := make([]byte, keyLen)
	if _, err := rand.Read(k); err != nil {
		return nil, fmt.Errorf("seal: random: %w", err)
	}
	if err := writeAtomic(p, k); err != nil {
		zero(k)
		return nil, err
	}
	return k, nil
}

func (s *Store) path(parts ...string) string {
	return filepath.Join(append([]string{s.dir}, parts...)...)
}

func (s *Store) wrapPath(name string) string { return s.path("wraps", name+".bin") }

func deriveKEK(prf []byte) ([]byte, error) {
	k, err := hkdf.Key(sha256.New, prf, nil, prfKEKInfo, keyLen)
	if err != nil {
		return nil, fmt.Errorf("seal: hkdf: %w", err)
	}
	return k, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("seal: cipher: %w", err)
	}
	return cipher.NewGCM(b)
}

// encrypt returns nonce || ciphertext||tag.
func encrypt(key, plaintext []byte, ad string) ([]byte, error) {
	g, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize(), g.NonceSize()+len(plaintext)+g.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("seal: random: %w", err)
	}
	return g.Seal(nonce, nonce, plaintext, []byte(ad)), nil
}

func decrypt(key, blob []byte, ad string) ([]byte, error) {
	g, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(blob) < g.NonceSize()+g.Overhead() {
		return nil, errors.New("seal: ciphertext too short")
	}
	pt, err := g.Open(nil, blob[:g.NonceSize()], blob[g.NonceSize():], []byte(ad))
	if err != nil {
		return nil, errors.New("seal: authentication failed")
	}
	return pt, nil
}

func openFile(path string, key []byte, ad string) ([]byte, error) {
	blob, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("seal: read: %w", err)
	}
	return decrypt(key, blob, ad)
}

// writeAtomic writes data to a 0600 temp file in path's directory, fsyncs it,
// renames it into place and fsyncs the directory.
func writeAtomic(path string, data []byte) error {
	return writeAtomicSync(path, data, syncDir)
}

func writeAtomicSync(path string, data []byte, sync func(string) error) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("seal: temp file: %w", err)
	}
	tmp := f.Name()
	fail := func(err error) error {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("seal: write %s: %w", filepath.Base(path), err)
	}
	if err := f.Chmod(fileMode); err != nil {
		return fail(err)
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("seal: write %s: %w", filepath.Base(path), err)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("seal: write %s: %w", filepath.Base(path), err)
	}
	return sync(dir)
}

// shred overwrites a file with zeros, fsyncs and removes it. A missing file
// is not an error.
func shred(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("seal: open %s: %w", filepath.Base(path), err)
	}
	fi, err := f.Stat()
	if err == nil {
		_, err = f.Write(make([]byte, fi.Size()))
	}
	if err == nil {
		err = f.Sync()
	}
	f.Close()
	if err != nil {
		return fmt.Errorf("seal: wipe %s: %w", filepath.Base(path), err)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("seal: remove %s: %w", filepath.Base(path), err)
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("seal: open dir: %w", err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("seal: sync dir: %w", err)
	}
	return nil
}

func exists(p string) (bool, error) {
	_, err := os.Stat(p)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return false, err
}

// dirHasEntries reports whether dir holds anything besides leftover temp files.
func dirHasEntries(dir string) (bool, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return false, fmt.Errorf("seal: read %s: %w", filepath.Base(dir), err)
	}
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), ".tmp-") {
			return true, nil
		}
	}
	return false, nil
}

const prfWrapPrefix = "prf-"

// prfWrapName keeps PRF wraps out of the machine wrap's namespace.
func prfWrapName(credID string) string {
	if len(credID) > 128 {
		return fmt.Sprintf("%slong.%x", prfWrapPrefix, sha256.Sum256([]byte(credID)))
	}
	return prfWrapPrefix + credID
}

func zero(b []byte) { clear(b) }

// UnlockWithPRF opens an existing wrap or, while the machine wrap is still
// allowed, provisions a wrap for a credential that has never had one.
func (s *Store) UnlockWithPRF(prf []byte, credID string, provision bool) error {
	if !credIDRE.MatchString(credID) {
		return ErrInvalidCredID
	}
	_, err := os.Stat(s.wrapPath(prfWrapName(credID)))
	if provision && errors.Is(err, fs.ErrNotExist) {
		if len(prf) != prfLen {
			return ErrInvalidPRF
		}
		if err := s.Unlock(nil, ""); err != nil {
			return err
		}
		if err := s.AddPRFWrap(credID, prf); err != nil {
			return err
		}
	}
	return s.Unlock(prf, credID)
}

func (s *Store) PRFUnlocked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.prfUnlock && s.dataKey != nil
}

// PRFWrapFingerprint identifies the exact ciphertext a verified assertion opened.
func (s *Store) PRFWrapFingerprint(id string) string {
	if !credIDRE.MatchString(id) {
		return ""
	}
	path := s.wrapPath(prfWrapName(id))
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() != 12+keyLen+16 {
		return ""
	}
	content, err := os.ReadFile(path)
	if err != nil || len(content) != 12+keyLen+16 {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(content))
}

// SyncPRFWrap returns a fingerprint only after publishing the exact wrap
// durably. A prior failed write may have left its rename visible.
func (s *Store) SyncPRFWrap(id string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	fingerprint := s.PRFWrapFingerprint(id)
	if fingerprint == "" {
		return "", ErrUnlockFailed
	}
	if err := s.syncWrapDir(s.path("wraps")); err != nil {
		return "", err
	}
	return fingerprint, nil
}

// SweepPRFWraps removes wraps left after a persisted credential revocation.
// proofs maps every registered credential to its durable wrap fingerprint
// ("" when none is recorded). Cleanup is deferred, and deferred is true,
// when an orphan exists and the state is inconsistent: no credential is
// registered, a registered wrap differs from its proof, a proven wrap is
// missing, or, while only PRF wraps can open the store, no registered wrap
// matches its proof. In machine mode the machine wrap still opens the store,
// so an orphan is never the last key and no proven survivor is needed.
func (s *Store) SweepPRFWraps(proofs map[string]string) (deferred bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	keep := make(map[string]bool, len(proofs))
	survivors, inconsistent := 0, len(proofs) == 0
	for id, proof := range proofs {
		keep[prfWrapName(id)+".bin"] = true
		current := s.PRFWrapFingerprint(id)
		switch {
		case current != "" && current == proof:
			survivors++
		case current != "" || present(s.wrapPath(prfWrapName(id))) || proof != "":
			inconsistent = true
		}
	}
	dir := s.path("wraps")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, err
	}
	var orphans []string
	for _, e := range entries {
		name := e.Name()
		if !keep[name] && strings.HasPrefix(name, prfWrapPrefix) && strings.HasSuffix(name, ".bin") {
			orphans = append(orphans, name)
		}
	}
	if len(orphans) == 0 {
		return false, nil
	}
	// Only a machine wrap that machine.key actually opens counts as
	// recovery: after a partial restore the file can exist without the key
	// that decrypts it, and an orphan PRF wrap may then be the last way in.
	prfOnly := s.RequirePRFEnabled() || !s.machineWrapOpens()
	if inconsistent || (prfOnly && survivors == 0) {
		return true, nil
	}
	for _, name := range orphans {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			return false, err
		}
	}
	return false, syncDir(dir)
}

// machineWrapOpens reports whether machine.key decrypts the machine wrap to
// a data key. The key is discarded. Caller holds s.mu.
func (s *Store) machineWrapOpens() bool {
	mk, err := os.ReadFile(s.path(machineKeyFile))
	if err != nil {
		return false
	}
	defer zero(mk)
	blob, err := os.ReadFile(s.wrapPath(machineWrapName))
	if err != nil {
		return false
	}
	dk, err := decrypt(mk, blob, adWrap+machineWrapName)
	defer zero(dk)
	return err == nil && len(dk) == keyLen
}

func present(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// RemovePRFWrap deletes the key wrap for a revoked credential.
func (s *Store) RemovePRFWrap(credID string) error {
	if !credIDRE.MatchString(credID) {
		return ErrInvalidCredID
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.Remove(s.wrapPath(prfWrapName(credID))); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return syncDir(s.path("wraps"))
}

// RequirePRFEnabled reports whether the machine wrap was disabled.
func (s *Store) RequirePRFEnabled() bool {
	_, err := os.Stat(s.path(requirePRFFile))
	return err == nil
}

// PRFSalt creates the fixed browser input that wraps depend on. A malformed
// existing salt is fatal because replacing it would make those wraps unusable.
func (s *Store) PRFSalt() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.path("prf-salt")
	b, err := os.ReadFile(p)
	if err == nil && len(b) != prfLen {
		return nil, errors.New("seal: invalid PRF salt")
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return b, err
	}
	has, err := s.hasPRFWrap()
	if err != nil {
		return nil, err
	}
	if has {
		return nil, errors.New("seal: missing PRF salt for existing wraps")
	}
	b = make([]byte, prfLen)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, writeAtomic(p, b)
}

// Unlocked reports whether a data key is currently loaded.
func (s *Store) Unlocked() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.dataKey != nil
}
