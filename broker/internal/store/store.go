// Package store persists the broker's operational state: approvals, passkeys,
// pending requests, deny cooldowns and a cache of non-secret display names.
//
// Each kind of state lives in its own JSON file inside one 0700 directory.
// Files are 0600 and replaced atomically (temp file in the same directory,
// fsync, rename, fsync of the directory), so a crash leaves either the old or
// the new file, never a torn one. Nothing here is secret: pending requests
// carry only a SHA-256 of the request secret.
package store

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/dszp/agent-gate/broker/internal/seal"
)

const (
	fileApprovals = "approvals.json"
	filePasskeys  = "passkeys.json"
	filePending   = "pending.json"
	fileDenies    = "denies.json"
	fileNames     = "names.json"

	// Pending request kinds.
	KindRef    = "ref"
	KindAction = "action"

	// Platforms that count as PRF evidence.
	platformIOS   = "ios"
	platformMacOS = "macos"
)

// Approval is a standing approval for a project to read a ref.
type Approval struct {
	Project, Ref, Account string
	ApprovedAt            time.Time
	Passkey               string
}

// Passkey is a registered WebAuthn credential.
type Passkey struct {
	ID, Label, Authenticator string
	PublicKeySPKI            []byte
	Alg                      int
	Created, LastUsed        time.Time
	// PRF records, per platform, whether a PRF unlock has worked.
	PRF map[string]bool
}

// Pending is a request waiting for a human decision. Kind is "ref" (Project and
// Ref set) or "action" (Project and Action set).
type Pending struct {
	ID, Kind, Project, Ref, Action, Reason string
	Sensitive                              bool
	First, Last                            time.Time
	Count, Waiting                         int
	// SecretHash is the SHA-256 of the request secret.
	SecretHash []byte
}

// TokenRef names a service-account token: the 1Password account and the token
// set it belongs to.
type TokenRef struct{ Account, Set string }

// NameCache holds non-secret display names so the approval UI can show
// something readable. Keys are IDs; values are names.
type NameCache struct {
	Vaults   map[string]string   // vault id -> name
	Accounts map[string]TokenRef // account id -> token reference
	Items    map[string]string   // vault/item[/field] id path -> display
}

type deny struct {
	Project, Ref string
	Until        time.Time
}

// Store is the persistent state. It is safe for concurrent use.
type Store struct {
	dir string

	mu        sync.Mutex
	approvals []Approval
	passkeys  []Passkey
	pending   []Pending
	denies    []deny
	names     NameCache
}

// Open loads (creating if needed) the state directory. Leftover *.tmp files
// from an interrupted write are removed; a missing state file is empty state.
// A state file that exists but does not parse is an error rather than silently
// discarded approvals.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("store: create %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("store: chmod %s: %w", dir, err)
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("store: read %s: %w", dir, err)
	}
	for _, e := range ents {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".tmp") {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil && !os.IsNotExist(err) {
				return nil, fmt.Errorf("store: remove stale %s: %w", e.Name(), err)
			}
		}
	}
	s := &Store{dir: dir}
	for _, l := range []struct {
		name string
		into any
	}{
		{fileApprovals, &s.approvals},
		{filePasskeys, &s.passkeys},
		{filePending, &s.pending},
		{fileDenies, &s.denies},
		{fileNames, &s.names},
	} {
		if err := s.load(l.name, l.into); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) load(name string, into any) error {
	b, err := os.ReadFile(filepath.Join(s.dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("store: read %s: %w", name, err)
	}
	if err := json.Unmarshal(b, into); err != nil {
		return fmt.Errorf("store: parse %s: %w", name, err)
	}
	return nil
}

// write replaces name atomically with the JSON encoding of v.
func (s *Store) write(name string, v any) (err error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("store: encode %s: %w", name, err)
	}
	f, err := os.CreateTemp(s.dir, "."+name+"-*.tmp") // created 0600
	if err != nil {
		return fmt.Errorf("store: temp for %s: %w", name, err)
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if _, err = f.Write(append(b, '\n')); err != nil {
		return fmt.Errorf("store: write %s: %w", name, err)
	}
	if err = f.Chmod(0o600); err != nil {
		return fmt.Errorf("store: chmod %s: %w", name, err)
	}
	if err = f.Sync(); err != nil {
		return fmt.Errorf("store: sync %s: %w", name, err)
	}
	if err = f.Close(); err != nil {
		return fmt.Errorf("store: close %s: %w", name, err)
	}
	if err = os.Rename(tmp, filepath.Join(s.dir, name)); err != nil {
		return fmt.Errorf("store: rename %s: %w", name, err)
	}
	d, err := os.Open(s.dir)
	if err != nil {
		return fmt.Errorf("store: open dir: %w", err)
	}
	defer d.Close()
	if err = d.Sync(); err != nil {
		return fmt.Errorf("store: sync dir: %w", err)
	}
	return nil
}

// --- approvals ---

// Approvals returns a copy of all approvals.
func (s *Store) Approvals() []Approval {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Approval(nil), s.approvals...)
}

// Approve records an approval, replacing any existing one for the same
// project and ref.
func (s *Store) Approve(a Approval) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make([]Approval, 0, len(s.approvals)+1)
	for _, x := range s.approvals {
		if x.Project != a.Project || x.Ref != a.Ref {
			next = append(next, x)
		}
	}
	next = append(next, a)
	if err := s.write(fileApprovals, next); err != nil {
		return err
	}
	s.approvals = next
	return nil
}

// Revoke removes the approval for project and ref. A missing one is not an error.
func (s *Store) Revoke(project, ref string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make([]Approval, 0, len(s.approvals))
	for _, x := range s.approvals {
		if x.Project != project || x.Ref != ref {
			next = append(next, x)
		}
	}
	if len(next) == len(s.approvals) {
		return nil
	}
	if err := s.write(fileApprovals, next); err != nil {
		return err
	}
	s.approvals = next
	return nil
}

// IsApproved reports whether project holds an approval for ref.
func (s *Store) IsApproved(project, ref string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.approvals {
		if x.Project == project && x.Ref == ref {
			return true
		}
	}
	return false
}

// --- passkeys ---

func clonePasskey(p Passkey) Passkey {
	p.PublicKeySPKI = append([]byte(nil), p.PublicKeySPKI...)
	if p.PRF != nil {
		m := make(map[string]bool, len(p.PRF))
		for k, v := range p.PRF {
			m[k] = v
		}
		p.PRF = m
	}
	return p
}

func clonePasskeys(in []Passkey) []Passkey {
	out := make([]Passkey, len(in))
	for i, p := range in {
		out[i] = clonePasskey(p)
	}
	return out
}

// Passkeys returns a deep copy of all passkeys.
func (s *Store) Passkeys() []Passkey {
	s.mu.Lock()
	defer s.mu.Unlock()
	return clonePasskeys(s.passkeys)
}

// AddPasskey stores a new passkey. Its ID must not already exist.
func (s *Store) AddPasskey(p Passkey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.passkeys {
		if x.ID == p.ID {
			return fmt.Errorf("store: passkey %q already exists", p.ID)
		}
	}
	next := append(clonePasskeys(s.passkeys), clonePasskey(p))
	if err := s.write(filePasskeys, next); err != nil {
		return err
	}
	s.passkeys = next
	return nil
}

// RemovePasskey deletes a passkey. A missing one is not an error.
func (s *Store) RemovePasskey(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make([]Passkey, 0, len(s.passkeys))
	for _, x := range s.passkeys {
		if x.ID != id {
			next = append(next, x)
		}
	}
	if len(next) == len(s.passkeys) {
		return nil
	}
	if err := s.write(filePasskeys, next); err != nil {
		return err
	}
	s.passkeys = next
	return nil
}

// RecordPRF records whether a PRF unlock succeeded on platform for passkey id.
func (s *Store) RecordPRF(id, platform string, ok bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := clonePasskeys(s.passkeys)
	found := false
	for i := range next {
		if next[i].ID != id {
			continue
		}
		found = true
		if next[i].PRF == nil {
			next[i].PRF = map[string]bool{}
		}
		next[i].PRF[platform] = ok
	}
	if !found {
		return fmt.Errorf("store: passkey %q not found", id)
	}
	if err := s.write(filePasskeys, next); err != nil {
		return err
	}
	s.passkeys = next
	return nil
}

// PRFEvidence reports, per platform, whether any passkey has a working PRF.
func (s *Store) PRFEvidence() seal.PRFEvidence {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ev seal.PRFEvidence
	for _, p := range s.passkeys {
		ev.IOS = ev.IOS || p.PRF[platformIOS]
		ev.MacOS = ev.MacOS || p.PRF[platformMacOS]
	}
	return ev
}

// --- pending ---

func clonePending(p Pending) Pending {
	p.SecretHash = append([]byte(nil), p.SecretHash...)
	return p
}

func clonePendings(in []Pending) []Pending {
	out := make([]Pending, len(in))
	for i, p := range in {
		out[i] = clonePending(p)
	}
	return out
}

// Pending returns a deep copy of all pending requests.
func (s *Store) Pending() []Pending {
	s.mu.Lock()
	defer s.mu.Unlock()
	return clonePendings(s.pending)
}

func samePending(a, b Pending) bool {
	if a.Kind != b.Kind || a.Project != b.Project {
		return false
	}
	if a.Kind == KindAction {
		return a.Action == b.Action
	}
	return a.Ref == b.Ref
}

func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("store: random id: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// AddPending records a request. A request matching an existing one (same kind,
// project and ref, or same kind, project and action) is merged into it: the ID,
// First and SecretHash are kept, Last and Reason are updated and Count is
// incremented. The stored entry is returned.
func (s *Store) AddPending(p Pending) (Pending, error) {
	if p.Kind != KindRef && p.Kind != KindAction {
		return Pending{}, fmt.Errorf("store: pending kind %q must be %q or %q", p.Kind, KindRef, KindAction)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	next := clonePendings(s.pending)
	for i := range next {
		if !samePending(next[i], p) {
			continue
		}
		next[i].Count++
		next[i].Reason = p.Reason
		next[i].Last = p.Last
		if next[i].Last.IsZero() {
			next[i].Last = now
		}
		if err := s.write(filePending, next); err != nil {
			return Pending{}, err
		}
		s.pending = next
		return clonePending(next[i]), nil
	}
	id, err := newID()
	if err != nil {
		return Pending{}, err
	}
	p = clonePending(p)
	p.ID = id
	p.Count = 1
	if p.First.IsZero() {
		p.First = now
	}
	if p.Last.IsZero() {
		p.Last = p.First
	}
	next = append(next, p)
	if err := s.write(filePending, next); err != nil {
		return Pending{}, err
	}
	s.pending = next
	return clonePending(p), nil
}

// RemovePending deletes a pending request. A missing ID is not an error.
func (s *Store) RemovePending(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make([]Pending, 0, len(s.pending))
	for _, x := range s.pending {
		if x.ID != id {
			next = append(next, x)
		}
	}
	if len(next) == len(s.pending) {
		return nil
	}
	if err := s.write(filePending, next); err != nil {
		return err
	}
	s.pending = next
	return nil
}

// --- deny cooldowns ---

// Deny blocks project/ref requests until the given time. Expired cooldowns are
// pruned whenever the file is rewritten.
func (s *Store) Deny(project, ref string, until time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	next := make([]deny, 0, len(s.denies)+1)
	for _, d := range s.denies {
		if (d.Project == project && d.Ref == ref) || !d.Until.After(now) {
			continue
		}
		next = append(next, d)
	}
	if until.After(now) {
		next = append(next, deny{project, ref, until})
	}
	if err := s.write(fileDenies, next); err != nil {
		return err
	}
	s.denies = next
	return nil
}

// DeniedUntil returns the end of the cooldown for project/ref, or the zero
// time if there is none or it has expired.
func (s *Store) DeniedUntil(project, ref string) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for _, d := range s.denies {
		if d.Project == project && d.Ref == ref && d.Until.After(now) {
			return d.Until
		}
	}
	return time.Time{}
}

// --- names cache ---

func cloneMap[V any](m map[string]V) map[string]V {
	if m == nil {
		return nil
	}
	out := make(map[string]V, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func cloneNames(n NameCache) NameCache {
	return NameCache{Vaults: cloneMap(n.Vaults), Accounts: cloneMap(n.Accounts), Items: cloneMap(n.Items)}
}

// Names returns a copy of the names cache.
func (s *Store) Names() NameCache {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneNames(s.names)
}

// SetNames replaces the names cache.
func (s *Store) SetNames(n NameCache) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n = cloneNames(n)
	if err := s.write(fileNames, n); err != nil {
		return err
	}
	s.names = n
	return nil
}
