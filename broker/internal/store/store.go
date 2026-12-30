// Package store persists the broker's operational state: approvals, passkeys,
// pending requests, deny cooldowns and a cache of non-secret display names.
//
// Decisions share one JSON file in a 0700 directory. Passkeys and names have
// their own files.
// Files are 0600 and replaced atomically (temp file in the same directory,
// fsync, rename, fsync of the directory), so a crash leaves either the old or
// the new file, never a torn one. Nothing here is secret: pending requests
// never carry credentials.
package store

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dszp/agent-gate/broker/internal/manifest"
	"github.com/dszp/agent-gate/broker/internal/seal"
)

const (
	fileDecisions = "decisions.json"
	fileApprovals = "approvals.json"
	filePasskeys  = "passkeys.json"
	filePending   = "pending.json"
	fileDenies    = "denies.json"
	fileNames     = "names.json"
	fileVaults    = "vaults.json"
	fileCF        = "cloudflare.json"
	fileGH        = "github.json"

	// Pending request kinds.
	KindRef    = "ref"
	KindAction = "action"
	// KindUnlock is an agent's request that the owner unlock an item or SSH
	// group (Action "unlock <name>"). It is never approved by ID: the row
	// clears when the item is unlocked or the request is denied.
	KindUnlock = "unlock"
	// KindCFScope is a project's request for a daily Cloudflare token scope;
	// KindCFChange is a request for one short-lived Cloudflare token.
	KindCFScope  = "cf-scope"
	KindCFChange = "cf-change"
	// KindGHScope is a project's request for a daily GitHub token scope;
	// KindGHChange is a request for a per-change window of GitHub tokens.
	KindGHScope  = "gh-scope"
	KindGHChange = "gh-change"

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
	// PRF records, per platform, whether the latest PRF assertion opened
	// this credential's own wrap. Only an unwrap sets it true.
	PRF map[string]bool
	// PRFOutput records, per platform, whether the latest assertion carried
	// PRF output at all. It is informational and never gates anything.
	PRFOutput map[string]bool `json:",omitempty"`
	// PRFWrap is the durable wrap fingerprint the PRF flags were proven
	// against. Flags for any other fingerprint, or from before it was
	// recorded, are cleared on load and never count (Ruling AT).
	PRFWrap      string `json:",omitempty"`
	VerifiedWrap string `json:",omitempty"`
	WrapDurable  bool   `json:",omitempty"`
}

// Pending is a request waiting for a human decision. Kind is "ref" (Project and
// Ref set), "action" (Project and Action set) or "unlock" (Action set).
type Pending struct {
	ID, Kind, Project, Ref, Action, Reason string
	Sensitive                              bool
	First, Last                            time.Time
	Count, Waiting                         int
	Admin                                  *AdminApproval `json:",omitempty"`
	Account                                string         `json:",omitempty"`
	DenyKey                                string         `json:",omitempty"`
	// Origin names the remote client that asked, "" for a local caller.
	// Rows merge only within one origin, so an approval for a local
	// request never stands in for a remote one.
	Origin      string `json:",omitempty"`
	VerifiedRef bool   `json:",omitempty"`
	// OriginBind is the digest of the [remote.*] entry (name, UID, label)
	// Origin had when it asked; "" for a local caller. A remote defined
	// under the same name with another entry, even while the broker was
	// stopped, does not match and inherits nothing.
	OriginBind string `json:",omitempty"`
	// Facts are broker-built, labelled values describing what an action
	// does (a git tag's name, object, tagger and message), shown apart
	// from the agent's Reason.
	Facts []Fact `json:",omitempty"`
	// Digest identifies the exact data an action acts on. Rows merge only
	// when it matches, so two different payloads never share one row.
	Digest string `json:",omitempty"`
	// CFMinter, CFScope and CFLifetime describe a Cloudflare request: the
	// configured minter, the parsed scope and the requested token lifetime.
	// They never carry a token value.
	CFMinter   string          `json:",omitempty"`
	CFScope    json.RawMessage `json:",omitempty"`
	CFLifetime time.Duration   `json:",omitempty"`
	// GHMinter, GHScope and GHWindow describe a GitHub request: the
	// configured minter, the parsed scope and the requested change window.
	// GHNoProject marks a change requested outside any project. They never
	// carry a token value.
	GHMinter    string          `json:",omitempty"`
	GHScope     json.RawMessage `json:",omitempty"`
	GHWindow    time.Duration   `json:",omitempty"`
	GHNoProject bool            `json:",omitempty"`
}

// Fact is one labelled value on a pending row.
type Fact struct{ Label, Value string }

// AdminApproval retains an immutable payload and token digest until
// redemption, cancellation or expiry. Decided rows are hidden from Pending.
type AdminApproval struct {
	Payload   json.RawMessage
	TokenHash [32]byte
	Expires   time.Time
	Status    AdminStatus
}

type AdminStatus uint8

const (
	AdminPending AdminStatus = iota
	AdminApproved
	AdminDenied
)

func copyPending(p Pending) Pending {
	p.Facts = slices.Clone(p.Facts)
	p.CFScope = slices.Clone(p.CFScope)
	p.GHScope = slices.Clone(p.GHScope)
	if p.Admin != nil {
		copy := *p.Admin
		copy.Payload = slices.Clone(copy.Payload)
		p.Admin = &copy
	}
	return p
}

// TokenRef names a service-account token: the 1Password account and the token
// set it belongs to.
type TokenRef struct{ Account, Set string }

// NameCache holds non-secret display names so the approval UI can show
// something readable. Keys are IDs; values are names.
type NameCache struct {
	Vaults          map[string]string                // vault id -> name
	Accounts        map[string]TokenRef              // account id -> token reference
	Items           map[string]string                // vault/item[/field] id path -> display
	Routes          map[string]map[string][]TokenRef `json:",omitempty"`
	AccountVaults   map[string]map[string]string     `json:",omitempty"` // account -> vault ID -> name
	SensitiveVaults map[string]bool                  `json:",omitempty"`
	// SensitiveUnknown lists accounts whose sensitive token's vault listing
	// failed with no earlier inventory to fall back on: which of their
	// vaults are sensitive is unknown, so none of them is served through a
	// non-sensitive route.
	SensitiveUnknown []string `json:",omitempty"`
}

type deny struct {
	Project, Ref string
	Until        time.Time
}

// Store is the persistent state. It is safe for concurrent use.
type Store struct {
	dir           string
	syncDirectory func(*os.File) error

	// onChange runs after every committed write; see SetOnChange.
	onChange func()

	mu        sync.Mutex
	approvals []Approval
	passkeys  []Passkey
	pending   []Pending
	denies    []deny
	names     NameCache
	cf        CFState
	gh        GHState
	displayMu sync.Mutex
	displays  map[string]string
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
	s := &Store{dir: dir, syncDirectory: (*os.File).Sync}
	var cached NameCache
	files := map[string]any{filePasskeys: &s.passkeys, fileNames: &cached, fileVaults: &s.names, fileCF: &s.cf, fileGH: &s.gh}
	var snapshot decisionState
	switch _, err := os.Stat(filepath.Join(dir, fileDecisions)); {
	case err == nil:
		files[fileDecisions] = &snapshot
	case errors.Is(err, os.ErrNotExist):
		files[fileApprovals] = &snapshot.Approvals
		files[filePending] = &snapshot.Pending
		files[fileDenies] = &snapshot.Denies
	default:
		return nil, err
	}
	for file, into := range files {
		if err := s.load(file, into); err != nil {
			return nil, err
		}
	}
	for i := range s.passkeys {
		if p := &s.passkeys[i]; !p.WrapDurable || p.PRFWrap == "" || p.PRFWrap != p.VerifiedWrap {
			p.PRF, p.PRFWrap = nil, ""
		}
	}
	// Older snapshots stored routing and labels together in names.json.
	if _, err := os.Stat(filepath.Join(dir, fileVaults)); errors.Is(err, os.ErrNotExist) {
		s.names = cached
		if cached.Vaults != nil || cached.Routes != nil || cached.AccountVaults != nil || cached.Accounts != nil || cached.SensitiveVaults != nil {
			routing := cached
			routing.Items = nil
			if err := s.write(fileVaults, routing); err != nil {
				return nil, err
			}
		}
	} else if err != nil {
		return nil, err
	}
	s.displays = cached.Items
	s.names.Items = nil
	s.approvals, s.pending, s.denies = snapshot.Approvals, snapshot.Pending, snapshot.Denies
	// Pending requests survive a restart, but their live connections do not.
	for i := range s.pending {
		s.pending[i].Waiting = 0
		p := &s.pending[i]
		if p.Kind == KindRef && p.DenyKey == "" {
			if ref, err := manifest.ParseRef(p.Ref); err == nil && ref.IsCanonical() {
				p.DenyKey = ref.Vault + "/" + ref.Item
			}
		}
	}
	return s, nil
}

// SetOnChange registers f to run after every committed write, usually
// with a store lock held: f must not block or call back into the store.
// Call it before the store is shared.
func (s *Store) SetOnChange(f func()) { s.onChange = f }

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
func (s *Store) write(name string, v any) error {
	return s.writeSnapshot(name, v, nil)
}

func (s *Store) writeSnapshot(name string, v any, publish func()) (err error) {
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
	d, err := os.Open(s.dir)
	if err != nil {
		return fmt.Errorf("store: open dir: %w", err)
	}
	defer d.Close()
	if err = os.Rename(tmp, filepath.Join(s.dir, name)); err != nil {
		return fmt.Errorf("store: rename %s: %w", name, err)
	}
	if publish != nil {
		publish()
	}
	// The new file is in place; readers wait for the caller's lock.
	if s.onChange != nil {
		s.onChange()
	}
	if syncErr := s.syncDirectory(d); syncErr != nil {
		if publish != nil {
			return fmt.Errorf("store: durability uncertain for %s: %w", name, syncErr)
		}
		// Rename already published the entire transaction. Keep memory
		// consistent with the published snapshot and report the lost
		// durability guarantee to the operator.
		log.Printf("opgate store: sync directory after publishing %s: %v", name, syncErr)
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
// project, ref and account.
func (s *Store) Approve(a Approval) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make([]Approval, 0, len(s.approvals)+1)
	for _, x := range s.approvals {
		if x.Project != a.Project || x.Ref != a.Ref || x.Account != a.Account {
			next = append(next, x)
		}
	}
	next = append(next, a)
	if err := s.writeDecisions(next, s.pending, s.denies); err != nil {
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
	if err := s.writeDecisions(next, s.pending, s.denies); err != nil {
		return err
	}
	s.approvals = next
	return nil
}

// IsApproved reports whether project holds an approval for ref.
func (s *Store) IsApproved(project, ref string) bool {
	return s.IsApprovedAccount(project, ref, "")
}

func (s *Store) IsApprovedAccount(project, ref, account string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.approvals {
		if x.Project == project && x.Ref == ref && x.Account == account {
			return true
		}
	}
	return false
}

// --- passkeys ---

func clonePasskey(p Passkey) Passkey {
	p.PublicKeySPKI = append([]byte(nil), p.PublicKeySPKI...)
	p.PRF = maps.Clone(p.PRF)
	p.PRFOutput = maps.Clone(p.PRFOutput)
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
	return s.addPasskey(p)
}

// AddFirstPasskey commits a bootstrap credential only while none exists.
func (s *Store) AddFirstPasskey(p Passkey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.passkeys) != 0 {
		return errors.New("store: first passkey already exists")
	}
	return s.addPasskey(p)
}

func (s *Store) addPasskey(p Passkey) error {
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
	return s.writeSnapshot(filePasskeys, next, func() { s.passkeys = next })
}

// RecordUse sets a passkey's LastUsed. A missing passkey is not an error.
func (s *Store) RecordUse(id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := clonePasskeys(s.passkeys)
	i := slices.IndexFunc(next, func(p Passkey) bool { return p.ID == id })
	if i < 0 {
		return nil
	}
	next[i].LastUsed = at
	if err := s.write(filePasskeys, next); err != nil {
		return err
	}
	s.passkeys = next
	return nil
}

// RecordPRF records whether a PRF unwrap succeeded on platform for passkey
// id. Callers pass true only after the credential's own wrap opened.
func (s *Store) RecordPRF(id, platform string, ok bool) error {
	return s.RecordPRFWrap(id, platform, ok, "")
}

// RecordPRFOutput records whether an assertion carried PRF output. It never
// changes the unwrap evidence.
func (s *Store) RecordPRFOutput(id, platform string, present bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := clonePasskeys(s.passkeys)
	i := slices.IndexFunc(next, func(p Passkey) bool { return p.ID == id })
	if i < 0 {
		return fmt.Errorf("store: passkey %q not found", id)
	}
	if next[i].PRFOutput[platform] == present && next[i].PRFOutput != nil {
		return nil
	}
	if next[i].PRFOutput == nil {
		next[i].PRFOutput = map[string]bool{}
	}
	next[i].PRFOutput[platform] = present
	if err := s.write(filePasskeys, next); err != nil {
		return err
	}
	s.passkeys = next
	return nil
}

// RecordPRFWrap remembers the last proven ciphertext independently of
// the latest assertion outcome shown for each platform.
func (s *Store) RecordPRFWrap(id, platform string, ok bool, fingerprint string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := clonePasskeys(s.passkeys)
	found := false
	for i := range next {
		if next[i].ID != id {
			continue
		}
		found = true
		if ok && fingerprint != "" {
			if next[i].PRFWrap != fingerprint {
				// Evidence belongs to one ciphertext; a new wrap starts over.
				next[i].PRF = nil
			}
			next[i].VerifiedWrap, next[i].PRFWrap = fingerprint, fingerprint
			next[i].WrapDurable = true
		}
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

// PRFEvidence reports, per platform, whether any passkey has a working PRF
// for its recorded durable wrap. The daemon further requires that wrap to
// be the current file.
func (s *Store) PRFEvidence() seal.PRFEvidence {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ev seal.PRFEvidence
	for _, p := range s.passkeys {
		if !p.WrapDurable || p.PRFWrap == "" || p.PRFWrap != p.VerifiedWrap {
			continue
		}
		ev.IOS = ev.IOS || p.PRF[platformIOS]
		ev.MacOS = ev.MacOS || p.PRF[platformMacOS]
	}
	return ev
}

// --- pending ---

// Pending returns copies of rows still awaiting a page decision.
func (s *Store) Pending() []Pending {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Pending
	for _, p := range s.pending {
		if p.Admin == nil || p.Admin.Status == AdminPending {
			out = append(out, copyPending(p))
		}
	}
	return out
}

// AdminRequests returns pending and decided admin rows for startup recovery.
func (s *Store) AdminRequests() []Pending {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Pending
	for _, p := range s.pending {
		if p.Admin != nil {
			out = append(out, copyPending(p))
		}
	}
	return out
}

func samePending(a, b Pending) bool {
	if a.Admin != nil || b.Admin != nil || a.Kind != b.Kind || a.Project != b.Project || a.Account != b.Account || a.Digest != b.Digest || a.Origin != b.Origin || a.OriginBind != b.OriginBind || a.CFMinter != b.CFMinter ||
		a.GHMinter != b.GHMinter || a.GHNoProject != b.GHNoProject || a.GHWindow != b.GHWindow {
		return false
	}
	if a.Kind == KindAction || a.Kind == KindUnlock {
		return a.Action == b.Action && a.Ref == b.Ref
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

var ErrPendingFull = errors.New("pending queue is full")

// AddPending records a request. A request matching an existing one (same kind,
// project and ref, or same kind, project and action) is merged into it: the ID,
// First is kept, Last advances, and Count is incremented. An action with a
// live waiter preserves its reason. A caller-supplied ID inserts a distinct row.
func (s *Store) AddPending(p Pending) (Pending, error) {
	switch p.Kind {
	case KindRef, KindAction, KindUnlock, KindCFScope, KindCFChange, KindGHScope, KindGHChange:
	default:
		return Pending{}, fmt.Errorf("store: pending kind %q must be %q, %q, %q, %q, %q, %q or %q", p.Kind, KindRef, KindAction, KindUnlock, KindCFScope, KindCFChange, KindGHScope, KindGHChange)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	next := slices.Clone(s.pending)
	for i := range next {
		if p.ID != "" || !samePending(next[i], p) {
			continue
		}
		if p.Kind == KindAction && p.Waiting > 0 && next[i].Waiting == 0 {
			// A new connection gets a new approval identity when the
			// previous connection (if any) has stopped waiting.
			id, err := newID()
			if err != nil {
				return Pending{}, err
			}
			next[i].ID, next[i].Reason, next[i].Facts = id, p.Reason, slices.Clone(p.Facts)
		}
		next[i].Count++
		next[i].Sensitive = next[i].Sensitive || p.Sensitive
		next[i].VerifiedRef = next[i].VerifiedRef || p.VerifiedRef
		if p.Last.IsZero() {
			p.Last = now
		}
		if !p.Last.Before(next[i].Last) {
			next[i].Last = p.Last
			if p.Kind != KindAction || next[i].Waiting == 0 {
				next[i].Reason, next[i].Facts = p.Reason, slices.Clone(p.Facts)
			}
		}
		next[i].Waiting += p.Waiting
		if err := s.writeDecisions(s.approvals, next, s.denies); err != nil {
			return Pending{}, err
		}
		s.pending = next
		return next[i], nil
	}
	if p.Admin == nil {
		// Unlock requests stay out of the per-project count: they have no
		// project, merge to one row per item, and would otherwise crowd out
		// per-use SSH signatures, which share the empty project. Project-less
		// rows count per origin, so one machine cannot fill another's share.
		agentCount, projectCount := 0, 0
		for _, row := range next {
			if row.Admin == nil {
				agentCount++
				if row.Project == p.Project && row.Origin == p.Origin && row.Kind != KindUnlock {
					projectCount++
				}
			}
		}
		if agentCount >= 200 || (p.Kind != KindUnlock && projectCount >= 20) {
			return Pending{}, ErrPendingFull
		}
	}
	id := p.ID
	if id == "" {
		var err error
		id, err = newID()
		if err != nil {
			return Pending{}, err
		}
	}
	for _, row := range next {
		if row.ID == id {
			return Pending{}, errors.New("store: duplicate pending ID")
		}
	}
	p.ID = id
	p.Count = 1
	if p.First.IsZero() {
		p.First = now
	}
	if p.Last.IsZero() {
		p.Last = p.First
	}
	next = append(next, copyPending(p))
	if err := s.writeDecisions(s.approvals, next, s.denies); err != nil {
		return Pending{}, err
	}
	s.pending = next
	return p, nil
}

// MarkRefsVerified records that the listed rows' refs were verified against
// 1Password. It records no approval. Rows no longer pending are skipped.
func (s *Store) MarkRefsVerified(ids []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make([]Pending, len(s.pending))
	changed := false
	for i, x := range s.pending {
		next[i] = copyPending(x)
		if !x.VerifiedRef && x.Ref != "" && slices.Contains(ids, x.ID) {
			next[i].VerifiedRef, changed = true, true
		}
	}
	if !changed {
		return nil
	}
	if err := s.writeDecisions(s.approvals, next, s.denies); err != nil {
		return err
	}
	s.pending = next
	return nil
}

// ClearUnlockRequests removes the unlock requests for the named items and
// returns their IDs. An unlock request is answered by the unlock itself, so
// any unlock of an item, ticked from the request or not, clears it.
func (s *Store) ClearUnlockRequests(items []string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	names := map[string]bool{}
	for _, n := range items {
		names["unlock "+n] = true
	}
	var removed []string
	next := make([]Pending, 0, len(s.pending))
	for _, x := range s.pending {
		if x.Kind == KindUnlock && names[x.Action] {
			removed = append(removed, x.ID)
			continue
		}
		next = append(next, x)
	}
	if len(removed) == 0 {
		return nil, nil
	}
	if err := s.writeDecisions(s.approvals, next, s.denies); err != nil {
		return nil, err
	}
	s.pending = next
	return removed, nil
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
	if err := s.writeDecisions(s.approvals, next, s.denies); err != nil {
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
	if err := s.writeDecisions(s.approvals, s.pending, next); err != nil {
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
	accountVaults := cloneMap(n.AccountVaults)
	for account, vaults := range accountVaults {
		accountVaults[account] = cloneMap(vaults)
	}
	routes := cloneMap(n.Routes)
	for vault, bySet := range routes {
		routes[vault] = cloneMap(bySet)
		for set, refs := range bySet {
			routes[vault][set] = slices.Clone(refs)
		}
	}
	return NameCache{Routes: routes, AccountVaults: accountVaults, Vaults: cloneMap(n.Vaults), Accounts: cloneMap(n.Accounts), Items: cloneMap(n.Items), SensitiveVaults: cloneMap(n.SensitiveVaults), SensitiveUnknown: slices.Clone(n.SensitiveUnknown)}
}

// Names returns a copy of the names cache.
func (s *Store) Names() NameCache {
	s.mu.Lock()
	n := cloneNames(s.names)
	s.mu.Unlock()
	n.Items = s.DisplayNames()
	return n
}

// DisplayTargets snapshots pending and standing references under one lock.
func (s *Store) DisplayTargets() map[string]Approval {
	s.mu.Lock()
	defer s.mu.Unlock()
	targets := make(map[string]Approval)
	for _, row := range s.pending {
		if row.Ref != "" && row.Account != "" {
			targets[row.Account+"\x00"+row.Ref] = Approval{Account: row.Account, Ref: row.Ref}
		}
	}
	for _, row := range s.approvals {
		if row.Ref != "" && row.Account != "" {
			targets[row.Account+"\x00"+row.Ref] = row
		}
	}
	return targets
}

func (s *Store) DisplayNames() map[string]string {
	s.displayMu.Lock()
	defer s.displayMu.Unlock()
	return cloneMap(s.displays)
}

// SetNames replaces the routing inventory. It also accepts labels when
// explicitly supplied, to preserve the existing NameCache interface.
func (s *Store) SetNames(n NameCache) error {
	n = cloneNames(n)
	if n.Items != nil {
		s.displayMu.Lock()
		err := s.write(fileNames, NameCache{Items: n.Items})
		if err == nil {
			s.displays = n.Items
		}
		s.displayMu.Unlock()
		if err != nil {
			return err
		}
		n.Items = nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.write(fileVaults, n); err != nil {
		return err
	}
	s.names = n
	return nil
}

// RefreshDisplays replaces labels for the active backlog, retaining previous
// names when a refresh cannot reach the backend.
func (s *Store) RefreshDisplays(targets map[string]Approval, labels map[string]string, drop map[string]bool) error {
	s.displayMu.Lock()
	defer s.displayMu.Unlock()
	for key := range targets {
		if labels[key] == "" && s.displays[key] != "" && !drop[key] {
			labels[key] = s.displays[key]
		}
	}
	if maps.Equal(s.displays, labels) {
		return nil
	}
	if err := s.write(fileNames, NameCache{Items: labels}); err != nil {
		return err
	}
	s.displays = labels
	return nil
}
