// Package ghmint manages GitHub App installation tokens: it holds the app
// keys read through the seal while something needs them, mints daily and
// per-change tokens, and revokes every token it minted on a lock, at the end
// of its window, at a clean stop and, after a crash, at the next seal
// opening.
//
// A token value lives in three places only: Manager.values, the caller's
// Served, and the token's ghbox record, which only the revocation private
// key opens. It is never logged, put in an audit event, an error or a store
// field.
package ghmint

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/ghapi"
	"github.com/dszp/agent-gate/broker/internal/ghscope"
	"github.com/dszp/agent-gate/broker/internal/seal"
	"github.com/dszp/agent-gate/broker/internal/store"
)

const (
	// ReuseMin is the time a token must have left to be served again.
	ReuseMin = 10 * time.Minute
	// ReplaceGrace is how long a replaced token is left for a caller that
	// may still hold it, before it is revoked.
	ReplaceGrace = 15 * time.Minute
	// MintTimeout bounds one mint once a caller holds its turn. The mint
	// runs on its own context, so it completes, and is recorded or revoked,
	// even when the caller has gone.
	MintTimeout = 40 * time.Second
	// RetryEvery bounds how often a pass retries one failed revoke.
	RetryEvery = time.Minute
	// revokeTimeout bounds the revoke of a token minted into a lock.
	revokeTimeout = 15 * time.Second
)

// Seal names of the revocation key pair. The public key is readable while
// the seal is closed, so a record can always be written; the private key
// only while it is open.
const (
	RevokePubName = "gh-revoke-pub"
	RevokeKeyName = "gh-revoke-key"
)

// Token modes.
const (
	ModeDaily  = "daily"
	ModeChange = "change"
)

// SealName is the name a minter's app private key is sealed under.
func SealName(minter string) string { return "gh-minter-" + minter }

// ChangeReason is the hold that keeps a minter's key in memory for an
// approved change until it ends. The daemon takes it at approval, while the
// seal is open; a pass releases it once the change has ended.
func ChangeReason(changeID string) string { return "change " + changeID }

// ArmState is the daily arm's end time and the grants epochs. A zero Until
// means the arm is off.
type ArmState struct {
	Until           time.Time
	Epoch, AllEpoch uint64
}

// Deps is what a Manager needs from the daemon.
type Deps struct {
	API   ghapi.Client
	Store *store.Store
	// Sealed reads the seal: seal.ErrLocked while it is closed.
	Sealed func(name string) ([]byte, error)
	// SealedAlways reads a value that stays readable while the seal is
	// closed: the revocation public key.
	SealedAlways func(name string) ([]byte, error)
	Config       func() *config.GitHub // nil when no [github]
	Arm          func() ArmState
	Log          func(audit.Event)
	Now          func() time.Time
}

// Served is a token handed to one caller. Token goes into that caller's
// response and nowhere else. ExpiresAt is when the token stops working: its
// GitHub expiry, or its window's end when that comes first.
type Served struct {
	Token     string
	ExpiresAt time.Time
	RecordID  string
}

// Error is what every serve, mint and lock path returns. Word is a failure
// word the daemon maps to an exit code; Detail is safe to show a caller.
type Error struct{ Word, Detail string }

func (e *Error) Error() string { return e.Word + ": " + e.Detail }

// Manager owns the keys and token values in memory.
type Manager struct {
	d Deps

	mu     sync.Mutex
	loaded map[string][]byte              // decrypted app keys, PEM
	holds  map[string]map[string]struct{} // minter -> reasons to keep its key
	// values holds the value of each token that may be served, by record
	// ID. A token to be ended moves to revoking before anything else, so
	// serving stops even when the store cannot record it.
	values map[string]string
	// revoking holds tokens to revoke and never serve: doomed ones, ones
	// recovered from boxes (which prove nothing about who wrote them) and
	// ones whose record could not be written. A pass retries each until it
	// is revoked and its record removed, or it has expired.
	revoking map[string]pending
	turns    map[string]chan struct{} // one mint at a time per project or change
	// locked holds the arm epoch under which a lock stopped daily mints, by
	// project; "" is every project. A new arm epoch lifts it.
	locked map[string]uint64
	// lockedChanges are changes a lock ended whose Locked flag is not yet
	// written. They count as locked everywhere; a pass writes them.
	lockedChanges map[string]bool
	// withdrawals counts, by origin (a remote machine's name), how often the
	// config withdrew or re-defined it. A mint for an origin records the
	// count it started under and is refused if it changed before its record
	// is written.
	withdrawals map[string]uint64
	stopped     bool // Shutdown ran: nothing more is minted or served
	seq         atomic.Uint64
	inflight    atomic.Int64 // mints between their gate and their outcome

	// retry holds, by record ID, when a failed revoke may next be tried by
	// a pass. Guarded by pass.
	retry map[string]time.Time
	// pass serializes every revoke, so no token is revoked twice. gate is
	// held shared by a mint from its create until its value is in memory,
	// and exclusively by SealOpened, which would otherwise take a record
	// whose value is about to arrive for an earlier run's.
	pass sync.Mutex
	gate sync.RWMutex
}

// New returns a Manager. Now defaults to time.Now.
func New(d Deps) *Manager {
	if d.Now == nil {
		d.Now = time.Now
	}
	return &Manager{d: d, loaded: map[string][]byte{}, holds: map[string]map[string]struct{}{},
		values: map[string]string{}, turns: map[string]chan struct{}{}, locked: map[string]uint64{},
		revoking: map[string]pending{}, lockedChanges: map[string]bool{}, withdrawals: map[string]uint64{},
		retry: map[string]time.Time{}}
}

// pending is a token to revoke: its record and its value.
type pending struct {
	rec   store.GHToken
	value string
}

// updateGH writes the GitHub state. A test replaces it to make writes fail.
var updateGH = func(s *store.Store, f func(*store.GHState) error) error { return s.UpdateGH(f) }

// Load puts the minter's key in memory and records reason as a reason to
// keep it there, in one step. It reads the seal only when the key is not
// already in memory, and makes no network call. A closed seal gives
// "locked"; a minter never enrolled "not_enrolled".
func (m *Manager) Load(minter, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.loaded[minter]; !ok {
		key, err := m.readKey(minter)
		if err != nil {
			return err
		}
		m.loaded[minter] = key
	}
	m.addHold(minter, reason)
	return nil
}

// Reload is Load for a key just enrolled: it always reads the seal and
// replaces any copy in memory, so a hold taken on the earlier key does not
// keep minting with it. The old copy is zeroed; on failure it stays.
func (m *Manager) Reload(minter, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key, err := m.readKey(minter)
	if err != nil {
		return err
	}
	if old, ok := m.loaded[minter]; ok {
		clear(old)
	}
	m.loaded[minter] = key
	m.addHold(minter, reason)
	return nil
}

// readKey reads a minter's key from the seal. Needs m.mu.
func (m *Manager) readKey(minter string) ([]byte, error) {
	key, err := m.d.Sealed(SealName(minter))
	if err != nil {
		switch {
		case errors.Is(err, seal.ErrLocked):
			return nil, &Error{"locked", "the seal is closed; the GitHub App key cannot be read"}
		case errors.Is(err, seal.ErrNotFound), errors.Is(err, os.ErrNotExist):
			return nil, &Error{"not_enrolled", "no GitHub App key is enrolled under " + minter}
		}
		return nil, &Error{"mint_failed", "the GitHub App key could not be read"}
	}
	if len(bytes.TrimSpace(key)) == 0 {
		clear(key)
		return nil, &Error{"not_enrolled", "no GitHub App key is enrolled under " + minter}
	}
	return key, nil
}

// addHold records reason for a minter. Needs m.mu.
func (m *Manager) addHold(minter, reason string) {
	if m.holds[minter] == nil {
		m.holds[minter] = map[string]struct{}{}
	}
	m.holds[minter][reason] = struct{}{}
}

// Release removes one reason. When the last goes the key is dropped from
// memory and its bytes zeroed; Release reports whether it dropped it.
func (m *Manager) Release(minter, reason string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.holds[minter][reason]; !ok {
		return false
	}
	delete(m.holds[minter], reason)
	if len(m.holds[minter]) > 0 {
		return false
	}
	delete(m.holds, minter)
	key, ok := m.loaded[minter]
	if !ok {
		return false
	}
	clear(key)
	delete(m.loaded, minter)
	return true
}

// Held reports whether any reason keeps the minter's key in memory.
func (m *Manager) Held(minter string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.holds[minter]) > 0
}

// apiMinter returns the ghapi form of a loaded minter. The caller holds a
// reason for it.
func (m *Manager) apiMinter(mc config.GHMinter) (ghapi.Minter, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	pemKey, ok := m.loaded[mc.Name]
	if !ok {
		return ghapi.Minter{}, &Error{"locked", "the GitHub App key of " + mc.Name + " is not in memory"}
	}
	key, err := ghapi.ParseKey(pemKey)
	if err != nil {
		return ghapi.Minter{}, &Error{"mint_failed", "the GitHub App key of " + mc.Name + " could not be read: " + err.Error()}
	}
	return ghapi.Minter{ClientID: mc.ClientID, InstallationID: mc.InstallationID, Key: key}, nil
}

func (m *Manager) minterConfig(minter string) (config.GHMinter, bool) {
	cfg := m.d.Config()
	if cfg == nil {
		return config.GHMinter{}, false
	}
	mc, ok := cfg.Minters[minter]
	return mc, ok && mc.Name != ""
}

// Verify checks the installation against GitHub and records the result as
// the minter's status. A failed check is recorded and also returned: an
// account or type other than configured gives mint_failed, and minting is
// refused until a verification passes; a suspended or deleted installation
// gives scope_unsupported. Unless something holds it, the key is dropped
// from memory when Verify returns.
func (m *Manager) Verify(ctx context.Context, minter string) (store.GHMinterStatus, error) {
	mc, ok := m.minterConfig(minter)
	if !ok {
		return store.GHMinterStatus{}, &Error{"bad_request", "no GitHub minter is configured under " + minter}
	}
	reason := fmt.Sprintf("verify#%d", m.seq.Add(1))
	if err := m.Load(minter, reason); err != nil {
		return store.GHMinterStatus{}, err
	}
	defer m.Release(minter, reason)
	am, err := m.apiMinter(mc)
	if err != nil {
		return store.GHMinterStatus{}, err
	}
	st := store.GHMinterStatus{Checked: m.d.Now().UTC(), Verified: IdentityOf(mc)}
	var fail *Error
	inst, err := m.d.API.Installation(ctx, am)
	if err != nil {
		fail = ghError(err, "the installation check")
	} else {
		st.Account, st.AccountType, st.Selection = inst.Account, inst.AccountType, inst.RepositorySelection
		st.Permissions, st.Suspended = inst.Permissions, inst.Suspended
		switch {
		case !strings.EqualFold(inst.Account, mc.Account) || inst.AccountType != mc.AccountType:
			fail = &Error{"mint_failed", fmt.Sprintf("installation %d belongs to %s %q, not the configured %s %q; minting is refused",
				mc.InstallationID, inst.AccountType, inst.Account, mc.AccountType, mc.Account)}
		case inst.Suspended:
			fail = &Error{"scope_unsupported", fmt.Sprintf("installation %d is suspended", mc.InstallationID)}
		}
	}
	st.OK = fail == nil
	if fail != nil {
		// The word leads, so mintAllowed refuses with the same one.
		st.Error = fail.Word + ": " + fail.Detail
	}
	if werr := updateGH(m.d.Store, func(s *store.GHState) error {
		if s.Minters == nil {
			s.Minters = map[string]store.GHMinterStatus{}
		}
		st.LastMintError = s.Minters[minter].LastMintError
		s.Minters[minter] = st
		return nil
	}); werr != nil {
		return st, &Error{"unavailable", "could not record the minter status"}
	}
	what := fmt.Sprintf("minter %s, installation %d", minter, mc.InstallationID)
	if err == nil {
		what += fmt.Sprintf(" (%s %s, %s repositories, permissions %s)", st.AccountType, st.Account, st.Selection, permSummary(st.Permissions))
	}
	ev := audit.Event{Type: "gh-minter-verify", Result: "ok", Detail: what + ": verified", GH: &audit.GH{Minter: minter}}
	if fail != nil {
		ev.Result, ev.Word, ev.Detail = "failed", fail.Word, what+": "+fail.Detail
		m.d.Log(ev)
		return st, fail
	}
	m.d.Log(ev)
	return st, nil
}

// mintAllowed is the check every mint makes before it reaches GitHub: the
// minter is configured, its last verification passed, and the account it
// found is still the configured one. It makes no network call.
func (m *Manager) mintAllowed(minter string) (config.GHMinter, *Error) {
	mc, ok := m.minterConfig(minter)
	if !ok {
		return mc, &Error{"mint_failed", "no GitHub minter is configured under " + minter}
	}
	st := m.d.Store.GH().Minters[minter]
	switch {
	case st.Checked.IsZero():
		return mc, &Error{"mint_failed", "the GitHub minter " + minter + " has not been verified"}
	case !VerifiedAs(st, mc):
		return mc, &Error{"mint_failed", "the GitHub minter " + minter + " was re-pointed since it was verified; verify it again"}
	case !st.OK:
		word, detail, ok := strings.Cut(st.Error, ": ")
		if !ok || (word != "scope_unsupported" && word != "mint_failed") {
			word, detail = "mint_failed", st.Error
		}
		return mc, &Error{word, "the GitHub minter " + minter + " is not usable: " + detail}
	case !strings.EqualFold(st.Account, mc.Account) || st.AccountType != mc.AccountType:
		return mc, &Error{"mint_failed", "the GitHub minter " + minter + "'s configured account changed since it was verified; verify it again"}
	}
	return mc, nil
}

// ghError maps a failed GitHub call to a failure word. A refusal about the
// installation or the repositories (403, 404, 422) is scope_unsupported,
// with GitHub's message; anything else is mint_failed.
func ghError(err error, what string) *Error {
	var ae *ghapi.APIError
	if errors.As(err, &ae) {
		switch ae.Status {
		case http.StatusForbidden, http.StatusNotFound, http.StatusUnprocessableEntity:
			return &Error{"scope_unsupported", fmt.Sprintf("GitHub refused %s (%d): %s", what, ae.Status, ae.Message)}
		}
		if ae.Status >= 500 {
			return &Error{"mint_failed", fmt.Sprintf("GitHub returned %d for %s: %s", ae.Status, what, ae.Message)}
		}
		return &Error{"mint_failed", fmt.Sprintf("GitHub refused %s (%d): %s", what, ae.Status, ae.Message)}
	}
	return &Error{"mint_failed", "GitHub unreachable or its answer unusable for " + what + ": " + err.Error()}
}

// tokenGone reports a revoke GitHub refused because the token no longer
// authenticates: it was revoked or has expired, so it is ended.
func tokenGone(err error) bool {
	var ae *ghapi.APIError
	return errors.As(err, &ae) && ae.Status == http.StatusUnauthorized
}

// scrub removes value from s: the second wall behind ghapi's own scrubbing.
func scrub(s, value string) string {
	if value == "" {
		return s
	}
	return strings.ReplaceAll(s, value, "[redacted]")
}

func newRecordID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b) // never fails
	return "ght_" + hex.EncodeToString(b)
}

// describe names a token for the audit log, never by its value.
func describe(t store.GHToken) string {
	s := fmt.Sprintf("minter %s, %s token %s, expires %s", t.Minter, t.Mode, t.ID, t.ExpiresAt.UTC().Format(time.RFC3339))
	if t.Change != "" {
		s += ", change " + t.Change
	}
	return s
}

// auditGH is the audit form of a token record: what it is, never its value.
// The complete scope comes from the record's canonical form.
func auditGH(t store.GHToken) *audit.GH {
	g := &audit.GH{TokenID: t.ID, Minter: t.Minter, Scope: t.Scope, Change: t.Change, Mode: t.Mode, Expires: t.ExpiresAt}
	ScopeAudit(g, t.Canonical)
	return g
}

// ScopeAudit fills g's complete scope (every repository and permission)
// from a scope's canonical JSON, and its summary when g has none. A scope
// that does not parse leaves g as it is.
func ScopeAudit(g *audit.GH, canonical []byte) {
	if len(canonical) == 0 {
		return
	}
	s, err := ghscope.Parse(canonical)
	if err != nil {
		return
	}
	scopeAudit(g, s)
}

func scopeAudit(g *audit.GH, s ghscope.Scope) {
	g.Repositories, g.Permissions = slices.Clone(s.Repositories), maps.Clone(s.Permissions)
	slices.Sort(g.Repositories)
	if g.Scope == "" {
		g.Scope = ghscope.Summary(ghscope.Lines(s))
	}
}

// IdentityOf is the identity an approval or change made through mc is
// bound to.
func IdentityOf(mc config.GHMinter) store.GHIdentity {
	return store.GHIdentity{Account: mc.Account, ClientID: mc.ClientID, InstallationID: mc.InstallationID}
}

// VerifiedAs reports whether st, a minter's last verification, was made
// against the minter as mc configures it now: the same app, installation
// and account. A status from before a re-point counts as no verification
// at all, whatever it found. (Whether the installation reported the
// configured account type is part of what the verification found.)
func VerifiedAs(st store.GHMinterStatus, mc config.GHMinter) bool {
	return !st.Checked.IsZero() && st.Verified.Matches(IdentityOf(mc))
}

// identityMatches reports whether the minter is still configured as the
// installation an approval or change was granted against.
func (m *Manager) identityMatches(minter string, id store.GHIdentity) bool {
	mc, ok := m.minterConfig(minter)
	return ok && IdentityOf(mc).Matches(id)
}

// permSummary is "contents: write, metadata: read", sorted by name.
func permSummary(p map[string]string) string {
	parts := make([]string, 0, len(p))
	for _, k := range slices.Sorted(maps.Keys(p)) {
		parts = append(parts, k+": "+p[k])
	}
	return strings.Join(parts, ", ")
}

func earlier(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}
