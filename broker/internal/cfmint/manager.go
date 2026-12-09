// Package cfmint manages Cloudflare minting tokens: it reads them through the
// seal, verifies them against Cloudflare and keeps the decrypted token in
// memory only while something holds it. The minter never leaves this package:
// it is not returned, logged, put in an audit event or in an error string.
package cfmint

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/cfapi"
	"github.com/dszp/agent-gate/broker/internal/cfscope"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/seal"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// ArmState is the daily arm's end time and the grants epochs.
type ArmState struct {
	Until           time.Time
	Epoch, AllEpoch uint64
}

// Deps is what a Manager needs from the daemon.
type Deps struct {
	API    cfapi.Client
	Store  *store.Store
	Sealed func(name string) ([]byte, error) // b.seal.Get; seal.ErrLocked when closed
	Config func() *config.Cloudflare         // nil when no [cloudflare]
	Arm    func() ArmState
	Log    func(audit.Event)
	Now    func() time.Time
	// ClientIP names this host's public address for the IP-refusal text. It
	// may be nil or return "" when the address is not known.
	ClientIP func() string
	// Egress learns this host's public address, for minted_ip = "egress".
	// It is a network call, made outside every lock. Nil means the address
	// cannot be learned, and egress-filtered mints fail.
	Egress func(ctx context.Context) (netip.Addr, error)
	// Vault returns the writer for stored-mode items, bound to one vault's
	// project service-account token. The caller of Stored owns that token
	// and Stored zeroes it; the writer must not keep it past the call. Nil
	// means stored mode cannot write.
	Vault func(saToken []byte) StoredWriter
	// ProjectToken reads the project service-account token of a vault that
	// may hold stored items, for a reconcile pass's refreshes and item
	// deletes. It returns seal.ErrLocked while the seal is closed and makes
	// no network call. The caller zeroes the token. Nil means a pass never
	// writes 1Password.
	ProjectToken func(vaultID string) ([]byte, error)
}

// Manager owns the minters' in-memory state.
type Manager struct {
	d Deps

	mu      sync.Mutex
	loaded  map[string][]byte              // decrypted minters
	holds   map[string]map[string]struct{} // minter -> reasons to keep it loaded
	seq     atomic.Uint64                  // private reasons for Verify and mints
	values  map[string]string              // token record ID -> minted value, memory only
	minting map[string]chan struct{}       // project -> one daily mint at a time
	// locked holds the arm epoch under which Lock stopped daily mints, by
	// project; the key "" is every project. A new arm epoch lifts it.
	locked map[string]uint64
	// cleaned names the minters whose previous-boot leftovers have been
	// listed and deleted; cleanup runs once per minter per boot.
	cleaned map[string]bool
	// egIP, egAt and egOK are the last public address learned and when; egMu
	// guards only them, never a probe.
	egMu sync.Mutex
	egIP netip.Addr
	egAt time.Time
	egOK bool
	// lastSweep is when the hourly part of a pass last ran.
	lastSweep time.Time
	// delRetry and extRetry hold, by record ID, when a failed delete or
	// expiry update may next be tried. Guarded by pass.
	delRetry, extRetry map[string]time.Time
	// storedMu serializes the stored part of a pass, and guards refRetry
	// (by project) and itemRetry (by vault/item): when a failed refresh or
	// item delete may next be tried.
	storedMu            sync.Mutex
	refRetry, itemRetry map[string]time.Time

	// pass serializes Reconcile, Lock's deletes and Cleanup, so no token is
	// deleted twice. gate is held shared by every mint from its create to
	// its record write, and exclusively by cleanup's listing, so a token
	// whose record is still being written never looks like an orphan.
	pass sync.Mutex
	gate sync.RWMutex
}

// New returns a Manager. Now defaults to time.Now.
func New(d Deps) *Manager {
	if d.Now == nil {
		d.Now = time.Now
	}
	return &Manager{d: d, loaded: map[string][]byte{}, holds: map[string]map[string]struct{}{},
		values: map[string]string{}, minting: map[string]chan struct{}{}, locked: map[string]uint64{}, cleaned: map[string]bool{},
		delRetry: map[string]time.Time{}, extRetry: map[string]time.Time{}, refRetry: map[string]time.Time{}, itemRetry: map[string]time.Time{}}
}

// Load puts the minter in memory and records reason as a reason to keep it
// there, in one step, so nothing can drop it between the two. It reads the
// seal only when the minter is not already cached and makes no network call.
// Reasons are plain labels ("daily", "change <id>"); the same reason twice is
// one reason. A closed seal gives the word "locked"; a minter never enrolled
// gives "not_enrolled".
func (m *Manager) Load(minter, reason string) error { return m.load(minter, reason, false) }

// Reload is Load that always reads the seal again and replaces the cached
// copy. Enrolment uses it after sealing a new token.
func (m *Manager) Reload(minter, reason string) error { return m.load(minter, reason, true) }

func (m *Manager) load(minter, reason string, force bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.loaded[minter]; !ok || force {
		tok, err := m.d.Sealed(SealName(minter))
		if err != nil {
			switch {
			case errors.Is(err, seal.ErrLocked):
				return &Error{"locked", "the seal is closed; the Cloudflare minter cannot be read"}
			case errors.Is(err, seal.ErrNotFound), errors.Is(err, os.ErrNotExist):
				return &Error{"not_enrolled", "no Cloudflare minter is enrolled under " + minter}
			}
			return &Error{"mint_failed", "the Cloudflare minter could not be read"}
		}
		if len(bytes.TrimSpace(tok)) == 0 {
			zero(tok)
			return &Error{"not_enrolled", "no Cloudflare minter is enrolled under " + minter}
		}
		zero(m.loaded[minter])
		m.loaded[minter] = tok
	}
	if m.holds[minter] == nil {
		m.holds[minter] = map[string]struct{}{}
	}
	m.holds[minter][reason] = struct{}{}
	return nil
}

// Loaded reports whether the decrypted minter is in memory.
func (m *Manager) Loaded(minter string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.loaded[minter]
	return ok
}

// Release removes one reason. Releasing a reason that is not held does
// nothing. When the last reason goes the minter is dropped from memory and its
// bytes zeroed; Release reports whether it dropped it.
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
	tok, ok := m.loaded[minter]
	if !ok {
		return false
	}
	zero(tok)
	delete(m.loaded, minter)
	return true
}

// Held reports whether any reason still keeps the minter in memory.
func (m *Manager) Held(minter string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.holds[minter]) > 0
}

// token returns a private copy of the loaded minter, nil if not loaded. The
// caller clears it.
func (m *Manager) token(minter string) []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return bytes.Clone(m.loaded[minter])
}

// Verify checks the minter against Cloudflare and records the result. The
// minter comes from memory or else through the seal. A refused or failing
// verification is recorded as the minter's status and returned with a nil
// error; the error is for what stops the check running at all (an unknown
// minter, a closed seal, a minter never enrolled). Unless something holds it,
// the minter is dropped from memory when Verify returns.
func (m *Manager) Verify(ctx context.Context, minter string) (store.CFMinterStatus, error) {
	cfg := m.d.Config()
	var mc config.CFMinter
	if cfg != nil {
		mc = cfg.Minters[minter]
	}
	if mc.Name == "" {
		return store.CFMinterStatus{}, &Error{"bad_request", "no Cloudflare minter is configured under " + minter}
	}
	// Hold the minter under a private reason for the length of the check: it
	// is never dropped under us, and never dropped from under anyone else.
	reason := fmt.Sprintf("verify#%d", m.seq.Add(1))
	if err := m.Load(minter, reason); err != nil {
		return store.CFMinterStatus{}, err
	}
	defer m.Release(minter, reason)
	tok := m.token(minter)
	defer zero(tok)
	st := m.check(ctx, mc, cfg.Deny, tok)
	st.VerifiedAt = m.d.Now().UTC()
	prev := m.d.Store.CF().Minters[minter]
	st.ExpiryUpdate = prev.ExpiryUpdate
	if err := m.d.Store.UpdateCF(func(s *store.CFState) error {
		if s.Minters == nil {
			s.Minters = map[string]store.CFMinterStatus{}
		}
		s.Minters[minter] = st
		return nil
	}); err != nil {
		return st, &Error{"mint_failed", "could not record the minter status"}
	}
	result := "ok"
	if st.Status != "active" {
		result = "failed"
	}
	m.d.Log(audit.Event{Type: "cf-minter-verify", Result: result, Detail: "minter " + minter + ": " + st.Status,
		CF: &audit.CF{Minter: minter, Expires: st.Expires}})
	return st, nil
}

// ipRefusal is the spec's text for a minter its own IP filter refused.
func (m *Manager) ipRefusal() string {
	ip := "an unknown address"
	if m.d.ClientIP != nil {
		if v := m.d.ClientIP(); v != "" {
			ip = v
		}
	}
	return "minter refused from " + ip + "; edit the minter's IP filter in the Cloudflare dashboard"
}

// check runs the Cloudflare calls and builds the status to store. Every string
// it takes from a lower layer is scrubbed of the minter.
func (m *Manager) check(ctx context.Context, mc config.CFMinter, extraDeny []string, tok []byte) store.CFMinterStatus {
	var st store.CFMinterStatus
	am := apiMinter(mc, tok)
	fail := func(err error) store.CFMinterStatus {
		if cfapi.IPRefused(err) {
			st.Status = "failed: refused by the minter's IP filter"
			st.LastError = m.ipRefusal()
			return st
		}
		st.Status = "failed: " + scrub(err.Error(), tok)
		st.LastError = st.Status
		return st
	}
	v, err := m.d.API.Verify(ctx, am)
	if err != nil {
		return fail(err)
	}
	st.Expires = v.ExpiresOn
	groups, err := m.d.API.PermissionGroups(ctx, am)
	if err != nil {
		return fail(err)
	}
	st.Groups = make([]store.CFGroup, len(groups))
	for i, g := range groups {
		st.Groups[i] = store.CFGroup{ID: g.ID, Name: g.Name, Scopes: slices.Clone(g.Scopes)}
	}
	if v.Status != "active" {
		st.Status = "failed: token status is " + scrub(fmt.Sprintf("%q", v.Status), tok)
		st.LastError = st.Status
		return st
	}
	if _, err := cfscope.NewDenier(groups, extraDeny, cfapi.Kind(mc.Kind)); err != nil {
		st.Status = "failed: " + scrub(err.Error(), tok)
		st.LastError = st.Status
		return st
	}
	st.Status = "active"
	return st
}

// ZoneID looks a zone up with the minter, which the caller must hold. It is
// how approval-time resolution names a zone's ID (cfscope.ZoneResolver, one
// minter). A zone Cloudflare does not know gives scope_unsupported; any other
// failure mint_failed. Neither carries the minter value.
func (m *Manager) ZoneID(ctx context.Context, minter, accountID, zone string) (string, error) {
	var mc config.CFMinter
	if cfg := m.d.Config(); cfg != nil {
		mc = cfg.Minters[minter]
	}
	if mc.Name == "" {
		return "", &Error{"bad_request", "no Cloudflare minter is configured under " + minter}
	}
	tok := m.token(minter)
	if tok == nil {
		return "", &Error{"locked", "the Cloudflare minter " + minter + " is not loaded"}
	}
	defer zero(tok)
	id, err := m.d.API.ZoneID(ctx, apiMinter(mc, tok), accountID, zone)
	if err == nil {
		return id, nil
	}
	var ae *cfapi.APIError
	if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		return "", &Error{"scope_unsupported", fmt.Sprintf("zone %q was not found in account %s", zone, accountID)}
	}
	return "", &Error{"mint_failed", fmt.Sprintf("looking up zone %q failed: %s", zone, scrub(err.Error(), tok))}
}
