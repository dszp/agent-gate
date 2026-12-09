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
	"slices"
	"sync"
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
}

// Manager owns the minters' in-memory state.
type Manager struct {
	d Deps

	mu     sync.Mutex
	loaded map[string][]byte              // decrypted minters
	holds  map[string]map[string]struct{} // minter -> reasons to keep it loaded
}

// New returns a Manager. Now defaults to time.Now.
func New(d Deps) *Manager {
	if d.Now == nil {
		d.Now = time.Now
	}
	return &Manager{d: d, loaded: map[string][]byte{}, holds: map[string]map[string]struct{}{}}
}

// Load reads the minter through the seal and caches it in memory, replacing
// and zeroing any earlier copy. It makes no network call. A closed seal gives
// the word "locked"; a minter that was never enrolled gives "not_enrolled".
func (m *Manager) Load(minter string) error {
	tok, err := m.d.Sealed(SealName(minter))
	if err != nil {
		if errors.Is(err, seal.ErrLocked) {
			return &Error{"locked", "the seal is closed; the Cloudflare minter cannot be read"}
		}
		return &Error{"not_enrolled", "no Cloudflare minter is enrolled under " + minter}
	}
	if len(bytes.TrimSpace(tok)) == 0 {
		zero(tok)
		return &Error{"not_enrolled", "no Cloudflare minter is enrolled under " + minter}
	}
	m.mu.Lock()
	zero(m.loaded[minter])
	m.loaded[minter] = tok
	m.mu.Unlock()
	return nil
}

// Loaded reports whether the decrypted minter is in memory.
func (m *Manager) Loaded(minter string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.loaded[minter]
	return ok
}

// Hold records a reason to keep the minter in memory. Reasons are plain labels
// ("daily", "change <id>"); the same reason held twice is one reason.
func (m *Manager) Hold(minter, reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.holds[minter] == nil {
		m.holds[minter] = map[string]struct{}{}
	}
	m.holds[minter][reason] = struct{}{}
}

// Release removes one reason. When none remain the minter is dropped from
// memory and its bytes are zeroed; Release reports whether it was dropped.
func (m *Manager) Release(minter, reason string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.holds[minter], reason)
	if len(m.holds[minter]) > 0 {
		return false
	}
	delete(m.holds, minter)
	return m.dropLocked(minter)
}

// Held reports whether any reason still keeps the minter in memory.
func (m *Manager) Held(minter string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.holds[minter]) > 0
}

// DropIfIdle drops the minter unless a reason holds it.
func (m *Manager) DropIfIdle(minter string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.holds[minter]) > 0 {
		return false
	}
	return m.dropLocked(minter)
}

func (m *Manager) dropLocked(minter string) bool {
	tok, ok := m.loaded[minter]
	if !ok {
		return false
	}
	zero(tok)
	delete(m.loaded, minter)
	return true
}

// token returns a private copy of the loaded minter. The caller clears it.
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
	defer m.DropIfIdle(minter)
	if !m.Loaded(minter) {
		if err := m.Load(minter); err != nil {
			return store.CFMinterStatus{}, err
		}
	}
	tok := m.token(minter)
	defer zero(tok)
	if tok == nil {
		return store.CFMinterStatus{}, &Error{"not_enrolled", "no Cloudflare minter is enrolled under " + minter}
	}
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

// check runs the Cloudflare calls and builds the status to store. Every string
// it takes from a lower layer is scrubbed of the minter.
func (m *Manager) check(ctx context.Context, mc config.CFMinter, extraDeny []string, tok []byte) store.CFMinterStatus {
	var st store.CFMinterStatus
	am := apiMinter(mc, tok)
	fail := func(err error) store.CFMinterStatus {
		if cfapi.IPRefused(err) {
			ip := "an unknown address"
			if m.d.ClientIP != nil {
				if v := m.d.ClientIP(); v != "" {
					ip = v
				}
			}
			st.Status = "failed: refused by the minter's IP filter"
			st.LastError = "minter refused from " + ip + "; edit the minter's IP filter in the Cloudflare dashboard"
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
	if _, err := cfscope.NewDenier(groups, extraDeny); err != nil {
		st.Status = "failed: " + scrub(err.Error(), tok)
		st.LastError = st.Status
		return st
	}
	st.Status = "active"
	return st
}
