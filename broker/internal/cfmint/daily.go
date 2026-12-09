package cfmint

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/cfapi"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// Served is a token handed to one caller. Token is the secret value: it goes
// into that caller's response and nowhere else.
type Served struct {
	Token, AccountID, RecordID string
	Expires                    time.Time
}

// nameLabelMax bounds the project part of a token name, in bytes.
const nameLabelMax = 40

// discardTimeout bounds the delete of a token minted into a lock or a
// changed scope. It runs even if the caller has gone.
const discardTimeout = 15 * time.Second

var errArmOff = &Error{"locked", "daily arm is off"}

// TokenReason is the hold reason that keeps a minter in memory for one live
// token it minted, keyed by the token's record ID.
func TokenReason(recordID string) string { return "token " + recordID }

// Daily serves the project's daily deploy token for an approved scope. While
// the daily arm is on it reuses a live record minted under the current
// epochs whose value is in memory; otherwise it mints one, once per project
// at a time, named for the project and expiring when the arm ends. The
// record is written before Daily returns, and the minter is held in memory
// for as long as the record lives.
func (m *Manager) Daily(ctx context.Context, a store.CFScopeApproval) (Served, error) {
	if m.d.Arm().Until.IsZero() {
		return Served{}, errArmOff
	}
	pm := m.projectLock(a.Project)
	pm.Lock()
	defer pm.Unlock()
	// Another caller may have minted, or the arm ended, while this one
	// waited for the lock.
	arm := m.d.Arm()
	if arm.Until.IsZero() {
		return Served{}, errArmOff
	}
	if s, ok := m.reusable(a, arm); ok {
		return s, nil
	}
	return m.mintDaily(ctx, a, arm)
}

func (m *Manager) projectLock(project string) *sync.Mutex {
	m.mu.Lock()
	defer m.mu.Unlock()
	pm := m.minting[project]
	if pm == nil {
		pm = &sync.Mutex{}
		m.minting[project] = pm
	}
	return pm
}

// reusable finds a daily record for a that may still be served: minted
// under these epochs, not being replaced (ruling F13) or deleted, not past
// its expiry, and with its value in memory.
func (m *Manager) reusable(a store.CFScopeApproval, arm ArmState) (Served, bool) {
	now := m.d.Now()
	for _, t := range m.d.Store.CF().Tokens {
		if t.Mode != "daily" || t.Project != a.Project || t.Minter != a.Minter ||
			t.ArmEpoch != arm.Epoch || t.AllEpoch != arm.AllEpoch ||
			!t.GraceUntil.IsZero() || t.Deleting || !now.Before(t.Expires) {
			continue
		}
		m.mu.Lock()
		v, ok := m.values[t.ID]
		m.mu.Unlock()
		if ok {
			return Served{Token: v, AccountID: a.AccountID, RecordID: t.ID, Expires: t.Expires}, true
		}
	}
	return Served{}, false
}

// errScopeMoved stops the record write when the approval changed mid-mint.
var errScopeMoved = errors.New("the approved scope changed")

func (m *Manager) mintDaily(ctx context.Context, a store.CFScopeApproval, arm ArmState) (Served, error) {
	cfg := m.d.Config()
	var mc config.CFMinter
	if cfg != nil {
		mc = cfg.Minters[a.Minter]
	}
	if mc.Name == "" {
		return Served{}, &Error{"mint_failed", "no Cloudflare minter is configured under " + a.Minter}
	}
	var policies []cfapi.Policy
	if err := json.Unmarshal(a.Policies, &policies); err != nil || len(policies) == 0 {
		return Served{}, &Error{"mint_failed", "the approved scope's policies could not be read"}
	}
	// A private reason for the length of the mint; the record's own reason
	// takes over once it is written.
	reason := fmt.Sprintf("mint %s#%d", a.Project, m.seq.Add(1))
	if err := m.Load(a.Minter, reason); err != nil {
		return Served{}, err
	}
	defer m.Release(a.Minter, reason)
	tok := m.token(a.Minter)
	defer zero(tok)
	am := apiMinter(mc, tok)

	name := fmt.Sprintf("opgate %s %s daily %s", cfg.HostLabel, nameLabel(a.Project, a.Origin), m.d.Now().UTC().Format("2006-01-02"))
	summary := ScopeSummary(a, m.d.Store.CF().Minters[a.Minter])
	event := audit.Event{Type: "cf-mint", Project: a.Project,
		CF: &audit.CF{Minter: a.Minter, Scope: summary, Mode: "daily", Expires: arm.Until}}
	created, err := m.d.API.Create(ctx, am, cfapi.TokenSpec{Name: name, Policies: policies, ExpiresOn: arm.Until})
	if err != nil {
		me := m.mintError(err, tok, policies)
		event.Result, event.Word, event.Detail = "failed", me.Word, me.Detail
		m.d.Log(event)
		return Served{}, me
	}
	event.Result, event.CF.TokenID = "ok", created.ID
	m.d.Log(event)

	rec := store.CFToken{ID: created.ID, Minter: a.Minter, Name: name, Project: a.Project, Origin: a.Origin,
		Mode: "daily", Expires: arm.Until, ArmEpoch: arm.Epoch, AllEpoch: arm.AllEpoch}
	// A lock or an expiry while the mint was in flight moved an epoch: the
	// new token is already stale.
	if now := m.d.Arm(); now.Epoch != arm.Epoch || now.AllEpoch != arm.AllEpoch || now.Until.IsZero() {
		m.discard(ctx, am, rec, summary, "the daily arm ended during the mint")
		return Served{}, &Error{"locked", "the daily arm ended while the token was minted"}
	}
	// The approval is checked in the same store write that records the
	// token, so a replaced or revoked scope (which marks the project's
	// records for deletion in a write of its own) cannot miss this one.
	err = m.d.Store.UpdateCF(func(s *store.CFState) error {
		i := slices.IndexFunc(s.Scopes, func(x store.CFScopeApproval) bool { return x.Project == a.Project })
		if i < 0 || s.Scopes[i].Digest != a.Digest || s.Scopes[i].Minter != a.Minter {
			return errScopeMoved
		}
		s.Tokens = append(s.Tokens, rec)
		return nil
	})
	if err != nil {
		m.discard(ctx, am, rec, summary, "the token could not be recorded")
		if errors.Is(err, errScopeMoved) {
			return Served{}, &Error{"scope_changed", "the approved scope changed while the token was minted"}
		}
		return Served{}, &Error{"mint_failed", "the token record could not be written"}
	}
	m.mu.Lock()
	m.values[rec.ID] = created.Value
	m.addHold(a.Minter, TokenReason(rec.ID))
	m.mu.Unlock()
	return Served{Token: created.Value, AccountID: a.AccountID, RecordID: rec.ID, Expires: rec.Expires}, nil
}

// addHold records reason for a minter already in memory. Needs m.mu.
func (m *Manager) addHold(minter, reason string) {
	if m.holds[minter] == nil {
		m.holds[minter] = map[string]struct{}{}
	}
	m.holds[minter][reason] = struct{}{}
}

// discard deletes a token minted into a lock or a changed scope. If the
// delete fails the token is recorded as Deleting, with the minter held, so
// the next reconcile pass retries it.
func (m *Manager) discard(ctx context.Context, am cfapi.Minter, rec store.CFToken, summary, why string) {
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), discardTimeout)
	defer cancel()
	event := audit.Event{Type: "cf-delete", Result: "ok", Project: rec.Project, Detail: why,
		CF: &audit.CF{TokenID: rec.ID, Minter: rec.Minter, Scope: summary, Mode: rec.Mode, Expires: rec.Expires}}
	err := m.d.API.Delete(dctx, am, rec.ID)
	if err == nil {
		m.d.Log(event)
		return
	}
	event.Result, event.Detail = "failed", why+"; delete failed: "+scrub(err.Error(), am.Token)
	m.d.Log(event)
	rec.Deleting = true
	if m.d.Store.UpdateCF(func(s *store.CFState) error { s.Tokens = append(s.Tokens, rec); return nil }) == nil {
		m.mu.Lock()
		m.addHold(rec.Minter, TokenReason(rec.ID))
		m.mu.Unlock()
	}
}

// mintError maps a failed create to the caller's failure word (ruling F12).
// Every detail carries Cloudflare's own message, scrubbed of the minter.
func (m *Manager) mintError(err error, tok []byte, policies []cfapi.Policy) *Error {
	var ae *cfapi.APIError
	switch {
	case cfapi.IPRefused(err):
		return &Error{"mint_failed", m.ipRefusal()}
	case errors.As(err, &ae):
		msg := scrub(ae.Message, tok)
		switch {
		case ae.Status >= 500:
			return &Error{"mint_failed", fmt.Sprintf("Cloudflare returned %d: %s", ae.Status, msg)}
		case (ae.Status == http.StatusBadRequest || ae.Status == http.StatusForbidden) && namesScope(msg, policies):
			return &Error{"scope_unsupported", fmt.Sprintf("Cloudflare refused the scope (%d): %s", ae.Status, msg)}
		}
		return &Error{"mint_failed", fmt.Sprintf("Cloudflare refused the mint (%d): %s", ae.Status, msg)}
	}
	if cause, ok := cfapi.Unreachable(err); ok {
		return &Error{"mint_failed", "Cloudflare unreachable: " + scrub(cause.Error(), tok)}
	}
	return &Error{"mint_failed", "Cloudflare's answer could not be used: " + scrub(err.Error(), tok)}
}

// namesScope reports whether a refusal is about the scope: it names a
// permission group or a resource, rather than the minter or the request.
func namesScope(msg string, policies []cfapi.Policy) bool {
	low := strings.ToLower(msg)
	for _, w := range []string{"permission group", "resource", "com.cloudflare."} {
		if strings.Contains(low, w) {
			return true
		}
	}
	for _, p := range policies {
		for _, g := range p.PermissionGroups {
			if g.ID != "" && strings.Contains(msg, g.ID) {
				return true
			}
		}
	}
	return false
}

// nameLabel is the project part of a token name: the project's last path
// element, cut to nameLabelMax bytes, after "<remote>:" for a remote
// project. Spaces and control characters become "_" so the name keeps its
// word structure for cleanup.
func nameLabel(project, origin string) string {
	p := project
	if origin != "" {
		p = strings.TrimPrefix(p, "remote:"+origin+":")
	}
	base := path.Base(p)
	if len(base) > nameLabelMax {
		n := nameLabelMax
		for n > 0 && !utf8.RuneStart(base[n]) {
			n--
		}
		base = base[:n]
	}
	if origin != "" {
		base = origin + ":" + base
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return '_'
		}
		return r
	}, base)
}
