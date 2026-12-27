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

// nameLabelMax bounds the project path element in a token name, in bytes.
const nameLabelMax = 40

// nameMax is Cloudflare's limit on a token name.
const nameMax = 120

// MintTimeout bounds one mint, once a caller holds the project's turn. The
// mint runs on its own context, not the caller's, so it completes (and is
// recorded) even when that caller has gone.
const MintTimeout = 40 * time.Second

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
	if a.Mode == "stored" {
		return Served{}, errStoredDaily
	}
	if m.d.Arm().Until.IsZero() {
		return Served{}, errArmOff
	}
	// One mint per project at a time. A caller waiting its turn stops
	// waiting when its own context ends.
	turn := m.projectTurn(a.Project)
	select {
	case turn <- struct{}{}:
	case <-ctx.Done():
		return Served{}, &Error{"unavailable", "connection closed"}
	}
	s, retired, err := m.dailyHeld(ctx, a)
	<-turn
	// A token whose egress address moved is deleted once the turn is free.
	m.retire(ctx, retired, "the minted IP filter changed")
	return s, err
}

// dailyHeld serves or mints a's daily token; the caller holds the project's
// turn. retired is any token it marked Deleting because this host's address
// moved: the caller deletes it after releasing the turn.
func (m *Manager) dailyHeld(ctx context.Context, a store.CFScopeApproval) (s Served, retired []store.CFToken, err error) {
	// Another caller may have minted, or the arm ended, while this one
	// waited.
	arm := m.d.Arm()
	if arm.Until.IsZero() {
		return Served{}, nil, errArmOff
	}
	if m.lockedFor(a.Project, arm) {
		return Served{}, nil, errCFLocked
	}
	// The probe, like the mint, runs on its own context: it completes and
	// is recorded even when this caller has gone.
	mctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), MintTimeout)
	defer cancel()
	if s, rec, ok := m.reusable(a, arm); ok {
		var mc config.CFMinter
		if cfg := m.d.Config(); cfg != nil {
			mc = cfg.Minters[a.Minter]
		}
		moved, _, perr := m.filterMoved(mctx, mc, a.Origin, rec)
		switch {
		case perr != nil:
			return Served{}, nil, perr
		case !moved:
			return s, nil, nil
		}
		// The address or the configured filter changed: this token is
		// unservable from here on, and the one minted below replaces it.
		if merr := m.markDeleting(rec); merr != nil {
			return Served{}, nil, merr
		}
		retired = []store.CFToken{rec}
	}
	s, err = m.mintDaily(mctx, a, arm, "")
	return s, retired, err
}

var errCFLocked = &Error{"locked", "Cloudflare tokens were locked; they mint again after the next daily arm"}

// lockedFor reports whether Lock stopped daily mints for project under
// this arm epoch.
func (m *Manager) lockedFor(project string, arm ArmState) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, k := range []string{"", project} {
		if e, ok := m.locked[k]; ok && e == arm.Epoch {
			return true
		}
	}
	return false
}

// projectTurn is the project's one-slot semaphore for daily mints.
func (m *Manager) projectTurn(project string) chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	turn := m.minting[project]
	if turn == nil {
		turn = make(chan struct{}, 1)
		m.minting[project] = turn
	}
	return turn
}

// Current reports whether a daily record may still be handed out: it exists,
// is neither being replaced nor deleted, is unexpired, and was minted under
// the arm's current epochs. The daemon asks just before it answers, so a
// lock that lands after Daily returned is still honoured.
func (m *Manager) Current(recordID string) bool {
	arm := m.d.Arm()
	if arm.Until.IsZero() {
		return false
	}
	for _, t := range m.d.Store.CF().Tokens {
		if t.ID == recordID {
			return t.Mode == "daily" && !t.Deleting && t.GraceUntil.IsZero() &&
				t.ArmEpoch == arm.Epoch && t.AllEpoch == arm.AllEpoch && m.d.Now().Before(t.Expires) && !m.ipStale(t)
		}
	}
	return false
}

// reusable finds a daily record for a that may still be served: minted
// under these epochs, not being replaced (ruling F13) or deleted, not past
// its expiry, and with its value in memory.
func (m *Manager) reusable(a store.CFScopeApproval, arm ArmState) (Served, store.CFToken, bool) {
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
			return Served{Token: v, AccountID: a.AccountID, RecordID: t.ID, Expires: t.Expires}, t, true
		}
	}
	return Served{}, store.CFToken{}, false
}

// errScopeMoved and errArmMoved stop the record write when the approval or
// the arm changed mid-mint.
var (
	errScopeMoved = errors.New("the approved scope changed")
	errArmMoved   = errors.New("the daily arm ended")
)

// mintDaily mints and records a daily token for a under arm. replaces,
// when set, names the record this one replaces after a failed expiry
// update: the same store write that records the new token starts the old
// one's grace period, so callers move to the new token at once.
func (m *Manager) mintDaily(ctx context.Context, a store.CFScopeApproval, arm ArmState, replaces string) (Served, error) {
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
	// Shared with every other mint; cleanup's listing waits for this
	// token to be recorded or discarded.
	m.gate.RLock()
	defer m.gate.RUnlock()

	name := dailyName(cfg.HostLabel, a.Project, a.Origin, m.d.Now())
	summary := ScopeSummary(a, m.d.Store.CF().Minters[a.Minter])
	event := audit.Event{Type: "cf-mint", Project: a.Project,
		CF: &audit.CF{Minter: a.Minter, Scope: summary, Mode: "daily", Expires: arm.Until}}
	if gerr := m.mintAllowed(cfg, a.Minter, a.AccountID, policies); gerr != nil {
		event.Result, event.Word, event.Detail = "failed", gerr.Word, gerr.Detail
		m.d.Log(event)
		return Served{}, gerr
	}
	cidrs, ip, ferr := m.mintFilter(ctx, mc, a.Origin)
	if ferr != nil {
		event.Result, event.Word, event.Detail = "failed", ferr.Word, ferr.Detail
		m.d.Log(event)
		return Served{}, ferr
	}
	created, err := m.d.API.Create(ctx, am, cfapi.TokenSpec{Name: name, Policies: policies, IPIn: cidrs, ExpiresOn: arm.Until})
	if err != nil {
		me := m.mintError(err, tok, policies)
		event.Result, event.Word, event.Detail = "failed", me.Word, me.Detail
		m.d.Log(event)
		return Served{}, me
	}
	event.Result, event.CF.TokenID = "ok", created.ID
	m.d.Log(event)

	rec := store.CFToken{ID: created.ID, Minter: a.Minter, MinterKind: string(am.Kind), Account: am.AccountID, Name: name, Project: a.Project, Origin: a.Origin,
		Mode: "daily", Expires: arm.Until, ArmEpoch: arm.Epoch, AllEpoch: arm.AllEpoch, IP: ip, Filter: cidrs, Digest: a.Digest}
	moved := func() bool {
		now := m.d.Arm()
		return now.Epoch != arm.Epoch || now.AllEpoch != arm.AllEpoch || now.Until.IsZero() || m.lockedFor(a.Project, now)
	}
	armEnded := &Error{"locked", "the daily arm ended while the token was minted"}
	// A lock or an expiry while the mint was in flight moved an epoch: the
	// new token is already stale. This check saves a store write; the one
	// inside the write below is the one that counts.
	if moved() {
		m.discard(ctx, am, rec, summary, "the daily arm ended during the mint")
		return Served{}, armEnded
	}
	// The epochs and the approval are checked inside the store write that
	// makes the record visible. A lock either lands before it (and the
	// token is discarded) or after it (and the lock's reconcile sees the
	// record); a replaced or revoked scope, which marks the project's
	// records in a write of its own, likewise cannot miss it. Arm takes only
	// the grants lock, which never waits on the store.
	err = m.d.Store.UpdateCF(func(s *store.CFState) error {
		if moved() {
			return errArmMoved
		}
		i := slices.IndexFunc(s.Scopes, func(x store.CFScopeApproval) bool { return x.Project == a.Project })
		if i < 0 || s.Scopes[i].Digest != a.Digest || s.Scopes[i].Minter != a.Minter {
			return errScopeMoved
		}
		if replaces != "" {
			if j := slices.IndexFunc(s.Tokens, func(t store.CFToken) bool { return t.ID == replaces }); j >= 0 {
				s.Tokens[j].GraceUntil = m.d.Now().Add(ReplaceGrace)
			}
		}
		s.Tokens = append(s.Tokens, rec)
		return nil
	})
	if err != nil {
		if errors.Is(err, errArmMoved) {
			m.discard(ctx, am, rec, summary, "the daily arm ended during the mint")
			return Served{}, armEnded
		}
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
	// Not a bare "resource": Cloudflare's generic "Unauthorized to access
	// requested resource" is about the minter, not the scope.
	for _, w := range []string{"permission group", "com.cloudflare."} {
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

// dailyName is "opgate <host-label> <label> daily <UTC date>", with the
// label cut so the whole name fits Cloudflare's nameMax.
func dailyName(host, project, origin string, now time.Time) string {
	prefix, suffix := "opgate "+host+" ", " daily "+now.UTC().Format("2006-01-02")
	return prefix + nameLabel(project, origin, nameMax-len(prefix)-len(suffix)) + suffix
}

// nameLabel is the project part of a token name: the project's last path
// element, cut to nameLabelMax bytes, after "<remote>:" for a remote
// project, and the whole cut from the end to budget bytes. Spaces and
// control characters become "_" so the name keeps its word structure for
// cleanup.
func nameLabel(project, origin string, budget int) string {
	p := project
	if origin != "" {
		p = strings.TrimPrefix(p, "remote:"+origin+":")
	}
	label := cutBytes(path.Base(p), nameLabelMax)
	if origin != "" {
		label = origin + ":" + label
	}
	label = cutBytes(label, max(budget, 0))
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return '_'
		}
		return r
	}, label)
}

// cutBytes cuts s to at most n bytes on a rune boundary.
func cutBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
