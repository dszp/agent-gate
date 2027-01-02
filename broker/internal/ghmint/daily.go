package ghmint

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/ghapi"
	"github.com/dszp/agent-gate/broker/internal/ghbox"
	"github.com/dszp/agent-gate/broker/internal/ghscope"
	"github.com/dszp/agent-gate/broker/internal/store"
)

var (
	errArmOff    = &Error{"locked", "daily arm is off"}
	errStopped   = &Error{"unavailable", "opgate is stopping"}
	errGHLocked  = &Error{"locked", "GitHub tokens were locked; they mint again after the next daily arm"}
	errWithdrawn = &Error{"locked", "the remote machine was withdrawn from the config while the token was minted"}
)

// Daily serves the project's daily token for an approved scope. While the
// daily arm is on it reuses the project's token if it has more than
// ReuseMin left (or lasts until the arm ends); otherwise it mints one, once
// per project at a time. A token minted to replace one running low leaves
// the old one ReplaceGrace before a pass revokes it. The token's record and
// revocation box are written before Daily returns.
func (m *Manager) Daily(ctx context.Context, a store.GHScopeApproval) (Served, error) {
	if m.isStopped() {
		return Served{}, errStopped
	}
	if m.d.Arm().Until.IsZero() {
		return Served{}, errArmOff
	}
	withdrawal := m.withdrawal(a.Origin)
	release, err := m.takeTurn(ctx, a.Project)
	if err != nil {
		return Served{}, err
	}
	defer release()
	return m.dailyHeld(ctx, a, withdrawal)
}

// dailyHeld serves or mints a's token; the caller holds the project's turn.
// withdrawal is a's origin's withdrawal count when the request arrived.
func (m *Manager) dailyHeld(ctx context.Context, a store.GHScopeApproval, withdrawal uint64) (Served, error) {
	// Another caller may have minted, or the arm ended, while this one
	// waited.
	arm, now := m.d.Arm(), m.d.Now()
	if arm.Until.IsZero() || !now.Before(arm.Until) {
		return Served{}, errArmOff
	}
	if m.lockedFor(a.Project, arm) {
		return Served{}, errGHLocked
	}
	// The caller's copy of the approval may be stale: a cached token is
	// served only while the stored approval is still the one it was made for.
	if e := m.approvalMatches(m.d.Store.GH(), a.Project, a.Minter, a.Digest, a.OriginBind); e != nil {
		return Served{}, e
	}
	cur, s, found, fresh := m.current(func(t store.GHToken) bool {
		return t.Mode == ModeDaily && t.Project == a.Project && t.Minter == a.Minter && t.Digest == a.Digest && t.OriginBind == a.OriginBind &&
			t.ArmEpoch == arm.Epoch && t.AllEpoch == arm.AllEpoch
	}, arm.Until)
	if fresh {
		return s, nil
	}
	scope, err := ghscope.Parse(a.Scope)
	if err == nil {
		err = scope.ForProject()
	}
	if err != nil {
		return Served{}, &Error{"mint_failed", "the approved scope can no longer be minted: " + err.Error()}
	}
	req := mintReq{
		rec: store.GHToken{Minter: a.Minter, Project: a.Project, Origin: a.Origin, Mode: ModeDaily,
			WindowEnd: arm.Until, ArmEpoch: arm.Epoch, AllEpoch: arm.AllEpoch, Digest: a.Digest, OriginBind: a.OriginBind},
		scope:      scope,
		withdrawal: withdrawal,
		admit: func(s *store.GHState) *Error {
			now := m.d.Arm()
			if now.Epoch != arm.Epoch || now.AllEpoch != arm.AllEpoch || now.Until.IsZero() ||
				!m.d.Now().Before(now.Until) || m.lockedFor(a.Project, now) {
				return &Error{"locked", "the daily arm ended or GitHub tokens were locked while the token was minted"}
			}
			return m.approvalMatches(*s, a.Project, a.Minter, a.Digest, a.OriginBind)
		},
	}
	if found {
		req.replaces = cur.ID
	}
	mctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), MintTimeout)
	defer cancel()
	return m.mint(mctx, req)
}

// permRank orders permission levels; an unknown level ranks above all.
var permRank = map[string]int{"read": 1, "write": 2, "admin": 3}

// beyondRequest says how tok, as GitHub described it, reaches beyond spec:
// a repository not requested, no repository list at all (an all-repository
// token), a permission not requested or at a higher level. "" when it is
// within the request.
func beyondRequest(tok ghapi.Token, spec ghapi.TokenSpec) string {
	if len(tok.Repositories) == 0 {
		return "no repository list"
	}
	for _, r := range tok.Repositories {
		if !slices.ContainsFunc(spec.Repositories, func(w string) bool { return strings.EqualFold(w, r) }) {
			return "repository " + r
		}
	}
	for _, name := range slices.Sorted(maps.Keys(tok.Permissions)) {
		got, want := tok.Permissions[name], spec.Permissions[name]
		gr, ok := permRank[got]
		if want == "" || !ok || gr > permRank[want] {
			return "permission " + name + ": " + got
		}
	}
	return ""
}

// afterValueStored runs in mint once the new token's value is in memory,
// before its record is written. A test replaces it to pause a mint there.
var afterValueStored = func() {}

// approvalMatches checks that the stored approval of project is still the
// one a token was minted, or is about to be, from. Serving, minting and the
// passes all ask it, so the three cannot disagree. An approval granted
// against another installation than the minter is configured as now is no
// longer the one approved, nor is one granted to another remote entry than
// the token's or the caller's (originBind; the daemon checks the caller's
// current entry before it asks).
func (m *Manager) approvalMatches(st store.GHState, project, minter, digest, originBind string) *Error {
	i := slices.IndexFunc(st.Scopes, func(x store.GHScopeApproval) bool { return x.Project == project })
	if i < 0 || st.Scopes[i].Digest != digest || st.Scopes[i].Minter != minter || st.Scopes[i].OriginBind != originBind {
		return &Error{"scope_changed", "the approved GitHub scope of this project changed or was revoked"}
	}
	if !m.identityMatches(minter, st.Scopes[i].Identity) {
		return &Error{"scope_changed", "the GitHub minter " + minter + " was re-pointed since the scope was approved; approve it again"}
	}
	return nil
}

// lockedFor reports whether a lock stopped daily mints for project under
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

func (m *Manager) isStopped() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stopped
}

// takeTurn waits for key's one-slot turn (a project's daily mint, or one
// change's). A caller stops waiting when its own context ends.
func (m *Manager) takeTurn(ctx context.Context, key string) (release func(), err error) {
	m.mu.Lock()
	turn := m.turns[key]
	if turn == nil {
		turn = make(chan struct{}, 1)
		m.turns[key] = turn
	}
	m.mu.Unlock()
	select {
	case turn <- struct{}{}:
		return func() { <-turn }, nil
	case <-ctx.Done():
		return nil, &Error{"unavailable", "connection closed"}
	}
}

// current finds a servable record that match accepts: not being revoked
// or replaced, unexpired, its value among the servable ones. fresh reports
// that it has more than ReuseMin left and may be served as it is; found
// without fresh names a token to replace. windowEnd only caps the expiry
// the caller is told.
func (m *Manager) current(match func(store.GHToken) bool, windowEnd time.Time) (rec store.GHToken, s Served, found, fresh bool) {
	now := m.d.Now()
	for _, t := range m.d.Store.GH().Tokens {
		if !match(t) || t.Revoking || !t.GraceUntil.IsZero() || !now.Before(t.ExpiresAt) {
			continue
		}
		m.mu.Lock()
		v, ok := m.values[t.ID]
		m.mu.Unlock()
		if !ok {
			continue
		}
		s = Served{Token: v, ExpiresAt: earlier(t.ExpiresAt, windowEnd), RecordID: t.ID}
		return t, s, true, t.ExpiresAt.Sub(now) > ReuseMin
	}
	return store.GHToken{}, Served{}, false, false
}

// mintReq is one mint, daily or per-change.
type mintReq struct {
	rec      store.GHToken // what to record, less ID, expiry and box
	scope    ghscope.Scope
	replaces string // a record whose grace starts with this record
	// admit runs inside the store write that makes the record visible. A
	// refusal there still writes the record, marked Revoking, so a crash
	// before the revoke leaves it for SealOpened; otherwise admit may update
	// the state the record joins.
	admit func(s *store.GHState) *Error
	// withdrawal is the origin's withdrawal count when the request arrived
	// (WithdrawOrigin); a different count at the record write refuses it.
	withdrawal uint64
}

// mint creates a token, records it with its revocation box and serves it.
// A token that cannot be recorded, or that a lock, a changed scope or an
// ended window overtook while it was minted, is revoked and not served.
func (m *Manager) mint(ctx context.Context, r mintReq) (Served, error) {
	rec := r.rec
	what := fmt.Sprintf("minter %s, %s token", rec.Minter, rec.Mode)
	if rec.Change != "" {
		what += ", change " + rec.Change
	}
	summary := ghscope.Summary(ghscope.Lines(r.scope))
	event := audit.Event{Type: "gh-mint", Project: rec.Project,
		GH: &audit.GH{Minter: rec.Minter, Scope: summary, Change: rec.Change, Mode: rec.Mode}}
	scopeAudit(event.GH, r.scope)
	fail := func(e *Error) (Served, error) {
		event.Result, event.Word, event.Detail = "failed", e.Word, what+" ("+summary+"): "+e.Detail
		m.d.Log(event)
		return Served{}, e
	}
	mc, gerr := m.mintAllowed(rec.Minter)
	if gerr != nil {
		return fail(gerr)
	}
	// Without the public key no record could be written: nothing is minted.
	pub, err := m.d.SealedAlways(RevokePubName)
	if err != nil || len(pub) == 0 {
		return fail(&Error{"unavailable", "the GitHub revocation key is not available; nothing was minted"})
	}
	reason := fmt.Sprintf("mint#%d", m.seq.Add(1))
	if err := m.Load(rec.Minter, reason); err != nil {
		return fail(err.(*Error))
	}
	defer m.Release(rec.Minter, reason)
	am, err := m.apiMinter(mc)
	if err != nil {
		return fail(err.(*Error))
	}
	// Shared with every mint; SealOpened and Shutdown wait until this
	// token's value is in memory beside its record, or revoked.
	m.gate.RLock()
	defer m.gate.RUnlock()
	// inflight counts this mint until its token is in memory, where
	// Shutdown counts it instead: the hand-over happens under m.mu, so the
	// token is counted exactly once.
	m.inflight.Add(1)
	counted := true
	defer func() {
		if counted {
			m.inflight.Add(-1)
		}
	}()
	if m.isStopped() {
		return fail(errStopped)
	}

	spec := r.scope.Spec()
	tok, err := m.d.API.CreateToken(ctx, am, spec)
	if err != nil {
		ge := ghError(err, "the token")
		m.setLastMintError(rec.Minter, ge.Word+": "+ge.Detail)
		return fail(ge)
	}
	rec.ID, rec.ExpiresAt, rec.Scope, rec.Canonical = newRecordID(), tok.ExpiresAt, summary, r.scope.Canonical()
	m.mu.Lock()
	m.values[rec.ID] = tok.Value
	m.inflight.Add(-1)
	counted = false
	m.mu.Unlock()
	afterValueStored()
	// GitHub's answer says what the token reaches. One that reaches more
	// than was asked for is revoked, never served.
	if why := beyondRequest(tok, spec); why != "" {
		e := &Error{"mint_failed", "GitHub returned a token wider than requested (" + why + "); it is not served and is being revoked"}
		m.setLastMintError(rec.Minter, e.Word+": "+e.Detail)
		event.Result, event.Word, event.Detail, event.GH = "failed", e.Word, what+" ("+summary+"): "+e.Detail, auditGH(rec)
		m.d.Log(event)
		m.discard(ctx, rec, "it reached beyond its request")
		return Served{}, e
	}
	event.Result, event.Detail, event.GH = "ok", label(rec), auditGH(rec)
	m.d.Log(event)

	box, err := ghbox.Seal(pub, []byte(tok.Value))
	if err != nil {
		m.discard(ctx, rec, "its revocation record could not be sealed")
		return Served{}, &Error{"unavailable", "the token's revocation record could not be sealed"}
	}
	rec.Box = box
	var refused *Error
	werr := updateGH(m.d.Store, func(s *store.GHState) error {
		refused = nil
		if m.isStopped() {
			refused = errStopped
		} else if m.withdrawal(r.rec.Origin) != r.withdrawal {
			refused = errWithdrawn
		} else {
			refused = r.admit(s)
		}
		if refused != nil {
			doomed := rec
			doomed.Revoking = true
			s.Tokens = append(s.Tokens, doomed)
			return nil
		}
		if r.replaces != "" {
			if j := slices.IndexFunc(s.Tokens, func(t store.GHToken) bool { return t.ID == r.replaces }); j >= 0 {
				s.Tokens[j].GraceUntil = m.d.Now().Add(ReplaceGrace)
			}
		}
		s.Tokens = append(s.Tokens, rec)
		// A good mint ends the minter's failure: the page shows
		// LastMintError as a live problem, so one that has stopped
		// happening must not stay red.
		if st, ok := s.Minters[rec.Minter]; ok && st.LastMintError != "" {
			st.LastMintError = ""
			s.Minters[rec.Minter] = st
		}
		return nil
	})
	switch {
	case werr != nil:
		m.discard(ctx, rec, "its record could not be written")
		return Served{}, &Error{"unavailable", "the token record could not be written"}
	case refused != nil:
		m.discard(ctx, rec, refused.Detail)
		return Served{}, refused
	}
	return Served{Token: tok.Value, ExpiresAt: earlier(rec.ExpiresAt, rec.WindowEnd), RecordID: rec.ID}, nil
}

// discard revokes a token that is not to be served. Its value leaves the
// servable ones first; if GitHub refuses, the passes retry it.
func (m *Manager) discard(ctx context.Context, rec store.GHToken, why string) {
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), revokeTimeout)
	defer cancel()
	m.doomMem([]store.GHToken{rec})
	m.pass.Lock()
	defer m.pass.Unlock()
	m.revoke(dctx, rec, why)
}

func (m *Manager) setLastMintError(minter, msg string) {
	_ = updateGH(m.d.Store, func(s *store.GHState) error {
		if s.Minters == nil {
			s.Minters = map[string]store.GHMinterStatus{}
		}
		st := s.Minters[minter]
		st.LastMintError = msg
		s.Minters[minter] = st
		return nil
	})
}
