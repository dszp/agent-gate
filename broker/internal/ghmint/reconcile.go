package ghmint

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// Reconcile runs one pass over the token records. It never reads the seal
// and needs no app key: a token authenticates its own revoke. In order:
//
//  1. records past GitHub's expiry are dropped, with no call;
//  2. records that are to end are marked Revoking, which ends serving, and
//     revoked: those already marked, those past their replacement grace,
//     daily ones whose arm ended, moved epoch or was locked, or whose
//     approval changed, and change ones whose change ended or was locked.
//     A record whose value is not in memory (an earlier run's) waits for
//     SealOpened. A failed revoke is retried at most once per RetryEvery;
//  3. failed revokes of tokens that never got a record are retried;
//  4. changes past their Until with no record left are forgotten;
//  5. key holds of ended changes are released.
func (m *Manager) Reconcile(ctx context.Context) {
	m.pass.Lock()
	defer m.pass.Unlock()
	now, arm := m.d.Now(), m.d.Arm()
	st := m.d.Store.GH()
	var expired, doomed []store.GHToken
	whys := map[string]string{}
	for _, t := range st.Tokens {
		if !now.Before(t.ExpiresAt) {
			expired = append(expired, t)
		} else if why := m.staleWhy(st, t, arm, now); why != "" {
			doomed = append(doomed, t)
			whys[t.ID] = why
		}
	}
	m.dropExpired(expired)
	m.revokeAll(ctx, doomed, func(t store.GHToken) string { return whys[t.ID] }, false)
	m.retryUnrecorded(ctx, false)
	m.pruneChanges(now)
	m.dropIdle()
}

// staleWhy says why a pass ends t, or "" when t lives on.
func (m *Manager) staleWhy(st store.GHState, t store.GHToken, arm ArmState, now time.Time) string {
	switch {
	case t.Revoking:
		return "marked for revoke"
	case !t.GraceUntil.IsZero() && !now.Before(t.GraceUntil):
		return "replaced; grace period over"
	}
	switch t.Mode {
	case ModeDaily:
		switch {
		case arm.Until.IsZero():
			return "the daily arm is off"
		case !now.Before(arm.Until):
			return "the daily arm ended"
		case t.ArmEpoch != arm.Epoch || t.AllEpoch != arm.AllEpoch:
			return "locked or re-armed since the mint"
		case m.lockedFor(t.Project, arm):
			return "locked"
		}
		i := slices.IndexFunc(st.Scopes, func(a store.GHScopeApproval) bool { return a.Project == t.Project })
		if i < 0 || st.Scopes[i].Digest != t.Digest || st.Scopes[i].Minter != t.Minter {
			return "its approved scope was revoked or changed"
		}
	case ModeChange:
		if t.AllEpoch != arm.AllEpoch {
			return "locked since the mint"
		}
		i := slices.IndexFunc(st.Changes, func(c store.GHChange) bool { return c.ID == t.Change })
		if i < 0 {
			return "its change was removed"
		}
		if e := changeEnded(st.Changes[i], arm, now); e != nil {
			if e.Word == "expired" {
				return "the change window closed"
			}
			return "the change was locked"
		}
	default:
		return "unknown token mode " + t.Mode
	}
	return ""
}

// markRevoking marks recs Revoking in one write, so none is served again.
func (m *Manager) markRevoking(recs []store.GHToken) error {
	ids := map[string]bool{}
	for _, t := range recs {
		if !t.Revoking {
			ids[t.ID] = true
		}
	}
	if len(ids) == 0 {
		return nil
	}
	return m.d.Store.UpdateGH(func(s *store.GHState) error {
		for i := range s.Tokens {
			if ids[s.Tokens[i].ID] {
				s.Tokens[i].Revoking = true
			}
		}
		return nil
	})
}

// revokeAll marks recs Revoking, then revokes each. Without force a record
// whose revoke failed less than RetryEvery ago is left, and counted as
// failed. waiting counts records whose value is not in memory: an earlier
// run's, which only SealOpened can revoke. The caller holds m.pass.
func (m *Manager) revokeAll(ctx context.Context, recs []store.GHToken, why func(store.GHToken) string, force bool) (failed, waiting int) {
	if len(recs) == 0 {
		return 0, 0
	}
	// A failed write still revokes: serving checks Revoking, but the tokens
	// end at GitHub either way.
	_ = m.markRevoking(recs)
	now := m.d.Now()
	for _, t := range recs {
		if !force && now.Before(m.retry[t.ID]) {
			failed++
			continue
		}
		switch ok, noValue := m.revoke(ctx, t, why(t)); {
		case noValue:
			waiting++
		case !ok:
			failed++
		}
	}
	return failed, waiting
}

// revoke ends t at GitHub with its value in memory. noValue reports that
// the value is not in memory. The caller holds m.pass.
func (m *Manager) revoke(ctx context.Context, t store.GHToken, why string) (ok, noValue bool) {
	m.mu.Lock()
	v, have := m.values[t.ID]
	m.mu.Unlock()
	if !have {
		return false, true
	}
	return m.revokeValue(ctx, t, v, why), false
}

// revokeValue revokes the token v of record t. On success, or when GitHub
// no longer accepts the token, the record and the value go; on failure
// both stay and the failure is audited. The caller holds m.pass.
func (m *Manager) revokeValue(ctx context.Context, t store.GHToken, v, why string) bool {
	event := audit.Event{Type: "gh-revoke", Result: "ok", Project: t.Project, Detail: describe(t) + ": " + why}
	err := m.d.API.Revoke(ctx, v)
	if err != nil && !tokenGone(err) {
		event.Result, event.Detail = "failed", event.Detail+"; revoke failed: "+scrub(err.Error(), v)
		m.d.Log(event)
		m.retry[t.ID] = m.d.Now().Add(RetryEvery)
		return false
	}
	if err != nil {
		event.Detail += "; GitHub no longer accepts the token"
	}
	m.d.Log(event)
	m.forget(t.ID)
	return true
}

// forget drops a revoked token's record and value. If the record cannot
// be removed the value stays, so a pass revokes again, finds the token
// gone and retries the removal. The caller holds m.pass.
func (m *Manager) forget(id string) {
	if slices.ContainsFunc(m.d.Store.GH().Tokens, func(t store.GHToken) bool { return t.ID == id }) {
		if m.d.Store.UpdateGH(func(s *store.GHState) error {
			s.Tokens = slices.DeleteFunc(s.Tokens, func(t store.GHToken) bool { return t.ID == id })
			return nil
		}) != nil {
			return
		}
	}
	m.mu.Lock()
	delete(m.values, id)
	delete(m.unrecorded, id)
	m.mu.Unlock()
	delete(m.retry, id)
}

// dropExpired forgets records past GitHub's expiry, with no call: GitHub
// has ended them. The caller holds m.pass.
func (m *Manager) dropExpired(recs []store.GHToken) {
	if len(recs) == 0 {
		return
	}
	ids := map[string]bool{}
	for _, t := range recs {
		ids[t.ID] = true
	}
	if m.d.Store.UpdateGH(func(s *store.GHState) error {
		s.Tokens = slices.DeleteFunc(s.Tokens, func(t store.GHToken) bool { return ids[t.ID] })
		return nil
	}) != nil {
		return
	}
	for _, t := range recs {
		m.mu.Lock()
		delete(m.values, t.ID)
		m.mu.Unlock()
		delete(m.retry, t.ID)
		m.d.Log(audit.Event{Type: "gh-revoke", Result: "dropped", Project: t.Project,
			Detail: describe(t) + ": expired at GitHub; record dropped with no revoke sent"})
	}
}

// retryUnrecorded retries the revoke of each token that never got a
// record, until it expires. It returns how many are still live. The caller
// holds m.pass.
func (m *Manager) retryUnrecorded(ctx context.Context, force bool) (failed int) {
	m.mu.Lock()
	recs := make([]store.GHToken, 0, len(m.unrecorded))
	for _, t := range m.unrecorded {
		recs = append(recs, t)
	}
	m.mu.Unlock()
	now := m.d.Now()
	for _, t := range recs {
		switch {
		case !now.Before(t.ExpiresAt):
			m.forget(t.ID)
		case !force && now.Before(m.retry[t.ID]):
			failed++
		default:
			if ok, _ := m.revoke(ctx, t, "its record could not be written"); !ok {
				failed++
			}
		}
	}
	return failed
}

// pruneChanges forgets each change past its Until whose tokens are all
// gone. Until then it stays, so a caller is told the change expired rather
// than that it never existed.
func (m *Manager) pruneChanges(now time.Time) {
	over := func(c store.GHChange, toks []store.GHToken) bool {
		return !now.Before(c.Until) && !slices.ContainsFunc(toks, func(t store.GHToken) bool { return t.Mode == ModeChange && t.Change == c.ID })
	}
	st := m.d.Store.GH()
	if !slices.ContainsFunc(st.Changes, func(c store.GHChange) bool { return over(c, st.Tokens) }) {
		return
	}
	_ = m.d.Store.UpdateGH(func(s *store.GHState) error {
		s.Changes = slices.DeleteFunc(s.Changes, func(c store.GHChange) bool { return over(c, s.Tokens) })
		return nil
	})
}

// dropIdle releases each change's key hold once the change is gone, past
// its Until, locked or ended by a lock all. The last release drops the key.
func (m *Manager) dropIdle() {
	arm, now := m.d.Arm(), m.d.Now()
	live := map[string]bool{}
	for _, c := range m.d.Store.GH().Changes {
		if changeEnded(c, arm, now) == nil {
			live[ChangeReason(c.ID)] = true
		}
	}
	type hold struct{ minter, reason string }
	var drop []hold
	m.mu.Lock()
	for minter, reasons := range m.holds {
		for reason := range reasons {
			if strings.HasPrefix(reason, ChangeReason("")) && !live[reason] {
				drop = append(drop, hold{minter, reason})
			}
		}
	}
	m.mu.Unlock()
	for _, h := range drop {
		m.Release(h.minter, h.reason)
	}
}

// Lock revokes the token recordID. Locking a daily token also stops its
// project's daily mints until the next arm epoch; locking a change token
// ends its change for good. Serving stops before any network call: the
// record is marked Revoking first. A revoke GitHub refuses is kept and
// retried by the passes, and Lock says so.
func (m *Manager) Lock(ctx context.Context, recordID string) error {
	toks := m.d.Store.GH().Tokens
	i := slices.IndexFunc(toks, func(t store.GHToken) bool { return t.ID == recordID })
	if i < 0 {
		return &Error{"not_found", "no GitHub token " + recordID}
	}
	t := toks[i]
	_, err := m.lock(ctx, t.Mode == ModeDaily, t.Project,
		func(x store.GHToken) bool { return x.ID == recordID },
		func(c store.GHChange) bool { return t.Mode == ModeChange && c.ID == t.Change && !c.Locked })
	return err
}

// LockChange ends change id: it is marked Locked and mints no more, and
// its tokens are revoked. It is how the owner ends a change with no token.
func (m *Manager) LockChange(ctx context.Context, id string) error {
	if _, ok := m.findChange(id); !ok {
		return &Error{"not_found", "no GitHub change " + id}
	}
	_, err := m.lock(ctx, false, "",
		func(t store.GHToken) bool { return t.Mode == ModeChange && t.Change == id },
		func(c store.GHChange) bool { return c.ID == id && !c.Locked })
	return err
}

// LockAll revokes every daily and change token, ends every change and
// stops daily mints until the next arm epoch. changed reports whether this
// call did anything; a repeat changes nothing.
func (m *Manager) LockAll(ctx context.Context) (changed bool, err error) {
	return m.lock(ctx, true, "",
		func(t store.GHToken) bool { return t.Mode == ModeDaily || t.Mode == ModeChange },
		func(c store.GHChange) bool { return !c.Locked })
}

// lock marks the selected records Revoking and the selected changes Locked
// in one write, then revokes the records. With stop set it also stops daily
// mints until the next arm epoch, for stopKey's project or, with "", for
// every project.
func (m *Manager) lock(ctx context.Context, stop bool, stopKey string, selected func(store.GHToken) bool, lockedChange func(store.GHChange) bool) (changed bool, err error) {
	// A mint in flight checks the stop inside its record write, so it either
	// lands before the write below (and is marked there) or is revoked. A
	// disarmed broker mints nothing daily, and the next arm may start at
	// this same epoch, so there is nothing to stop then.
	if arm := m.d.Arm(); stop && !arm.Until.IsZero() {
		m.mu.Lock()
		if e, ok := m.locked[stopKey]; !ok || e != arm.Epoch {
			changed = true
		}
		m.locked[stopKey] = arm.Epoch
		m.mu.Unlock()
	}
	var marked []store.GHToken
	var ended bool
	cur := m.d.Store.GH()
	if slices.ContainsFunc(cur.Tokens, selected) || slices.ContainsFunc(cur.Changes, lockedChange) {
		if err := m.d.Store.UpdateGH(func(s *store.GHState) error {
			marked, ended = nil, false
			for i, t := range s.Tokens {
				if selected(t) {
					ended = ended || !t.Revoking
					s.Tokens[i].Revoking = true
					marked = append(marked, s.Tokens[i])
				}
			}
			for i, c := range s.Changes {
				if lockedChange(c) {
					ended = true
					s.Changes[i].Locked = true
				}
			}
			return nil
		}); err != nil {
			return changed, &Error{"unavailable", "the GitHub token records could not be written"}
		}
	}
	changed = changed || ended
	m.pass.Lock()
	defer m.pass.Unlock()
	// A pass may have revoked some while this waited for its turn.
	present := map[string]bool{}
	for _, t := range m.d.Store.GH().Tokens {
		present[t.ID] = true
	}
	marked = slices.DeleteFunc(marked, func(t store.GHToken) bool { return !present[t.ID] })
	failed, waiting := m.revokeAll(ctx, marked, func(store.GHToken) string { return "locked" }, true)
	m.dropIdle()
	switch {
	case waiting > 0:
		return changed, &Error{"unavailable", fmt.Sprintf("%s no longer served but cannot be revoked until the seal opens; GitHub ends each within the hour", tokensWord(waiting+failed))}
	case failed > 0:
		return changed, &Error{"unavailable", fmt.Sprintf("%s no longer served but could not be revoked yet; the revokes are retried", tokensWord(failed))}
	}
	return changed, nil
}

// tokensWord is "1 GitHub token is" or "N GitHub tokens are".
func tokensWord(n int) string {
	if n == 1 {
		return "1 GitHub token is"
	}
	return fmt.Sprintf("%d GitHub tokens are", n)
}
