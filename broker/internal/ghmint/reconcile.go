package ghmint

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/dszp/agent-gate/broker/internal/store"
)

// Reconcile runs one pass over the token records. It never reads the seal
// and needs no app key: a token authenticates its own revoke. In order:
//
//  0. locks whose Locked flag could not be written are written;
//  1. records past GitHub's expiry are dropped, with no call;
//  2. records that are to end are ended (staleWhy) and revoked. A record
//     whose value is not in memory (an earlier run's) waits for
//     SealOpened. A failed revoke is retried at most once per RetryEvery;
//  3. every other token waiting in memory to be revoked is retried: one
//     whose record could not be marked, written or removed, or one
//     recovered from a box;
//  4. changes past their Until with no record left are forgotten;
//  5. key holds of ended changes are released.
func (m *Manager) Reconcile(ctx context.Context) {
	m.pass.Lock()
	defer m.pass.Unlock()
	m.persistLocks()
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
	m.retryPending(ctx, false, "retried")
	m.pruneChanges(now)
	m.dropIdle()
}

// persistLocks writes the Locked flag of each change a lock ended but
// could not record. The caller holds m.pass.
func (m *Manager) persistLocks() {
	m.mu.Lock()
	ids := slices.Collect(maps.Keys(m.lockedChanges))
	m.mu.Unlock()
	if len(ids) == 0 {
		return
	}
	if err := updateGH(m.d.Store, func(s *store.GHState) error {
		for i := range s.Changes {
			if slices.Contains(ids, s.Changes[i].ID) {
				s.Changes[i].Locked = true
			}
		}
		return nil
	}); err != nil {
		m.logWriteFailure("the lock of a GitHub change", err)
		return
	}
	m.mu.Lock()
	for _, id := range ids {
		delete(m.lockedChanges, id)
	}
	m.mu.Unlock()
}

// staleWhy says why a pass ends t, or "" when t lives on.
func (m *Manager) staleWhy(st store.GHState, t store.GHToken, arm ArmState, now time.Time) string {
	m.mu.Lock()
	_, doomedHere := m.revoking[t.ID]
	m.mu.Unlock()
	switch {
	case t.Revoking || doomedHere:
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
		case m.approvalMatches(st, t.Project, t.Minter, t.Digest, t.OriginBind) != nil:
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
		if e := m.changeEnded(st.Changes[i], arm, now); e != nil {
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
	_ = updateGH(m.d.Store, func(s *store.GHState) error {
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
		if m.changeEnded(c, arm, now) == nil {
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

// Lock revokes the token recordID and any predecessor it replaced. Locking a daily token also stops its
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
	// The token's predecessor, still in its replace grace, goes too: the
	// project's daily tokens, or the change's tokens. Either is ended by
	// this lock anyway, and would otherwise stay live until a pass.
	_, err := m.lock(ctx, t.Mode == ModeDaily, t.Project,
		func(x store.GHToken) bool {
			if t.Mode == ModeChange {
				return x.Mode == ModeChange && x.Change == t.Change
			}
			return x.ID == recordID || x.Mode == ModeDaily && x.Project == t.Project
		},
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

// Withdraw ends, at once and in memory only, what remote machines hold:
// each token and change stale reports (by origin and OriginBind) stops
// being served and moves to the revoke queue or counts as locked, and a
// mint for one of origins (names whose config entry was removed or
// changed) still in flight is refused in its record write (withdrawals).
// It does no network or store I/O and cannot fail. The daemon calls it
// once the same is recorded in the store, before it publishes the config;
// a pass then revokes the tokens. What a remote defined later under the
// same name is granted after this call is untouched.
func (m *Manager) Withdraw(origins []string, stale func(origin, bind string) bool) {
	// The counts move first: a mint that writes its record after this is
	// refused, and one that wrote it before is in the snapshot below (the
	// store serializes the two).
	m.mu.Lock()
	for _, o := range origins {
		if o != "" {
			m.withdrawals[o]++
		}
	}
	m.mu.Unlock()
	st := m.d.Store.GH()
	var doomed []store.GHToken
	for _, t := range st.Tokens {
		if t.Origin != "" && stale(t.Origin, t.OriginBind) {
			doomed = append(doomed, t)
		}
	}
	m.mu.Lock()
	for _, c := range st.Changes {
		if c.Origin != "" && !c.Locked && stale(c.Origin, c.OriginBind) {
			m.lockedChanges[c.ID] = true
		}
	}
	m.mu.Unlock()
	m.doomMem(doomed)
}

// WithdrawOrigin is Withdraw for everything origin holds.
func (m *Manager) WithdrawOrigin(origin string) {
	if origin == "" {
		return
	}
	m.Withdraw([]string{origin}, func(o, _ string) bool { return o == origin })
}

// withdrawal returns origin's withdrawal count, for a mint to start under.
func (m *Manager) withdrawal(origin string) uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.withdrawals[origin]
}

// LockAll revokes every daily and change token, ends every change and
// stops daily mints until the next arm epoch. changed reports whether this
// call did anything; a repeat changes nothing.
func (m *Manager) LockAll(ctx context.Context) (changed bool, err error) {
	return m.lock(ctx, true, "",
		func(t store.GHToken) bool { return t.Mode == ModeDaily || t.Mode == ModeChange },
		func(c store.GHChange) bool { return !c.Locked })
}

// lock ends the selected records and changes, then revokes the records.
// Serving stops first, in memory: values move to revoking and changes to
// lockedChanges before the store write that records the lock. A failed
// write still revokes everything selected, and the lock is returned as
// unavailable; a pass writes the Locked flags later. With stop set it also
// stops daily mints until the next arm epoch, for stopKey's project or,
// with "", for every project.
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
	// The changes are ended in memory first: from then on a mint for one is
	// refused in its record write, so the token snapshot below misses none.
	var changes []string
	for _, c := range m.d.Store.GH().Changes {
		if lockedChange(c) {
			changes = append(changes, c.ID)
		}
	}
	afterChangeSnapshot()
	m.mu.Lock()
	for _, id := range changes {
		m.lockedChanges[id] = true
	}
	m.mu.Unlock()
	marked := selectTokens(m.d.Store.GH().Tokens, selected)
	ended := len(changes) > 0 || slices.ContainsFunc(marked, func(t store.GHToken) bool { return !t.Revoking })
	m.doomMem(marked)
	var werr error
	if len(marked) > 0 || len(changes) > 0 {
		var inWrite []store.GHToken
		werr = updateGH(m.d.Store, func(s *store.GHState) error {
			inWrite = nil
			for i, t := range s.Tokens {
				if selected(t) {
					inWrite = append(inWrite, t)
					s.Tokens[i].Revoking = true
				}
			}
			for i, c := range s.Changes {
				if slices.Contains(changes, c.ID) || lockedChange(c) {
					s.Changes[i].Locked = true
				}
			}
			return nil
		})
		if werr == nil {
			// Whatever the write found joins the list, by ID.
			for _, t := range inWrite {
				if !slices.ContainsFunc(marked, func(x store.GHToken) bool { return x.ID == t.ID }) {
					ended = ended || !t.Revoking
					marked = append(marked, t)
				}
			}
			m.doomMem(marked)
		}
	}
	if werr == nil {
		m.mu.Lock()
		for _, id := range changes {
			delete(m.lockedChanges, id)
		}
		m.mu.Unlock()
	} else {
		m.logWriteFailure("the GitHub lock", werr)
		// The in-memory lock stands; a fresh snapshot catches any record
		// that landed meanwhile.
		marked = selectTokens(m.d.Store.GH().Tokens, selected)
		m.doomMem(marked)
	}
	for i := range marked {
		marked[i].Revoking = true // marked above, or retried by the passes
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
	case werr != nil:
		return changed, &Error{"unavailable", fmt.Sprintf("the lock could not be recorded; its tokens are no longer served and %d could not be revoked yet", failed+waiting)}
	case waiting > 0:
		return changed, &Error{"unavailable", fmt.Sprintf("%s no longer served but cannot be revoked until the seal opens; GitHub ends each within the hour", tokensWord(waiting+failed))}
	case failed > 0:
		return changed, &Error{"unavailable", fmt.Sprintf("%s no longer served but could not be revoked yet; the revokes are retried", tokensWord(failed))}
	}
	return changed, nil
}

// afterChangeSnapshot runs in lock between choosing the changes and ending
// them in memory, where a mint can still commit. A test replaces it to land
// one there.
var afterChangeSnapshot = func() {}

func selectTokens(toks []store.GHToken, selected func(store.GHToken) bool) []store.GHToken {
	var out []store.GHToken
	for _, t := range toks {
		if selected(t) {
			out = append(out, t)
		}
	}
	return out
}

// tokensWord is "1 GitHub token is" or "N GitHub tokens are".
func tokensWord(n int) string {
	if n == 1 {
		return "1 GitHub token is"
	}
	return fmt.Sprintf("%d GitHub tokens are", n)
}
