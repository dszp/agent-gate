package cfmint

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/cfapi"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// ReplaceGrace is how long a token replaced after a failed expiry update
// keeps working, so a deploy that holds it finishes.
const ReplaceGrace = 15 * time.Minute

// SweepEvery is how often a pass deletes expired tokens. Failed deletes are
// retried on every pass (ruling F9).
const SweepEvery = time.Hour

// RetryEvery bounds how often a pass retries one record's failed delete or
// expiry update, so a failing Cloudflare is not hit on every wake.
const RetryEvery = time.Minute

// cleanupReason holds a minter from LoadForCleanup until it has no daily or
// change record left.
const cleanupReason = "cleanup"

// ChangeReason is the hold reason for an approved per-change token request
// that has not ended. Hold it only after the CFChange is written: a pass
// releases it once the change is gone or past its Until (rulings F5, F17).
func ChangeReason(changeID string) string { return "change " + changeID }

// Reconcile runs one pass over the token records. Every record it deletes
// is first marked Deleting, which ends serving at once, and is deleted at
// Cloudflare only through a minter already in memory: a pass never opens
// the seal. In order:
//
//  0. records marked Deleting (a revoked or replaced scope, a lock, a
//     failed delete) are deleted;
//  1. daily records minted under another arm or all epoch, or with the arm
//     off, are deleted;
//  2. change records minted under another all epoch are deleted;
//  3. daily records whose expiry differs from the arm's end (a re-arm while
//     armed) are extended in place, or replaced when Cloudflare will not move
//     the expiry;
//  4. records past their replacement grace are deleted;
//  5. once per SweepEvery, records past their expiry are deleted;
//  6. a minter with nothing left to hold it is dropped from memory;
//  7. then, outside the pass lock, the stored-mode part (storedPass): items
//     left after a revoke are deleted once their tokens are, and, while the
//     arm is on, stored tokens near their end are refreshed. Only this
//     part reads the seal, and only while it is open: it never opens it.
func (m *Manager) Reconcile(ctx context.Context) {
	// Not Active(): cleanup still runs after the last minter is removed from config.
	if m.d.Config() == nil {
		// No Cloudflare section: only records Cloudflare has ended can go.
		m.pass.Lock()
		m.dropEnded(m.d.Now())
		m.pass.Unlock()
		return
	}
	m.pass.Lock()
	m.reconcile(ctx, false, false)
	m.dropIdle()
	m.pass.Unlock()
	m.storedPass(ctx)
}

// reconcile is one pass; the caller holds m.pass. A record whose delete
// failed is retried at most once per RetryEvery unless force is set
// (cleanup at a seal opening); a Lock deletes what it marks at once, except
// a record still waiting for its retry.
func (m *Manager) reconcile(ctx context.Context, sweep, force bool) {
	now := m.d.Now()
	m.dropEnded(now)
	if now.Sub(m.lastSweep) >= SweepEvery {
		sweep = true
	}
	arm := m.d.Arm()
	doomed := slices.DeleteFunc(m.doomed(arm, now, sweep), func(t store.CFToken) bool {
		return !force && now.Before(m.delRetry[t.ID])
	})
	for minter, recs := range m.byMinter(doomed) {
		m.deleteAll(ctx, minter, recs, "")
	}
	if sweep {
		m.lastSweep = now
	}
	m.extend(ctx, arm, now)
	m.pruneChanges(now)
}

// pruneChanges forgets each change past its Until whose token record is
// gone. Until then it stays, so a caller is told the change expired or was
// locked rather than that it never existed.
func (m *Manager) pruneChanges(now time.Time) {
	st := m.d.Store.CF()
	over := func(c store.CFChange, toks []store.CFToken) bool {
		return !now.Before(c.Until) && !slices.ContainsFunc(toks, func(t store.CFToken) bool { return t.Mode == "change" && t.Change == c.ID })
	}
	if !slices.ContainsFunc(st.Changes, func(c store.CFChange) bool { return over(c, st.Tokens) }) {
		return
	}
	_ = m.d.Store.UpdateCF(func(s *store.CFState) error {
		s.Changes = slices.DeleteFunc(s.Changes, func(c store.CFChange) bool { return over(c, s.Tokens) })
		return nil
	})
}

// doomed is every daily or change record a pass deletes now.
func (m *Manager) doomed(arm ArmState, now time.Time, sweep bool) []store.CFToken {
	var out []store.CFToken
	for _, t := range m.d.Store.CF().Tokens {
		if stale(t, arm, now, sweep) {
			out = append(out, t)
		}
	}
	return out
}

// stale reports whether a pass deletes t. A stored-mode record is deleted
// only once something marked it Deleting (it was replaced, or its write
// failed); epochs, expiry and locks are not a pass's business for it.
func stale(t store.CFToken, arm ArmState, now time.Time, sweep bool) bool {
	switch t.Mode {
	case "stored":
		return t.Deleting
	case "daily":
		if arm.Until.IsZero() || t.ArmEpoch != arm.Epoch || t.AllEpoch != arm.AllEpoch {
			return true
		}
	case "change":
		if t.AllEpoch != arm.AllEpoch {
			return true
		}
	default:
		return false
	}
	return t.Deleting ||
		(!t.GraceUntil.IsZero() && !now.Before(t.GraceUntil)) ||
		(sweep && !now.Before(t.Expires))
}

func (m *Manager) byMinter(recs []store.CFToken) map[string][]store.CFToken {
	out := map[string][]store.CFToken{}
	for _, t := range recs {
		out[t.Minter] = append(out[t.Minter], t)
	}
	return out
}

// minterFor pins a loaded minter for the length of a call and returns its
// cfapi form, or ok false when the minter is not in memory or no longer
// configured. The caller runs release, which also clears the copy.
func (m *Manager) minterFor(minter string) (am cfapi.Minter, release func(), ok bool) {
	var mc config.CFMinter
	if cfg := m.d.Config(); cfg != nil {
		mc = cfg.Minters[minter]
	}
	if mc.Name == "" {
		return cfapi.Minter{}, nil, false
	}
	reason := fmt.Sprintf("pass#%d", m.seq.Add(1))
	m.mu.Lock()
	tok, loaded := m.loaded[minter]
	if loaded {
		m.addHold(minter, reason)
		tok = slices.Clone(tok)
	}
	m.mu.Unlock()
	if !loaded {
		return cfapi.Minter{}, nil, false
	}
	return apiMinter(mc, tok), func() { zero(tok); m.Release(minter, reason) }, true
}

// deleteAll marks recs Deleting and deletes each at Cloudflare. It reports
// how many could not be deleted. With the minter not in memory it deletes
// nothing and reports loaded false: those records wait for cleanup,
// untouched.
func (m *Manager) deleteAll(ctx context.Context, minter string, recs []store.CFToken, why string) (failed int, loaded bool) {
	am, release, ok := m.minterFor(minter)
	if !ok {
		return 0, false
	}
	defer release()
	ids := map[string]bool{}
	for _, t := range recs {
		ids[t.ID] = true
	}
	_ = m.d.Store.UpdateCF(func(s *store.CFState) error {
		for i := range s.Tokens {
			if ids[s.Tokens[i].ID] {
				s.Tokens[i].Deleting = true
			}
		}
		return nil
	})
	st := m.d.Store.CF() // once, for every record's audit summary
	for _, t := range recs {
		if !m.deleteOne(ctx, am, st, t, why) {
			failed++
		}
	}
	return failed, true
}

// deleteOne deletes one recorded token. On success the record, the value in
// memory and the token's hold on the minter all go; on failure the record
// stays, marked Deleting, and so does the hold.
func (m *Manager) deleteOne(ctx context.Context, am cfapi.Minter, st store.CFState, t store.CFToken, why string) bool {
	if ok, _ := Reaches(am.Kind, am.AccountID, t); !ok {
		// The minter is now another kind or names another account, which
		// would answer not found, counted as deleted. Keep the record (the
		// startup check flagged the minter) until Cloudflare has ended
		// the token at its expiry.
		if !m.d.Now().Before(LastExpiry(t).Add(DropMargin)) {
			m.drop(t, "its minter's kind or account changed")
			return true
		}
		m.delRetry[t.ID] = m.d.Now().Add(RetryEvery)
		return false
	}
	if why == "" {
		why = deleteWhy(t, m.d.Arm(), m.d.Now())
	}
	event := audit.Event{Type: "cf-delete", Result: "ok", Project: t.Project, Detail: why,
		CF: &audit.CF{TokenID: t.ID, Minter: t.Minter, Scope: summaryFor(st, t), Mode: t.Mode, Change: t.Change, Expires: t.Expires}}
	if err := m.d.API.Delete(ctx, am, t.ID); err != nil {
		event.Result, event.Detail = "failed", why+"; delete failed: "+scrub(err.Error(), am.Token)
		m.d.Log(event)
		m.delRetry[t.ID] = m.d.Now().Add(RetryEvery)
		return false
	}
	delete(m.delRetry, t.ID)
	delete(m.extRetry, t.ID)
	m.d.Log(event)
	_ = m.d.Store.UpdateCF(func(s *store.CFState) error {
		s.Tokens = slices.DeleteFunc(s.Tokens, func(x store.CFToken) bool { return x.ID == t.ID })
		return nil
	})
	m.mu.Lock()
	delete(m.values, t.ID)
	m.mu.Unlock()
	m.Release(t.Minter, TokenReason(t.ID))
	return true
}

// dropEnded drops, without a delete, each record past its last expiry
// (LastExpiry, plus DropMargin) that no
// configured minter reaches: its minter is gone, or is now another kind or
// names another account. Cloudflare ended the token at its expiry, and
// nothing could delete it, so the record would stay forever. The caller
// holds m.pass.
func (m *Manager) dropEnded(now time.Time) {
	cfg := m.d.Config()
	for _, t := range m.d.Store.CF().Tokens {
		if now.Before(LastExpiry(t).Add(DropMargin)) {
			continue
		}
		var mc config.CFMinter
		if cfg != nil {
			mc = cfg.Minters[t.Minter]
		}
		switch {
		case mc.Name == "":
			m.drop(t, "its minter is not configured")
		case !func() bool { ok, _ := Reaches(cfapi.Kind(mc.Kind), mc.AccountID, t); return ok }():
			m.drop(t, "its minter's kind or account changed")
		}
	}
}

// DropMargin is how long past LastExpiry a record no minter reaches is kept
// before it is dropped, for clock skew between this host and Cloudflare.
const DropMargin = 5 * time.Minute

// LastExpiry is the latest expiry Cloudflare may hold for t: its recorded
// Expires, or an in-place update's that may have landed unrecorded.
func LastExpiry(t store.CFToken) time.Time {
	if t.PendingExpires.After(t.Expires) {
		return t.PendingExpires
	}
	return t.Expires
}

// drop forgets a record without a delete at Cloudflare, which ended the
// token at its expiry, and logs why.
func (m *Manager) drop(t store.CFToken, why string) {
	if m.d.Store.UpdateCF(func(s *store.CFState) error {
		s.Tokens = slices.DeleteFunc(s.Tokens, func(x store.CFToken) bool { return x.ID == t.ID })
		return nil
	}) != nil {
		return
	}
	delete(m.delRetry, t.ID)
	delete(m.extRetry, t.ID)
	m.d.Log(audit.Event{Type: "cf-delete", Result: "dropped", Project: t.Project,
		Detail: "record dropped with no delete sent: " + why + "; Cloudflare ended the token at its expiry",
		CF:     &audit.CF{TokenID: t.ID, Minter: t.Minter, Mode: t.Mode, Change: t.Change, Expires: t.Expires}})
	m.mu.Lock()
	delete(m.values, t.ID)
	m.mu.Unlock()
	m.Release(t.Minter, TokenReason(t.ID))
}

// deleteWhy names, for the audit log, why a pass deletes t.
func deleteWhy(t store.CFToken, arm ArmState, now time.Time) string {
	switch {
	case t.Mode == "stored":
		return "its stored approval was revoked or replaced"
	case t.Mode == "daily" && arm.Until.IsZero():
		return "the daily arm is off"
	case t.Mode == "daily" && t.ArmEpoch != arm.Epoch, t.AllEpoch != arm.AllEpoch:
		return "locked or re-armed since the mint"
	case !t.GraceUntil.IsZero() && !now.Before(t.GraceUntil):
		return "replaced; grace period over"
	case !now.Before(t.Expires):
		return "expired"
	}
	return "marked for deletion"
}

// summaryFor is the audit scope summary of the approval or change a record
// was minted from, while it stands in st.
func summaryFor(st store.CFState, t store.CFToken) string {
	if t.Mode == "change" {
		if i := slices.IndexFunc(st.Changes, func(c store.CFChange) bool { return c.ID == t.Change }); i >= 0 {
			return ChangeSummary(st.Changes[i], st.Minters[t.Minter])
		}
		return ""
	}
	if i := slices.IndexFunc(st.Scopes, func(a store.CFScopeApproval) bool { return a.Project == t.Project }); i >= 0 {
		return ScopeSummary(st.Scopes[i], st.Minters[t.Minter])
	}
	return ""
}

// extend moves each current daily token's expiry to the arm's end.
func (m *Manager) extend(ctx context.Context, arm ArmState, now time.Time) {
	if arm.Until.IsZero() {
		return
	}
	for _, t := range m.d.Store.CF().Tokens {
		if t.Mode != "daily" || t.Deleting || !t.GraceUntil.IsZero() || t.ArmEpoch != arm.Epoch ||
			t.AllEpoch != arm.AllEpoch || t.Expires.Equal(arm.Until) || now.Before(m.extRetry[t.ID]) {
			continue
		}
		m.extendOne(ctx, t, arm)
	}
}

// extendOne updates one token's expires_on and reads it back, since
// Cloudflare's docs don't promise the update takes. An update replaces the
// whole token, so it sends what opgate holds, never what Cloudflare
// returned: the policies of the approval the token was minted from and the
// IP filter recorded at mint. A response opgate failed to read in full (a
// condition keyed another way, say) can then never drop the filter or carry
// a stray grant. When the expiry did not move, the read-back filter differs
// from the recorded one, or Cloudflare refused the update, the minter is
// marked "replace" and the token is replaced. A 5xx or an unreachable
// Cloudflare leaves the token as it is for the next pass.
func (m *Manager) extendOne(ctx context.Context, t store.CFToken, arm ArmState) {
	am, release, ok := m.minterFor(t.Minter)
	if !ok {
		return
	}
	defer release()
	event := audit.Event{Type: "cf-extend", Result: "ok", Project: t.Project,
		CF: &audit.CF{TokenID: t.ID, Minter: t.Minter, Scope: summaryFor(m.d.Store.CF(), t), Mode: t.Mode, Expires: arm.Until}}
	cur, err := m.d.API.Get(ctx, am, t.ID)
	if err != nil {
		if status(err) == http.StatusNotFound {
			// Gone at Cloudflare: the record goes too.
			m.deleteAll(ctx, t.Minter, []store.CFToken{t}, "not found at Cloudflare")
			return
		}
		m.extendFailed(event, err, am.Token)
		return
	}
	st := m.d.Store.CF()
	i := slices.IndexFunc(st.Scopes, func(a store.CFScopeApproval) bool { return a.Project == t.Project })
	if i < 0 || st.Scopes[i].Minter != t.Minter {
		m.deleteAll(ctx, t.Minter, []store.CFToken{t}, "its approval was revoked")
		return
	}
	a := st.Scopes[i]
	if a.Mode == "stored" {
		m.deleteAll(ctx, t.Minter, []store.CFToken{t}, "its approval moved to stored mode")
		return
	}
	var policies []cfapi.Policy
	if t.Digest == "" || a.Digest != t.Digest || json.Unmarshal(a.Policies, &policies) != nil || len(policies) == 0 {
		// The approval standing now is not the one the token was minted
		// from (or the record predates Digest): extending in place would
		// give the token another scope. Replace it from the approval as it
		// stands; the minter's in-place updates are not in question.
		m.replace(ctx, t, arm, event)
		return
	}
	filter := recordedFilter(t)
	// Record the expiry Cloudflare may hold before asking for it: if the
	// update lands but its read-back or record write does not, the record
	// still knows the token may live until then (LastExpiry).
	if arm.Until.After(LastExpiry(t)) {
		if err := m.d.Store.UpdateCF(func(s *store.CFState) error {
			if i := slices.IndexFunc(s.Tokens, func(x store.CFToken) bool { return x.ID == t.ID }); i >= 0 {
				s.Tokens[i].PendingExpires = arm.Until
			}
			return nil
		}); err != nil {
			m.extendFailed(event, err, am.Token)
			return
		}
	}
	err = m.d.API.Update(ctx, am, t.ID, cfapi.TokenSpec{Name: cur.Name, Policies: policies, IPIn: filter, ExpiresOn: arm.Until})
	if err == nil {
		cur, err = m.d.API.Get(ctx, am, t.ID)
		if err != nil {
			m.extendFailed(event, err, am.Token)
			return
		}
		if cur.ExpiresOn.Unix() == arm.Until.Unix() && sameFilter(cur.IPIn, filter) {
			if m.d.Store.UpdateCF(func(s *store.CFState) error {
				if i := slices.IndexFunc(s.Tokens, func(x store.CFToken) bool { return x.ID == t.ID }); i >= 0 {
					s.Tokens[i].Expires = arm.Until
					if !s.Tokens[i].PendingExpires.After(arm.Until) {
						s.Tokens[i].PendingExpires = time.Time{}
					}
				}
				return nil
			}) == nil {
				m.setExpiryUpdate(t.Minter, "in-place")
				m.d.Log(event)
			}
			return
		}
	} else if s := status(err); s < 400 || s >= 500 {
		m.extendFailed(event, err, am.Token)
		return
	}
	m.setExpiryUpdate(t.Minter, "replace")
	m.replace(ctx, t, arm, event)
}

// replace mints a replacement for t with the arm's end as its expiry and
// starts t's grace period; the pass after it ends deletes t.
func (m *Manager) replace(ctx context.Context, t store.CFToken, arm ArmState, event audit.Event) {
	st := m.d.Store.CF()
	i := slices.IndexFunc(st.Scopes, func(a store.CFScopeApproval) bool { return a.Project == t.Project })
	if i < 0 || st.Scopes[i].Minter != t.Minter {
		// The approval it was minted from is gone: nothing to replace it with.
		m.deleteAll(ctx, t.Minter, []store.CFToken{t}, "its approval was revoked")
		return
	}
	turn := m.projectTurn(t.Project)
	select {
	case turn <- struct{}{}:
	case <-ctx.Done():
		return
	}
	defer func() { <-turn }()
	s, err := m.mintDaily(ctx, st.Scopes[i], arm, t.ID)
	if err != nil {
		m.extRetry[t.ID] = m.d.Now().Add(RetryEvery)
		var me *Error
		errors.As(err, &me)
		event.Result, event.Detail = "failed", "replacement not minted"
		if me != nil {
			event.Word, event.Detail = me.Word, "replacement not minted: "+me.Detail
		}
		m.d.Log(event)
		return
	}
	event.Detail = "replaced by " + s.RecordID
	m.d.Log(event)
}

func (m *Manager) extendFailed(event audit.Event, err error, tok []byte) {
	m.extRetry[event.CF.TokenID] = m.d.Now().Add(RetryEvery)
	event.Result, event.Detail = "failed", scrub(err.Error(), tok)
	m.d.Log(event)
}

func (m *Manager) setExpiryUpdate(minter, how string) {
	_ = m.d.Store.UpdateCF(func(s *store.CFState) error {
		if s.Minters == nil {
			s.Minters = map[string]store.CFMinterStatus{}
		}
		st := s.Minters[minter]
		st.ExpiryUpdate = how
		s.Minters[minter] = st
		return nil
	})
}

func status(err error) int {
	var ae *cfapi.APIError
	if errors.As(err, &ae) {
		return ae.Status
	}
	return 0
}

// dropIdle releases the holds that no longer have a reason: cleanup's, once
// its minter has no daily or change record, and a change's, once the change
// is gone, past its Until, locked or ended by a lock all. A token's own
// hold goes only with its record, in deleteOne, so a minter with a live
// token or a failed delete stays.
func (m *Manager) dropIdle() {
	st := m.d.Store.CF()
	busy := map[string]bool{}
	for _, t := range st.Tokens {
		if t.Mode == "daily" || t.Mode == "change" {
			busy[t.Minter] = true
		}
	}
	// A change holds its minter until it ends, minted or not, so a failed
	// mint can be retried with the seal closed (ruling F17).
	arm := m.d.Arm()
	liveChange := map[string]bool{}
	for _, c := range st.Changes {
		if m.changeEnded(c, arm) == nil {
			liveChange[ChangeReason(c.ID)] = true
		}
	}
	type hold struct{ minter, reason string }
	var drop []hold
	m.mu.Lock()
	for minter, reasons := range m.holds {
		for reason := range reasons {
			switch {
			case reason == cleanupReason && !busy[minter]:
				drop = append(drop, hold{minter, reason})
			case strings.HasPrefix(reason, "change ") && !liveChange[reason]:
				drop = append(drop, hold{minter, reason})
			}
		}
	}
	m.mu.Unlock()
	for _, h := range drop {
		m.Release(h.minter, h.reason)
	}
}

// Lock deletes the token recordID, or with "" every daily and change token,
// and stops daily mints (for its project, or for all) until the next arm
// epoch (ruling F16). A change it covers is marked Locked and never minted
// again, whether or not it had a token yet. Serving stops before Lock makes
// any network call: the records are marked Deleting first. A delete
// Cloudflare refuses is kept and retried by the next pass; Lock then returns
// an error naming how many. Lock is for the owner and for shutdown: it
// retries every failed delete it covers at once.
func (m *Manager) Lock(ctx context.Context, recordID string) error {
	_, err := m.lockRecord(ctx, recordID, true)
	return err
}

// LockAll is Lock(ctx, "") for a caller any agent can repeat. It leaves a
// record whose delete failed less than RetryEvery ago to the pass, and
// counts it as not deleted. changed reports whether this call did
// anything: ended a token or a change, or stopped daily mints for the
// current arm epoch. A repeat changes nothing.
func (m *Manager) LockAll(ctx context.Context) (changed bool, err error) {
	return m.lockRecord(ctx, "", false)
}

func (m *Manager) lockRecord(ctx context.Context, recordID string, force bool) (bool, error) {
	if !m.d.Config().Active() {
		// No minter is configured: nothing to lock, nothing written.
		return false, nil
	}
	toks := m.d.Store.CF().Tokens
	var target store.CFToken
	if recordID != "" {
		i := slices.IndexFunc(toks, func(t store.CFToken) bool { return t.ID == recordID })
		if i < 0 {
			return false, &Error{"not_found", "no Cloudflare token " + recordID}
		}
		target = toks[i]
		if target.Mode == "stored" {
			// A stored token lives in 1Password; Lock never reaches it.
			return false, &Error{"not_found", "no Cloudflare token " + recordID}
		}
	}
	stop, stopKey := recordID == "" || target.Mode == "daily", ""
	if recordID != "" {
		stopKey = target.Project
	}
	return m.lock(ctx, force, stop, stopKey,
		func(t store.CFToken) bool {
			return (recordID == "" && (t.Mode == "daily" || t.Mode == "change")) || t.ID == recordID
		},
		func(c store.CFChange) bool {
			return !c.Locked && (recordID == "" || (target.Mode == "change" && c.ID == target.Change))
		})
}

// LockChange ends the per-change request changeID by its ID, as Lock of its
// token would: it is marked Locked and never minted, and a token it has is
// deleted. It is how the owner ends a change whose mint failed, which has
// no token to lock but holds its minter until it ends.
func (m *Manager) LockChange(ctx context.Context, changeID string) error {
	if _, ok := m.findChange(changeID); !ok || !m.d.Config().Active() {
		return &Error{"not_found", "no Cloudflare change " + changeID}
	}
	_, err := m.lock(ctx, true, false, "",
		func(t store.CFToken) bool { return t.Mode == "change" && t.Change == changeID },
		func(c store.CFChange) bool { return !c.Locked && c.ID == changeID })
	return err
}

// lock marks the selected token records Deleting and the selected changes
// Locked in one write, then deletes the records at Cloudflare. With stop
// set it also stops daily mints until the next arm epoch: for stopKey's
// project, or for every project with "". Without force, a record whose
// delete failed less than RetryEvery ago is left to the pass. changed
// reports whether this call marked a token or a change, or set the stop.
func (m *Manager) lock(ctx context.Context, force, stop bool, stopKey string, selected func(store.CFToken) bool, lockedChange func(store.CFChange) bool) (changed bool, err error) {
	// Mints check this inside their record write, so one in flight either
	// lands before the write below (and is marked there) or is discarded.
	// A disarmed broker mints nothing, and the next arm may start at this
	// same epoch, so there is nothing to stop then.
	if arm := m.d.Arm(); stop && !arm.Until.IsZero() {
		m.mu.Lock()
		if e, ok := m.locked[stopKey]; !ok || e != arm.Epoch {
			changed = true
		}
		m.locked[stopKey] = arm.Epoch
		m.mu.Unlock()
	}
	// A change covered by the lock ends for good, minted or not, so it is
	// never minted again (ruling F16). A mint in flight checks Locked in
	// its record write and discards its token.
	var marked []store.CFToken
	// retrying holds the records an earlier lock or pass already marked;
	// ended reports that this write marked a token or a change.
	var retrying map[string]bool
	var ended bool
	// A record written after this check saw the stop above and discards its
	// token, so skipping the write when nothing matches loses nothing.
	cur := m.d.Store.CF()
	if slices.ContainsFunc(cur.Tokens, selected) || slices.ContainsFunc(cur.Changes, lockedChange) {
		if err := m.d.Store.UpdateCF(func(s *store.CFState) error {
			marked, retrying, ended = nil, map[string]bool{}, false
			for i, t := range s.Tokens {
				if selected(t) {
					ended = ended || !t.Deleting
					retrying[t.ID] = t.Deleting
					s.Tokens[i].Deleting = true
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
			return changed, &Error{"unavailable", "the Cloudflare token records could not be written"}
		}
	}
	changed = changed || ended
	m.pass.Lock()
	defer m.pass.Unlock()
	// A pass may have deleted some of them while Lock waited for its turn.
	present := map[string]bool{}
	for _, t := range m.d.Store.CF().Tokens {
		present[t.ID] = true
	}
	marked = slices.DeleteFunc(marked, func(t store.CFToken) bool { return !present[t.ID] })
	// Without force, a record whose delete failed recently is left to the
	// pass, which retries it once per RetryEvery: any agent can repeat
	// lock cf, and a repeat must not call Cloudflare or record a failed
	// delete each time. It is still not deleted, so it counts in the answer.
	now, failed := m.d.Now(), 0
	marked = slices.DeleteFunc(marked, func(t store.CFToken) bool {
		if !force && retrying[t.ID] && now.Before(m.delRetry[t.ID]) {
			failed++
			return true
		}
		return false
	})
	waiting := 0
	for minter, recs := range m.byMinter(marked) {
		n, loaded := m.deleteAll(ctx, minter, recs, "locked")
		if !loaded {
			// After a restart under require_prf: no minter in memory.
			waiting += len(recs)
		}
		failed += n
	}
	m.dropIdle()
	switch {
	case waiting > 0:
		return changed, &Error{"unavailable", fmt.Sprintf("%s no longer served but cannot be deleted until the seal opens: approve an arm, an unlock or a request on the page. Cloudflare ends each at its expiry if that comes first", tokensWord(waiting+failed))}
	case failed > 0:
		return changed, &Error{"unavailable", fmt.Sprintf("%s no longer served but could not be deleted yet; the deletes are retried", tokensWord(failed))}
	}
	return changed, nil
}

// LoadForCleanup holds, for cleanup, every configured minter whose
// leftovers from an earlier boot have not been dealt with. Call it with the
// seal open; a minter the seal cannot give is skipped and tried again at
// the next call. It makes no network call.
func (m *Manager) LoadForCleanup() {
	cfg := m.d.Config()
	if cfg == nil {
		return
	}
	for _, name := range slices.Sorted(maps.Keys(cfg.Minters)) {
		m.mu.Lock()
		done := m.cleaned[name]
		m.mu.Unlock()
		if done {
			continue
		}
		err := m.Load(name, cleanupReason)
		var me *Error
		if errors.As(err, &me) && me.Word == "not_enrolled" {
			// Never enrolled: it minted nothing to clean up.
			m.mu.Lock()
			m.cleaned[name] = true
			m.mu.Unlock()
		}
	}
}

// Cleanup deals with what an earlier broker left, for every minter in
// memory: it deletes each daily and change record a pass would delete
// (an earlier boot's epochs never match this boot's, so that is all of
// them, while a token minted this boot under the current arm is kept),
// then lists the minter's tokens once and deletes every one named for this
// host that has no record, except stored-mode tokens. It returns how many
// records still await deletion: those whose minter could not be loaded, and
// failed deletes.
func (m *Manager) Cleanup(ctx context.Context) (remaining int) {
	cfg := m.d.Config()
	if cfg == nil {
		return 0
	}
	m.pass.Lock()
	defer m.pass.Unlock()
	m.reconcile(ctx, true, true)
	for _, name := range slices.Sorted(maps.Keys(cfg.Minters)) {
		m.mu.Lock()
		done := m.cleaned[name]
		m.mu.Unlock()
		if done || !m.Loaded(name) {
			continue
		}
		if m.orphans(ctx, cfg.HostLabel, name) {
			m.mu.Lock()
			m.cleaned[name] = true
			m.mu.Unlock()
		}
	}
	m.dropIdle()
	return m.AwaitingCleanup()
}

// storedName matches a stored-mode token's name, which cleanup never
// deletes: its value lives in 1Password and outlasts every boot.
var storedName = regexp.MustCompile(` stored \d{4}-\d{2}-\d{2}$`)

// orphans lists the minter's tokens and deletes each named
// "opgate <host-label> ..." that has no record and is not a stored-mode
// token. Mints wait while it runs, so a token whose record is still being
// written is never taken for an orphan. It reports whether the listing and
// every delete succeeded.
func (m *Manager) orphans(ctx context.Context, host, minter string) bool {
	if host == "" {
		return true
	}
	am, release, ok := m.minterFor(minter)
	if !ok {
		return false
	}
	defer release()
	m.gate.Lock()
	defer m.gate.Unlock()
	toks, err := m.d.API.List(ctx, am)
	if err != nil {
		m.d.Log(audit.Event{Type: "cf-delete", Result: "failed", Detail: "cleanup could not list the minter's tokens: " + scrub(err.Error(), am.Token),
			CF: &audit.CF{Minter: minter}})
		return false
	}
	known := map[string]bool{}
	for _, t := range m.d.Store.CF().Tokens {
		known[t.ID] = true
	}
	prefix := "opgate " + host + " "
	ok = true
	for _, t := range toks {
		if !strings.HasPrefix(t.Name, prefix) || known[t.ID] || storedName.MatchString(t.Name) {
			continue
		}
		event := audit.Event{Type: "cf-delete", Result: "ok", Detail: "cleanup: no record of " + jsonQuote(t.Name),
			CF: &audit.CF{TokenID: t.ID, Minter: minter, Expires: t.ExpiresOn}}
		if err := m.d.API.Delete(ctx, am, t.ID); err != nil {
			event.Result, event.Detail = "failed", event.Detail+"; delete failed: "+scrub(err.Error(), am.Token)
			ok = false
		}
		m.d.Log(event)
	}
	return ok
}

func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// AwaitingCleanup counts the records a pass would delete but has not (daily
// and change records, and stored records marked Deleting): their minter is
// not in memory, or Cloudflare refused the delete. The page shows it as "N Cloudflare tokens awaiting cleanup".
func (m *Manager) AwaitingCleanup() int {
	arm, now := m.d.Arm(), m.d.Now()
	n := 0
	for _, t := range m.d.Store.CF().Tokens {
		if stale(t, arm, now, true) {
			n++
		}
	}
	return n
}

// Snapshot is what the page and status show of the minters: the tokens
// being served now, every minter's last verification and the leftover count.
type Snapshot struct {
	Tokens          []store.CFToken
	Minters         map[string]store.CFMinterStatus
	AwaitingCleanup int
	// Unminted are the approved per-change requests that have not ended and
	// have no live token: a mint that failed (MintError says why) or is
	// still running. Each holds its minter until it ends or is locked.
	Unminted []store.CFChange
}

// Snapshot reads the records once. Tokens holds the daily and change tokens
// that are still served: not marked for deletion, not replaced, not ended by
// an epoch or by their expiry. Those a pass would delete are counted in
// AwaitingCleanup instead. It makes no network call and takes no lock the
// broker holds.
func (m *Manager) Snapshot() Snapshot {
	arm, now := m.d.Arm(), m.d.Now()
	cf := m.d.Store.CF()
	out := Snapshot{Minters: cf.Minters}
	for _, t := range cf.Tokens {
		switch {
		case stale(t, arm, now, true):
			out.AwaitingCleanup++
		case t.Mode != "daily" && t.Mode != "change":
			// A live stored token is shown with its approved scope.
		case t.GraceUntil.IsZero():
			out.Tokens = append(out.Tokens, t)
		}
	}
	for _, c := range cf.Changes {
		if m.changeEnded(c, arm) == nil && !slices.ContainsFunc(cf.Tokens, func(t store.CFToken) bool {
			return t.Mode == "change" && t.Change == c.ID && !stale(t, arm, now, true)
		}) {
			out.Unminted = append(out.Unminted, c)
		}
	}
	return out
}

// tokensWord is "1 Cloudflare token is" or "N Cloudflare tokens are".
func tokensWord(n int) string {
	if n == 1 {
		return "1 Cloudflare token is"
	}
	return fmt.Sprintf("%d Cloudflare tokens are", n)
}
