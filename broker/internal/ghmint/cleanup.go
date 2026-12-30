package ghmint

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/ghbox"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// SealOpened revokes what an earlier run left: every record whose value
// is not in memory. Call it whenever the seal opens (an arm, an unlock or
// an approval). A record past GitHub's expiry is dropped with no call; any
// other is opened with the revocation private key and revoked. A box proves
// nothing about who wrote it, so an opened value goes only to revoking,
// never among the servable values, and only to GitHub's revoke.
func (m *Manager) SealOpened(ctx context.Context) {
	m.sealOpened(ctx, func() ([]byte, error) { return m.d.Sealed(RevokeKeyName) })
}

// SealOpenedWith is SealOpened with the revocation private key already
// read. It is for a caller that reads the key while the seal is open but
// revokes later, outside its own lock, when the seal may have closed again.
// It takes priv and zeroes it before returning.
func (m *Manager) SealOpenedWith(ctx context.Context, priv []byte) {
	defer clear(priv)
	m.sealOpened(ctx, func() ([]byte, error) {
		if len(priv) == 0 {
			return nil, errors.New("no revocation key")
		}
		return slices.Clone(priv), nil
	})
}

func (m *Manager) sealOpened(ctx context.Context, revokeKey func() ([]byte, error)) {
	// Waits for every mint in flight to put its value in memory, so a
	// token this run is about to serve never looks like a leftover.
	m.gate.Lock()
	defer m.gate.Unlock()
	m.pass.Lock()
	defer m.pass.Unlock()
	now := m.d.Now()
	var expired, left []store.GHToken
	toks := m.d.Store.GH().Tokens // never read under m.mu: a record write takes m.mu
	m.mu.Lock()
	for _, t := range toks {
		_, live := m.values[t.ID]
		_, waiting := m.revoking[t.ID]
		switch {
		case live || waiting:
		case !now.Before(t.ExpiresAt):
			expired = append(expired, t)
		default:
			left = append(left, t)
		}
	}
	m.mu.Unlock()
	m.dropExpired(expired)
	if len(left) == 0 {
		return
	}
	priv, err := revokeKey()
	if err != nil {
		m.d.Log(audit.Event{Type: "gh-revoke", Result: "failed",
			Detail: fmt.Sprintf("%s from an earlier run waiting: the revocation key could not be read", tokensWord(len(left)))})
		return
	}
	defer clear(priv)
	var opened []store.GHToken
	for _, t := range left {
		v, err := ghbox.Open(priv, t.Box)
		if err != nil {
			m.d.Log(audit.Event{Type: "gh-revoke", Result: "failed", Project: t.Project, GH: auditGH(t),
				Detail: label(t) + ": its revocation record could not be opened; GitHub ends it at its expiry"})
			continue
		}
		doomed := t
		doomed.Revoking = true
		m.mu.Lock()
		m.revoking[t.ID] = pending{rec: doomed, value: string(v)}
		m.mu.Unlock()
		clear(v)
		opened = append(opened, t)
	}
	m.markRevoking(opened)
	for _, t := range opened {
		m.revoke(ctx, t, "left by an earlier run")
	}
}

// Shutdown revokes every token in memory before a clean stop. From its
// start nothing more is minted or served. It first revokes what is already
// recorded, so waiting on a slow mint cannot use up ctx before that; then
// it waits, as long as ctx allows, for each mint in flight to record or
// revoke its token, and revokes whatever else is left. It returns how many
// distinct tokens may still be live: those whose revoke failed, plus mints
// still in flight when ctx ended. A record from an earlier run, whose value
// is not in memory, is left for the next SealOpened.
func (m *Manager) Shutdown(ctx context.Context) int {
	m.mu.Lock()
	m.stopped = true
	m.mu.Unlock()
	m.revokeInMemory(ctx, true)
	drained := m.drain(ctx)
	if drained {
		defer m.gate.Unlock()
		m.revokeInMemory(ctx, false)
	}
	// Under m.mu, where a mint hands its token from inflight to values: each
	// token or mint counts once.
	m.mu.Lock()
	defer m.mu.Unlock()
	left := len(m.values) + len(m.revoking)
	if !drained {
		left += int(m.inflight.Load())
	}
	return left
}

// revokeInMemory ends every servable token and revokes it, once. With
// retry it also retries every token already waiting to be revoked;
// without, a revoke that just failed is not tried again.
func (m *Manager) revokeInMemory(ctx context.Context, retry bool) {
	toks := m.d.Store.GH().Tokens // never read under m.mu
	var live []store.GHToken
	m.mu.Lock()
	for _, t := range toks {
		if _, ok := m.values[t.ID]; ok {
			live = append(live, t)
		}
	}
	m.mu.Unlock()
	m.pass.Lock()
	defer m.pass.Unlock()
	m.doomMem(live)
	m.markRevoking(live)
	if retry {
		m.retryPending(ctx, true, "opgate is stopping")
		return
	}
	for _, t := range live {
		m.revoke(ctx, t, "opgate is stopping")
	}
}

// drain takes the gate exclusively, which waits out every mint in flight,
// and reports whether it did before ctx ended. When it did not, the gate is
// released as soon as it is taken.
func (m *Manager) drain(ctx context.Context) bool {
	got := make(chan struct{})
	go func() {
		m.gate.Lock()
		close(got)
	}()
	select {
	case <-got:
		return true
	case <-ctx.Done():
		go func() {
			<-got
			m.gate.Unlock()
		}()
		return false
	}
}

// doomMem takes each token's value out of the servable ones and into
// revoking, so it is never served again whatever the store manages to
// record. A token already waiting keeps its value.
func (m *Manager) doomMem(recs []store.GHToken) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range recs {
		t.Revoking = true
		if v, ok := m.values[t.ID]; ok {
			m.revoking[t.ID] = pending{rec: t, value: v}
			delete(m.values, t.ID)
		} else if p, ok := m.revoking[t.ID]; ok {
			p.rec = t
			m.revoking[t.ID] = p
		}
	}
}

// markRevoking marks recs Revoking in one write. A failure is audited:
// serving has already stopped (doomMem), and the passes retry from memory.
func (m *Manager) markRevoking(recs []store.GHToken) {
	ids := map[string]bool{}
	for _, t := range recs {
		if !t.Revoking {
			ids[t.ID] = true
		}
	}
	if len(ids) == 0 {
		return
	}
	if err := updateGH(m.d.Store, func(s *store.GHState) error {
		for i := range s.Tokens {
			if ids[s.Tokens[i].ID] {
				s.Tokens[i].Revoking = true
			}
		}
		return nil
	}); err != nil {
		m.logWriteFailure(fmt.Sprintf("marking %s for revoke", tokensWord(len(ids))), err)
	}
}

// logWriteFailure audits a state write that failed on a revoke path.
func (m *Manager) logWriteFailure(what string, err error) {
	m.d.Log(audit.Event{Type: "gh-revoke", Result: "failed", Detail: what + " could not be recorded: " + err.Error()})
}

// revokeAll ends recs (doomMem, markRevoking), then revokes each. Without
// force a record whose revoke failed less than RetryEvery ago is left, and
// counted as failed. waiting counts records whose value is not in memory:
// an earlier run's, which only SealOpened can revoke. The caller holds
// m.pass.
func (m *Manager) revokeAll(ctx context.Context, recs []store.GHToken, why func(store.GHToken) string, force bool) (failed, waiting int) {
	if len(recs) == 0 {
		return 0, 0
	}
	m.doomMem(recs)
	m.markRevoking(recs)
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

// revoke ends t at GitHub with its value from revoking (doomMem put it
// there). noValue reports that no value is in memory. The caller holds
// m.pass.
func (m *Manager) revoke(ctx context.Context, t store.GHToken, why string) (ok, noValue bool) {
	m.mu.Lock()
	p, have := m.revoking[t.ID]
	m.mu.Unlock()
	if !have {
		return false, true
	}
	return m.revokeValue(ctx, t, p.value, why), false
}

// revokeValue revokes the token v of record t. On success, or when GitHub
// no longer accepts the token, the record and the value go; on failure
// both stay and the failure is audited. The caller holds m.pass.
func (m *Manager) revokeValue(ctx context.Context, t store.GHToken, v, why string) bool {
	event := audit.Event{Type: "gh-revoke", Result: "ok", Project: t.Project, Detail: label(t) + ": " + why, GH: auditGH(t)}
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

// label names a token for the audit log with its scope, never its value.
func label(t store.GHToken) string {
	sum := t.Scope
	if sum == "" {
		sum = "not recorded"
	}
	return describe(t) + "; scope " + sum
}

// forget drops a revoked token's record and value. If the record cannot
// be removed the value stays in revoking, so a pass revokes again, finds
// the token gone and retries the removal. The caller holds m.pass.
func (m *Manager) forget(id string) {
	if slices.ContainsFunc(m.d.Store.GH().Tokens, func(t store.GHToken) bool { return t.ID == id }) {
		if err := updateGH(m.d.Store, func(s *store.GHState) error {
			s.Tokens = slices.DeleteFunc(s.Tokens, func(t store.GHToken) bool { return t.ID == id })
			return nil
		}); err != nil {
			m.logWriteFailure("removing revoked GitHub token "+id, err)
			return
		}
	}
	m.mu.Lock()
	delete(m.values, id)
	delete(m.revoking, id)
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
	m.doomMem(recs)
	if err := updateGH(m.d.Store, func(s *store.GHState) error {
		s.Tokens = slices.DeleteFunc(s.Tokens, func(t store.GHToken) bool { return ids[t.ID] })
		return nil
	}); err != nil {
		m.logWriteFailure("dropping expired GitHub tokens", err)
		return
	}
	for _, t := range recs {
		m.d.Log(audit.Event{Type: "gh-revoke", Result: "dropped", Project: t.Project, GH: auditGH(t),
			Detail: label(t) + ": expired at GitHub; record dropped with no revoke sent"})
		m.mu.Lock()
		delete(m.revoking, t.ID)
		m.mu.Unlock()
		delete(m.retry, t.ID)
	}
}

// retryPending retries every token waiting in revoking, until it is
// revoked or expires. It returns how many are still live. The caller holds
// m.pass.
func (m *Manager) retryPending(ctx context.Context, force bool, why string) (failed int) {
	m.mu.Lock()
	recs := make([]store.GHToken, 0, len(m.revoking))
	for _, p := range m.revoking {
		recs = append(recs, p.rec)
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
			if ok, _ := m.revoke(ctx, t, why); !ok {
				failed++
			}
		}
	}
	return failed
}

// Snapshot is what the page and status show: the tokens being served, the
// changes that have not ended, every minter's last verification and how
// many records wait to be revoked or dropped.
type Snapshot struct {
	Tokens         []store.GHToken // Box removed
	Changes        []store.GHChange
	Minters        map[string]store.GHMinterStatus
	AwaitingRevoke int
}

// Snapshot reads the records once. It makes no network call.
func (m *Manager) Snapshot() Snapshot {
	arm, now := m.d.Arm(), m.d.Now()
	st := m.d.Store.GH()
	out := Snapshot{Minters: st.Minters}
	for _, t := range st.Tokens {
		switch {
		case !now.Before(t.ExpiresAt) || m.staleWhy(st, t, arm, now) != "":
			out.AwaitingRevoke++
		case t.GraceUntil.IsZero():
			t.Box = nil
			out.Tokens = append(out.Tokens, t)
		}
	}
	for _, c := range st.Changes {
		if m.changeEnded(c, arm, now) == nil {
			out.Changes = append(out.Changes, c)
		}
	}
	return out
}
