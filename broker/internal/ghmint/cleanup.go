package ghmint

import (
	"context"
	"fmt"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/ghbox"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// SealOpened revokes what an earlier run left: every record whose value
// is not in memory. Call it whenever the seal opens (an arm, an unlock or
// an approval). A record past GitHub's expiry is dropped with no call; any
// other is opened with the revocation private key and revoked. A box proves
// nothing about who wrote it, so an opened value is only ever sent to
// GitHub's revoke, never served: the record is marked Revoking first, and
// a value whose revoke failed is kept in memory for the passes to retry.
func (m *Manager) SealOpened(ctx context.Context) {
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
		if _, live := m.values[t.ID]; live {
			continue
		}
		if !now.Before(t.ExpiresAt) {
			expired = append(expired, t)
		} else {
			left = append(left, t)
		}
	}
	m.mu.Unlock()
	m.dropExpired(expired)
	if len(left) == 0 {
		return
	}
	priv, err := m.d.Sealed(RevokeKeyName)
	if err != nil {
		m.d.Log(audit.Event{Type: "gh-revoke", Result: "failed",
			Detail: fmt.Sprintf("%s from an earlier run waiting: the revocation key could not be read", tokensWord(len(left)))})
		return
	}
	defer clear(priv)
	_ = m.markRevoking(left)
	for _, t := range left {
		t.Revoking = true
		v, err := ghbox.Open(priv, t.Box)
		if err != nil {
			m.d.Log(audit.Event{Type: "gh-revoke", Result: "failed", Project: t.Project,
				Detail: describe(t) + ": its revocation record could not be opened; GitHub ends it at its expiry"})
			continue
		}
		value := string(v)
		clear(v)
		if !m.revokeValue(ctx, t, value, "left by an earlier run") {
			m.mu.Lock()
			m.values[t.ID] = value
			m.mu.Unlock()
		}
	}
}

// Shutdown revokes every token whose value is in memory, before a clean
// stop, and from then on nothing is minted or served: a mint still in
// flight revokes its own token. It returns how many revokes failed. A
// record from an earlier run, whose value is not in memory, is left for
// the next SealOpened.
func (m *Manager) Shutdown(ctx context.Context) int {
	m.mu.Lock()
	m.stopped = true
	m.mu.Unlock()
	// Read after the stop: a mint whose record lands later revokes itself.
	toks := m.d.Store.GH().Tokens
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
	failed, _ := m.revokeAll(ctx, live, func(store.GHToken) string { return "opgate is stopping" }, true)
	return failed + m.retryUnrecorded(ctx, true)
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
		if changeEnded(c, arm, now) == nil {
			out.Changes = append(out.Changes, c)
		}
	}
	return out
}
