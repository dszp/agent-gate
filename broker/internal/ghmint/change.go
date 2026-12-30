package ghmint

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/dszp/agent-gate/broker/internal/ghscope"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// A per-change token is minted for an approved GHChange whenever its
// current token runs low, until the change's Until, when a pass revokes the
// last one. It is bound to the project (or no-project key) that asked and
// to the all epoch it was approved under: the daily arm does not touch it,
// but a lock all or a lock that covers it ends it for good.

var errChangeLocked = &Error{"locked", "the GitHub change was locked; it mints no more tokens"}

func (m *Manager) findChange(id string) (store.GHChange, bool) {
	for _, c := range m.d.Store.GH().Changes {
		if c.ID == id {
			return c, true
		}
	}
	return store.GHChange{}, false
}

// changeEnded says why c can no longer be served or minted, or nil. A
// change a lock ended counts as locked before its Locked flag is written.
func (m *Manager) changeEnded(c store.GHChange, arm ArmState, now time.Time) *Error {
	m.mu.Lock()
	lockedHere := m.lockedChanges[c.ID]
	m.mu.Unlock()
	switch {
	case !now.Before(c.Until):
		return &Error{"expired", "the GitHub change " + c.ID + " has ended"}
	case c.Locked || lockedHere || c.AllEpoch != arm.AllEpoch:
		return errChangeLocked
	case !m.identityMatches(c.Minter, c.Identity):
		return &Error{"locked", "the GitHub minter " + c.Minter + " was re-pointed since the change was approved; request it again"}
	}
	return nil
}

// Change serves a token for change changeID to a caller from project. Only
// the project that asked may use it: any other gets not_found, as for an
// unknown ID. Across the window a new token is minted whenever the current
// one has ReuseMin or less left and ends before the window does. A mint
// failure is recorded on the change as MintError.
func (m *Manager) Change(ctx context.Context, changeID, project string) (Served, error) {
	if m.isStopped() {
		return Served{}, errStopped
	}
	c, ok := m.findChange(changeID)
	if !ok || c.Project != project {
		return Served{}, &Error{"not_found", "no GitHub change " + changeID + " for this project"}
	}
	if e := m.changeEnded(c, m.d.Arm(), m.d.Now()); e != nil {
		return Served{}, e
	}
	withdrawal := m.withdrawal(c.Origin)
	release, err := m.takeTurn(ctx, ChangeReason(changeID))
	if err != nil {
		return Served{}, err
	}
	defer release()
	return m.changeHeld(ctx, changeID, withdrawal)
}

// changeHeld serves or mints change id's token; the caller holds its turn.
// withdrawal is the change's origin's withdrawal count when the request
// arrived.
func (m *Manager) changeHeld(ctx context.Context, id string, withdrawal uint64) (Served, error) {
	c, ok := m.findChange(id)
	if !ok {
		return Served{}, &Error{"not_found", "no GitHub change " + id}
	}
	arm := m.d.Arm()
	if e := m.changeEnded(c, arm, m.d.Now()); e != nil {
		return Served{}, e
	}
	cur, s, found, fresh := m.current(func(t store.GHToken) bool {
		return t.Mode == ModeChange && t.Change == c.ID && t.AllEpoch == arm.AllEpoch
	}, c.Until)
	if fresh {
		return s, nil
	}
	scope, err := ghscope.Parse(c.Scope)
	if err == nil {
		err = scope.ForChange()
	}
	if err != nil {
		e := &Error{"mint_failed", "the approved scope can no longer be minted: " + err.Error()}
		m.setMintError(c.ID, e)
		return Served{}, e
	}
	req := mintReq{
		rec: store.GHToken{Minter: c.Minter, Project: c.Project, Origin: c.Origin, Change: c.ID, Mode: ModeChange,
			WindowEnd: c.Until, AllEpoch: arm.AllEpoch, Digest: c.Digest, OriginBind: c.OriginBind},
		scope:      scope,
		withdrawal: withdrawal,
		admit: func(s *store.GHState) *Error {
			i := slices.IndexFunc(s.Changes, func(x store.GHChange) bool { return x.ID == c.ID })
			if i < 0 {
				return &Error{"not_found", "the GitHub change " + c.ID + " was removed while the token was minted"}
			}
			if e := m.changeEnded(s.Changes[i], m.d.Arm(), m.d.Now()); e != nil {
				return e
			}
			s.Changes[i].MintError = ""
			return nil
		},
	}
	if found {
		req.replaces = cur.ID
	}
	mctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), MintTimeout)
	defer cancel()
	s, err = m.mint(mctx, req)
	var e *Error
	if errors.As(err, &e) && (e.Word == "mint_failed" || e.Word == "scope_unsupported" || e.Word == "unavailable") {
		m.setMintError(c.ID, e)
	}
	return s, err
}

// setMintError records a failed mint on the change, for the page.
func (m *Manager) setMintError(id string, e *Error) {
	_ = updateGH(m.d.Store, func(s *store.GHState) error {
		if i := slices.IndexFunc(s.Changes, func(c store.GHChange) bool { return c.ID == id }); i >= 0 {
			s.Changes[i].MintError = e.Word + ": " + e.Detail
		}
		return nil
	})
}
