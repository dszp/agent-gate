package cfmint

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/cfapi"
	"github.com/dszp/agent-gate/broker/internal/cfscope"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// A per-change token is minted once, for an approved CFChange, and lives
// until the change's Until. It is bound to the project that asked and to
// the all epoch it was approved under: the daily arm does not touch it, but
// a lock all, a Lock that covers it and a restart end it for good.

var (
	errChangeLocked = &Error{"locked", "the Cloudflare change token was locked; it is not minted again"}
	errChangeGone   = errors.New("the change was removed")
)

// changeName is "opgate <host-label> change <request-id>".
func changeName(host, id string) string { return "opgate " + host + " change " + id }

func (m *Manager) findChange(id string) (store.CFChange, bool) {
	for _, c := range m.d.Store.CF().Changes {
		if c.ID == id {
			return c, true
		}
	}
	return store.CFChange{}, false
}

// changeEnded says why c can no longer be served or minted, or nil.
func (m *Manager) changeEnded(c store.CFChange, arm ArmState) error {
	switch {
	case !m.d.Now().Before(c.Until):
		return &Error{"expired", "the Cloudflare change " + c.ID + " has ended"}
	case c.Locked || c.AllEpoch != arm.AllEpoch:
		return errChangeLocked
	}
	return nil
}

// ChangeSummary describes an approved change's scope for the audit log, from
// the minter's cached groups.
func ChangeSummary(c store.CFChange, st store.CFMinterStatus) string {
	s, err := cfscope.Parse(c.Scope)
	if err != nil {
		return ""
	}
	return cfscope.Summary(cfscope.Lines(s, GroupsOf(st)))
}

// MintChange mints the token of an approved change, unless it already has
// one. It runs right after the approval; a failure is recorded on the change
// as MintError, and Change retries the mint while the change lasts.
func (m *Manager) MintChange(ctx context.Context, changeID string) error {
	turn := m.projectTurn(ChangeReason(changeID))
	select {
	case turn <- struct{}{}:
	case <-ctx.Done():
		return &Error{"unavailable", "connection closed"}
	}
	var retired []store.CFToken
	_, err := m.changeHeld(ctx, changeID, &retired)
	<-turn
	m.retire(ctx, retired, "the minted IP filter changed")
	return err
}

// Change serves the token of change changeID to a caller from project. Only
// the project that asked may use it: any other gets not_found, as for an
// unknown ID. A change minted before is served from memory; one whose mint
// failed is minted now, with the expiry it was approved with. A change
// whose token was locked or deleted is never minted again.
func (m *Manager) Change(ctx context.Context, changeID, project string) (Served, error) {
	c, ok := m.findChange(changeID)
	if !ok || c.Project != project {
		return Served{}, &Error{"not_found", "no Cloudflare change " + changeID + " for this project"}
	}
	arm := m.d.Arm()
	if err := m.changeEnded(c, arm); err != nil {
		return Served{}, err
	}
	// A token is served from memory at once only when its filter is the
	// configured one and needs no probe; any other is checked under the
	// turn, below.
	if s, t, ok := m.liveChange(c, arm); ok && m.staticMatch(c, t) {
		return s, nil
	}
	turn := m.projectTurn(ChangeReason(changeID))
	select {
	case turn <- struct{}{}:
	case <-ctx.Done():
		return Served{}, &Error{"unavailable", "connection closed"}
	}
	mctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), MintTimeout)
	defer cancel()
	var retired []store.CFToken
	s, err := m.changeHeld(mctx, changeID, &retired)
	<-turn
	m.retire(mctx, retired, "the minted IP filter changed")
	return s, err
}

// liveChange finds c's token, if it may still be served and its value is in
// memory.
func (m *Manager) liveChange(c store.CFChange, arm ArmState) (Served, store.CFToken, bool) {
	now := m.d.Now()
	for _, t := range m.d.Store.CF().Tokens {
		if t.Mode != "change" || t.Change != c.ID || t.Deleting || t.AllEpoch != arm.AllEpoch || !now.Before(t.Expires) {
			continue
		}
		m.mu.Lock()
		v, ok := m.values[t.ID]
		m.mu.Unlock()
		if ok {
			return Served{Token: v, AccountID: c.AccountID, RecordID: t.ID, Expires: t.Expires}, t, true
		}
	}
	return Served{}, store.CFToken{}, false
}

// ChangeCurrent reports whether a change token may still be handed out:
// its record exists and is not being deleted, it is unexpired, minted under
// the current all epoch, and its change was not locked. The daemon asks just
// before it answers, so a lock that lands after Change returned is honoured.
func (m *Manager) ChangeCurrent(recordID string) bool {
	arm, now := m.d.Arm(), m.d.Now()
	st := m.d.Store.CF()
	i := slices.IndexFunc(st.Tokens, func(t store.CFToken) bool { return t.ID == recordID })
	if i < 0 {
		return false
	}
	t := st.Tokens[i]
	if t.Mode != "change" || t.Deleting || t.AllEpoch != arm.AllEpoch || !now.Before(t.Expires) || m.ipStale(t) {
		return false
	}
	j := slices.IndexFunc(st.Changes, func(c store.CFChange) bool { return c.ID == t.Change })
	return j >= 0 && !st.Changes[j].Locked && now.Before(st.Changes[j].Until)
}

// changeHeld serves or mints change id; the caller holds its turn. A token
// whose egress address moved is marked Deleting and appended to retired, for
// the caller to delete once it has released the turn; the change is not
// minted again (ruling F16), and says why.
func (m *Manager) changeHeld(ctx context.Context, id string, retired *[]store.CFToken) (Served, error) {
	c, ok := m.findChange(id)
	if !ok {
		return Served{}, &Error{"not_found", "no Cloudflare change " + id}
	}
	arm := m.d.Arm()
	if err := m.changeEnded(c, arm); err != nil {
		return Served{}, err
	}
	if s, t, ok := m.liveChange(c, arm); ok {
		var mc config.CFMinter
		if cfg := m.d.Config(); cfg != nil {
			mc = cfg.Minters[c.Minter]
		}
		moved, byConfig, perr := m.filterMoved(ctx, mc, c.Origin, t)
		switch {
		case perr != nil:
			return Served{}, perr
		case !moved:
			return s, nil
		}
		// The change is minted once (F16): the token ends and says why.
		why := errPublicIPChanged
		if byConfig {
			why = errFilterChanged
		}
		if merr := m.markDeleting(t); merr != nil {
			return Served{}, merr
		}
		*retired = append(*retired, t)
		m.setMintError(c.ID, why)
		return Served{}, why
	}
	if c.TokenID != "" {
		for _, why := range []*Error{errPublicIPChanged, errFilterChanged} {
			if c.MintError == why.Word+": "+why.Detail {
				return Served{}, why
			}
		}
		// Minted once already: its token was locked, deleted or lost to
		// a restart. A change is never minted twice (ruling F16).
		return Served{}, errChangeLocked
	}
	return m.mintChange(ctx, c, arm)
}

func (m *Manager) setMintError(id string, me *Error) {
	_ = m.d.Store.UpdateCF(func(s *store.CFState) error {
		if i := slices.IndexFunc(s.Changes, func(c store.CFChange) bool { return c.ID == id }); i >= 0 {
			s.Changes[i].MintError = me.Word + ": " + me.Detail
		}
		return nil
	})
}

// mintChange mints and records c's token, expiring at c.Until. A failure
// to mint is recorded on the change as MintError, for the page.
func (m *Manager) mintChange(ctx context.Context, c store.CFChange, arm ArmState) (Served, error) {
	fail := func(me *Error) (Served, error) {
		m.setMintError(c.ID, me)
		return Served{}, me
	}
	cfg := m.d.Config()
	var mc config.CFMinter
	if cfg != nil {
		mc = cfg.Minters[c.Minter]
	}
	if mc.Name == "" {
		return fail(&Error{"mint_failed", "no Cloudflare minter is configured under " + c.Minter})
	}
	var policies []cfapi.Policy
	if err := json.Unmarshal(c.Policies, &policies); err != nil || len(policies) == 0 {
		return fail(&Error{"mint_failed", "the approved scope's policies could not be read"})
	}
	name := changeName(cfg.HostLabel, c.ID)
	if len(name) > nameMax {
		return fail(&Error{"mint_failed", "the token name is longer than Cloudflare allows"})
	}
	reason := fmt.Sprintf("mint change %s#%d", c.ID, m.seq.Add(1))
	if err := m.Load(c.Minter, reason); err != nil {
		// A closed seal is "locked": the change's own hold was lost (a
		// restart), and the owner opening the seal is what helps.
		var me *Error
		if !errors.As(err, &me) {
			me = &Error{"mint_failed", "the Cloudflare minter could not be read"}
		}
		return fail(me)
	}
	defer m.Release(c.Minter, reason)
	tok := m.token(c.Minter)
	defer zero(tok)
	am := apiMinter(mc, tok)
	// Shared with every other mint; cleanup's listing waits until this
	// token is recorded or discarded.
	m.gate.RLock()
	defer m.gate.RUnlock()

	summary := ChangeSummary(c, m.d.Store.CF().Minters[c.Minter])
	event := audit.Event{Type: "cf-mint", Project: c.Project,
		CF: &audit.CF{Minter: c.Minter, Scope: summary, Change: c.ID, Mode: "change", Expires: c.Until}}
	if gerr := m.mintAllowed(cfg, c.Minter, c.AccountID, policies); gerr != nil {
		event.Result, event.Word, event.Detail = "failed", gerr.Word, gerr.Detail
		m.d.Log(event)
		return fail(gerr)
	}
	cidrs, ip, ferr := m.mintFilter(ctx, mc, c.Origin)
	if ferr != nil {
		event.Result, event.Word, event.Detail = "failed", ferr.Word, ferr.Detail
		m.d.Log(event)
		return fail(ferr)
	}
	created, err := m.d.API.Create(ctx, am, cfapi.TokenSpec{Name: name, Policies: policies, IPIn: cidrs, ExpiresOn: c.Until})
	if err != nil {
		me := m.mintError(err, tok, policies)
		event.Result, event.Word, event.Detail = "failed", me.Word, me.Detail
		m.d.Log(event)
		return fail(me)
	}
	event.Result, event.CF.TokenID = "ok", created.ID
	m.d.Log(event)

	rec := store.CFToken{ID: created.ID, Minter: c.Minter, MinterKind: string(am.Kind), Account: am.AccountID, Name: name, Project: c.Project, Origin: c.Origin,
		Change: c.ID, Mode: "change", Expires: c.Until, AllEpoch: arm.AllEpoch, IP: ip, Filter: cidrs}
	// The change is checked inside the store write that makes the record
	// visible: a Lock either marks the change before it (and the token is
	// discarded) or finds the record after it.
	var ended error
	err = m.d.Store.UpdateCF(func(s *store.CFState) error {
		i := slices.IndexFunc(s.Changes, func(x store.CFChange) bool { return x.ID == c.ID })
		if i < 0 {
			return errChangeGone
		}
		if ended = m.changeEnded(s.Changes[i], m.d.Arm()); ended != nil {
			return ended
		}
		s.Changes[i].TokenID, s.Changes[i].MintError = rec.ID, ""
		s.Tokens = append(s.Tokens, rec)
		return nil
	})
	if err != nil {
		switch {
		case ended != nil:
			m.discard(ctx, am, rec, summary, "the change ended during the mint")
			return Served{}, ended
		case errors.Is(err, errChangeGone):
			m.discard(ctx, am, rec, summary, "the change was removed during the mint")
			return Served{}, &Error{"not_found", "no Cloudflare change " + c.ID}
		}
		m.discard(ctx, am, rec, summary, "the token could not be recorded")
		return fail(&Error{"mint_failed", "the token record could not be written"})
	}
	m.mu.Lock()
	m.values[rec.ID] = created.Value
	m.addHold(c.Minter, TokenReason(rec.ID))
	m.mu.Unlock()
	return Served{Token: created.Value, AccountID: c.AccountID, RecordID: rec.ID, Expires: rec.Expires}, nil
}

// staticMatch reports that t, c's live token, carries the filter its minter
// is configured for and needs no probe to say so.
func (m *Manager) staticMatch(c store.CFChange, t store.CFToken) bool {
	var mc config.CFMinter
	if cfg := m.d.Config(); cfg != nil {
		mc = cfg.Minters[c.Minter]
	}
	return staticFilterMatches(mc, c.Origin, t)
}
