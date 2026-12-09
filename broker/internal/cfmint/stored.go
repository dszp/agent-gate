package cfmint

import (
	"context"
	"encoding/json"
	"errors"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/cfapi"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/seal"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// A stored-mode token is minted once per approval, with the lifetime the
// owner chose, and written into a 1Password item in a project vault. From
// there the project's secrets list serves it like any other ref. opgate
// never holds its value: the value goes from Cloudflare's create response
// into the item write and nowhere else. Lock, arm epochs and cleanup leave
// the token alone; the owner chose that trade per project. While the daily
// arm is on, a reconcile pass refreshes a token with less than a fifth of
// its lifetime left, into the same item.

// StoredItem is the item opgate writes for a stored token: an API
// Credential whose credential field holds the token.
type StoredItem struct {
	Title, Credential, Notes string
	Tags                     []string
}

// StoredWriter writes stored-mode items into one vault through that vault's
// project service account. opgate passes it only item IDs it recorded itself;
// no caller request reaches it.
type StoredWriter interface {
	Create(ctx context.Context, vaultID string, item StoredItem) (itemID string, err error)
	Update(ctx context.Context, vaultID, itemID string, item StoredItem) error
	Delete(ctx context.Context, vaultID, itemID string) error
}

// ErrItemNotFound is what a StoredWriter returns when the item it was asked
// to update no longer exists; Stored then creates a new one.
var ErrItemNotFound = errors.New("the 1Password item was not found")

// WriteFailure is a StoredWriter error whose text is a fixed classification
// such as "op exit 1". It never carries op's output: that output is cut to a
// line length before it is scrubbed, so an exact-match scrub of a value
// could miss a truncated copy of it. Unclear marks a failure after which
// the item may or may not have been written, such as op killed at a
// timeout; any other WriteFailure means the item was left as it was.
type WriteFailure struct {
	Class   string
	Unclear bool
}

func (e *WriteFailure) Error() string { return e.Class }

// writeClass is the only part of a writer error opgate records or logs.
func writeClass(err error) string {
	var wf *WriteFailure
	switch {
	case errors.Is(err, ErrItemNotFound):
		return "item not found"
	case errors.As(err, &wf):
		return wf.Class
	}
	return "the write failed"
}

// writeSettled reports whether a failed write certainly left the item as
// it was. An error of unknown kind is not settled.
func writeSettled(err error) bool {
	var wf *WriteFailure
	return errors.Is(err, ErrItemNotFound) || (errors.As(err, &wf) && !wf.Unclear)
}

// ErrNotProjectVault is Deps.ProjectToken's answer for a vault that may no
// longer hold stored items.
var ErrNotProjectVault = errors.New("the vault is no longer a project vault")

// projectTokenClass is the fixed text recorded for a failed ProjectToken.
func projectTokenClass(err error) string {
	if errors.Is(err, ErrNotProjectVault) {
		return ErrNotProjectVault.Error()
	}
	return "the vault's service-account token could not be read"
}

// storedTimeout bounds one stored mint: the Cloudflare create and the
// 1Password item write, each with its own timeout.
const storedTimeout = 2 * MintTimeout

// StoredJob is one stored-mode mint. The caller opens the seal, loads the
// approval's minter under Hold and reads the vault's project service-account
// token into SAToken, all before it lets the seal close; Stored needs no
// seal of its own. Stored releases Hold and zeroes SAToken when it returns.
// ApprovedAt and Vault name the approval the job was started for: a job
// whose approval has since been replaced or revoked does nothing.
type StoredJob struct {
	Project, Minter, Hold, Vault string
	ApprovedAt                   time.Time
	SAToken                      []byte
	// replaces is the stored token a pass's refresh replaces, "" for an
	// approval's own mint.
	replaces string
}

// StoredName is "opgate <host-label> <label> stored <UTC date>", with the
// label cut so the whole name fits Cloudflare's limit.
func StoredName(host, project, origin string, now time.Time) string {
	prefix, suffix := "opgate "+host+" ", " stored "+now.UTC().Format("2006-01-02")
	return prefix + nameLabel(project, origin, nameMax-len(prefix)-len(suffix)) + suffix
}

// StoredRef is the secret ref of a stored token's item.
func StoredRef(vaultID, itemID string) string {
	return "op://" + vaultID + "/" + itemID + "/credential"
}

var errStoredMoved = errors.New("the stored approval changed")

// Stored mints the token of the project's stored-mode approval and writes
// it into the approval's item, creating the item the first time. The order
// keeps the item from ever holding a dead token: the new token is recorded
// first, beside the one it replaces; then the item is written; only then is
// the item ID recorded and the replaced token deleted. A failed item write
// deletes the new token and leaves the item and its token as they were. A
// failure is recorded on the approval as StoredError.
func (m *Manager) Stored(ctx context.Context, job StoredJob) error {
	defer zero(job.SAToken)
	defer m.Release(job.Minter, job.Hold)
	turn := m.projectTurn(job.Project)
	select {
	case turn <- struct{}{}:
	case <-ctx.Done():
		return &Error{"unavailable", "the stored-mode mint was cancelled"}
	}
	out, err := m.storedHeld(ctx, job)
	<-turn
	// Deleted with the minter still held by job.Hold.
	m.retire(ctx, out.orphans, "recorded, but no 1Password item holds it")
	m.retire(ctx, out.drop, out.why)
	return err
}

// storedOut is what a stored mint leaves for Stored to delete once the
// project's turn is released: drop, for why, and orphans, stored tokens
// that were recorded but that no item holds.
type storedOut struct {
	drop, orphans []store.CFToken
	why           string
}

// storedStands reports whether a, the approval a mint started from, is
// still the project's approval.
func storedStands(s *store.CFState, a store.CFScopeApproval) (int, bool) {
	j := slices.IndexFunc(s.Scopes, func(x store.CFScopeApproval) bool { return x.Project == a.Project })
	return j, j >= 0 && s.Scopes[j].Mode == "stored" && s.Scopes[j].Digest == a.Digest && s.Scopes[j].Minter == a.Minter &&
		s.Scopes[j].Vault == a.Vault && s.Scopes[j].ApprovedAt.Equal(a.ApprovedAt)
}

// storedRecordFailure names a failed record write.
func storedRecordFailure(err error) (why string, me *Error) {
	if errors.Is(err, errStoredMoved) {
		why = "the stored approval changed during the mint"
		return why, &Error{"scope_changed", why}
	}
	why = "the token record could not be written"
	return why, &Error{"mint_failed", why}
}

// unrecord marks rec, a token this mint recorded and no longer keeps, for
// deletion, and returns it for the caller to retire. The minter is held
// under the token's own reason, so a delete that fails is retried by the
// pass.
func (m *Manager) unrecord(rec store.CFToken) []store.CFToken {
	m.mu.Lock()
	m.addHold(rec.Minter, TokenReason(rec.ID))
	m.mu.Unlock()
	_ = m.markDeleting(rec)
	rec.Deleting = true
	return []store.CFToken{rec}
}

func (m *Manager) storedHeld(ctx context.Context, job StoredJob) (out storedOut, _ error) {
	st := m.d.Store.CF()
	i := slices.IndexFunc(st.Scopes, func(a store.CFScopeApproval) bool { return a.Project == job.Project })
	if i < 0 {
		return out, nil
	}
	a := st.Scopes[i]
	if a.Mode != "stored" || !a.ApprovedAt.Equal(job.ApprovedAt) || a.Vault != job.Vault || a.Minter != job.Minter {
		// Replaced or revoked since the job started: the approval that
		// replaced it has a job of its own, with its own vault's token.
		return out, nil
	}
	now := m.d.Now()
	expires := a.ApprovedAt.Add(a.Lifetime).UTC().Truncate(time.Second)
	if job.replaces != "" {
		// A refresh, while the token it replaces is still the item's and
		// still due; the replacement lives a whole lifetime from now.
		if t, ok := itemToken(st.Tokens, a); !ok || t.ID != job.replaces || !refreshDue(a, t, now) {
			return out, nil
		}
		expires = now.Add(a.Lifetime).UTC().Truncate(time.Second)
	}
	summary := ScopeSummary(a, st.Minters[a.Minter])
	event := audit.Event{Type: "cf-mint", Project: a.Project,
		CF: &audit.CF{Minter: a.Minter, Scope: summary, Mode: "stored", Expires: expires, Vault: a.Vault, Item: a.StoredItem}}
	fail := func(me *Error) (storedOut, error) {
		event.Result, event.Word, event.Detail = "failed", me.Word, me.Detail
		m.d.Log(event)
		m.setStoredError(a, me)
		if job.replaces == "" {
			m.rewriteLater(a)
		}
		return out, me
	}
	cfg := m.d.Config()
	var mc config.CFMinter
	if cfg != nil {
		mc = cfg.Minters[a.Minter]
	}
	if mc.Name == "" {
		return fail(&Error{"mint_failed", "no Cloudflare minter is configured under " + a.Minter})
	}
	if m.d.Vault == nil || a.Vault == "" {
		return fail(&Error{"mint_failed", "no project vault is set for the stored token"})
	}
	var policies []cfapi.Policy
	if err := json.Unmarshal(a.Policies, &policies); err != nil || len(policies) == 0 {
		return fail(&Error{"mint_failed", "the approved scope's policies could not be read"})
	}
	if a.Lifetime <= 0 || !now.Before(expires) {
		return fail(&Error{"expired", "the stored-mode approval's lifetime has passed; approve it again"})
	}
	if gerr := m.mintAllowed(cfg, a.Minter, a.AccountID, policies); gerr != nil {
		return fail(gerr)
	}
	tok := m.token(a.Minter)
	if tok == nil {
		return fail(&Error{"locked", "the Cloudflare minter " + a.Minter + " is not loaded"})
	}
	defer zero(tok)
	am := apiMinter(mc, tok)
	// The IP filter is recorded with the token. A later change to the
	// minter's minted_ip does not touch a stored token (it is not served by
	// opgate); the page flags the mismatch and a refresh mints with the
	// filter then configured.
	cidrs, ip, ferr := m.mintFilter(ctx, mc, a.Origin)
	if ferr != nil {
		return fail(ferr)
	}
	name := StoredName(cfg.HostLabel, a.Project, a.Origin, now)
	// Shared with every other mint, from the create to the record write;
	// cleanup's listing waits for this token to be recorded or discarded.
	m.gate.RLock()
	created, err := m.d.API.Create(ctx, am, cfapi.TokenSpec{Name: name, Policies: policies, IPIn: cidrs, ExpiresOn: expires})
	if err != nil {
		m.gate.RUnlock()
		return fail(m.mintError(err, tok, policies))
	}
	event.CF.TokenID = created.ID
	rec := store.CFToken{ID: created.ID, Minter: a.Minter, MinterKind: string(am.Kind), Account: am.AccountID, Name: name, Project: a.Project, Origin: a.Origin,
		Mode: "stored", Expires: expires, IP: ip, Filter: cidrs}
	// Recorded before the item holds it, beside the token it replaces, which
	// stays live until the item holds this one. With no item recorded yet,
	// no item holds any live stored token of the project (one left by a
	// mint that stopped before its item was recorded): those go.
	err = m.d.Store.UpdateCF(func(s *store.CFState) error {
		out.orphans = nil
		j, ok := storedStands(s, a)
		if !ok {
			return errStoredMoved
		}
		if s.Scopes[j].StoredItem == "" {
			for k := range s.Tokens {
				if t := &s.Tokens[k]; t.Mode == "stored" && t.Project == a.Project && !t.Deleting {
					t.Deleting = true
					out.orphans = append(out.orphans, *t)
				}
			}
		}
		s.Tokens = append(s.Tokens, rec)
		return nil
	})
	m.gate.RUnlock()
	if err != nil {
		out.orphans = nil
		why, me := storedRecordFailure(err)
		m.discard(ctx, am, rec, summary, why)
		return fail(me)
	}

	item := StoredItem{Title: "Cloudflare token: " + storedBase(a.Project, a.Origin), Credential: created.Value,
		Notes: "project: " + a.Project + "\nminter: " + a.Minter, Tags: slices.Clone(cfg.StoredTags)}
	w := m.d.Vault(job.SAToken)
	itemID, made, werr := a.StoredItem, false, error(nil)
	if itemID != "" {
		werr = w.Update(ctx, a.Vault, itemID, item)
	}
	if itemID == "" || errors.Is(werr, ErrItemNotFound) {
		itemID, werr = w.Create(ctx, a.Vault, item)
		made = true
	}
	item.Credential = ""
	if werr != nil {
		_, ferr := fail(&Error{"mint_failed", "the 1Password item could not be written (" + writeClass(werr) + ")"})
		if !made && !writeSettled(werr) {
			// The recorded item may hold this token now: keep it, and the
			// one it replaces. The next refresh writes the item again and
			// retires both.
			m.markRewrite(a, rec.ID)
			return out, ferr
		}
		// The recorded item keeps the token it held, which is still live.
		out.drop, out.why = m.unrecord(rec), "the 1Password item write failed"
		return out, ferr
	}
	event.CF.Item = itemID

	var retired []store.CFToken
	err = m.d.Store.UpdateCF(func(s *store.CFState) error {
		retired = nil
		j, ok := storedStands(s, a)
		if !ok || !slices.ContainsFunc(s.Tokens, func(t store.CFToken) bool { return t.ID == rec.ID && !t.Deleting }) {
			return errStoredMoved
		}
		s.Scopes[j].StoredItem, s.Scopes[j].StoredToken, s.Scopes[j].StoredError, s.Scopes[j].StoredRewrite = itemID, rec.ID, "", false
		for k := range s.Tokens {
			if t := &s.Tokens[k]; t.Mode == "stored" && t.Project == a.Project && !t.Deleting && t.ID != rec.ID {
				t.Deleting = true
				retired = append(retired, *t)
			}
		}
		return nil
	})
	if err != nil {
		why, me := storedRecordFailure(err)
		_, ferr := fail(me)
		if !made {
			// The recorded item holds this token now: it stays, whatever
			// moved. A revoke or a new scope marked it with the rest; an
			// approval that kept the item writes it again and retires it.
			// If the approval still stands, the next refresh rewrites it.
			m.markRewrite(a, rec.ID)
			return out, ferr
		}
		// An item this mint created; nothing else knows its ID.
		m.deleteItem(context.WithoutCancel(ctx), w, store.CFItemLeft{Project: a.Project, Minter: a.Minter, Vault: a.Vault, Item: itemID})
		out.drop, out.why = m.unrecord(rec), why
		return out, ferr
	}
	event.Result = "ok"
	if job.replaces != "" {
		event.Detail = "refresh: replaces " + job.replaces
	}
	m.d.Log(event)
	out.drop, out.why = retired, "replaced by a new stored token"
	return out, nil
}

// itemToken is the live stored token a's item holds, as recorded in
// StoredToken. An approval recorded before StoredToken existed falls back
// to the project's live stored token from a's minter that expires first,
// so the oldest is refreshed and its successor's step 3 retires the rest.
func itemToken(toks []store.CFToken, a store.CFScopeApproval) (store.CFToken, bool) {
	if a.StoredToken != "" {
		i := slices.IndexFunc(toks, func(t store.CFToken) bool { return t.ID == a.StoredToken && !t.Deleting })
		if i < 0 {
			return store.CFToken{}, false
		}
		return toks[i], true
	}
	var out store.CFToken
	ok := false
	for _, t := range toks {
		if t.Mode == "stored" && t.Project == a.Project && t.Minter == a.Minter && !t.Deleting && (!ok || t.Expires.Before(out.Expires)) {
			out, ok = t, true
		}
	}
	return out, ok
}

// refreshDue reports whether less than a fifth of t's lifetime is left, or
// the item must be written again after an unclear write.
func refreshDue(a store.CFScopeApproval, t store.CFToken, now time.Time) bool {
	return a.Lifetime > 0 && (a.StoredRewrite || t.Expires.Sub(now)*5 < a.Lifetime)
}

// markRewrite records, while a still stands, that its item may hold token
// id after an unclear write: id becomes the token a refresh replaces, and
// the next refresh runs whatever its expiry.
func (m *Manager) markRewrite(a store.CFScopeApproval, id string) {
	_ = m.d.Store.UpdateCF(func(s *store.CFState) error {
		j, ok := storedStands(s, a)
		if !ok || !slices.ContainsFunc(s.Tokens, func(t store.CFToken) bool { return t.ID == id && !t.Deleting }) {
			return nil
		}
		s.Scopes[j].StoredToken, s.Scopes[j].StoredRewrite = id, true
		return nil
	})
}

// rewriteLater marks a's item for a rewrite after an approval's own mint
// failed while the item still holds a live token, such as the token a
// lifetime-only re-approval kept: the next armed pass then refreshes it,
// whatever its expiry, instead of waiting for a fifth of its lifetime. An
// item with no live token is retried by the pass without it.
func (m *Manager) rewriteLater(a store.CFScopeApproval) {
	_ = m.d.Store.UpdateCF(func(s *store.CFState) error {
		j, ok := storedStands(s, a)
		if !ok || s.Scopes[j].StoredItem == "" || s.Scopes[j].StoredRewrite {
			return nil
		}
		if _, live := itemToken(s.Tokens, s.Scopes[j]); live {
			s.Scopes[j].StoredRewrite = true
		}
		return nil
	})
}

// storedBase is the project's name in an item title: the last element of
// its path, after "<remote>:" for a remote project.
func storedBase(project, origin string) string {
	p := project
	if origin != "" {
		p = strings.TrimPrefix(p, "remote:"+origin+":")
		return origin + ":" + path.Base(p)
	}
	return path.Base(p)
}

// setStoredError records why a stored mint failed on the approval it was
// for, while that approval stands.
func (m *Manager) setStoredError(a store.CFScopeApproval, me *Error) {
	_ = m.d.Store.UpdateCF(func(s *store.CFState) error {
		if i := slices.IndexFunc(s.Scopes, func(x store.CFScopeApproval) bool { return x.Project == a.Project }); i >= 0 &&
			s.Scopes[i].ApprovedAt.Equal(a.ApprovedAt) {
			s.Scopes[i].StoredError = me.Word + ": " + me.Detail
		}
		return nil
	})
}

// StoredFilterMatches reports whether t, a stored token, carries the filter
// its minter's minted_ip names for it now. An egress-filtered token matches
// while the minter still asks for egress: a stored token is not served by
// opgate, so this host's address is not probed for it.
func StoredFilterMatches(mc config.CFMinter, t store.CFToken) bool {
	if egressFilter(mc, t.Origin) {
		return t.IP != ""
	}
	return t.IP == "" && slices.Equal(t.Filter, mc.MintedIP)
}

// errStoredDaily is Daily's answer for a stored-mode approval.
var errStoredDaily = &Error{"unsupported", "stored mode: list the token's ref in secrets and use opgate run"}

// StoredItemJob deletes the item of a stored token opgate no longer keeps:
// its approval was revoked, left stored mode, or moved to another vault.
// Like StoredJob, the caller reads the item's vault's project
// service-account token while the seal is open; DeleteStoredItem zeroes it.
// Item is the ID opgate recorded, never one a caller named. Revoked is set
// for a revoke, which the item's delete completes.
type StoredItemJob struct {
	Project, Minter, Vault, Item string
	Revoked                      bool
	SAToken                      []byte
}

func (j StoredItemJob) left() store.CFItemLeft {
	return store.CFItemLeft{Project: j.Project, Minter: j.Minter, Vault: j.Vault, Item: j.Item, Revoked: j.Revoked}
}

// DeleteStoredItem deletes job's item once the project's replaced or
// revoked stored tokens are deleted: the token goes before its item, so an
// item never outlasts its record while its token lives. An item that must
// wait, or whose delete fails, is recorded in ItemsLeft, and a pass with
// the seal open retries it.
func (m *Manager) DeleteStoredItem(ctx context.Context, job StoredItemJob) {
	defer zero(job.SAToken)
	if m.d.Vault == nil {
		m.itemLeft(job.left(), "no 1Password writer")
		return
	}
	if !m.storedTokensGone(ctx, job.Project) {
		m.setItemLeft(job.left(), itemWaits)
		return
	}
	m.deleteItem(ctx, m.d.Vault(job.SAToken), job.left())
}

// ItemLeft records, for the page and the audit log, a stored item that
// could not be deleted, with why as a fixed classification. A pass retries
// it while the seal is open.
func (m *Manager) ItemLeft(job StoredItemJob, why string) {
	m.itemLeft(job.left(), why)
}

// itemWaits is an ItemsLeft entry's Error while its token is not deleted.
const itemWaits = "waiting for the token's delete"

// storedTokensGone deletes the project's stored tokens marked Deleting,
// through a minter in memory, and reports whether none is left.
func (m *Manager) storedTokensGone(ctx context.Context, project string) bool {
	marked := func(toks []store.CFToken) []store.CFToken {
		var out []store.CFToken
		for _, t := range toks {
			if t.Mode == "stored" && t.Project == project && t.Deleting {
				out = append(out, t)
			}
		}
		return out
	}
	if recs := marked(m.d.Store.CF().Tokens); len(recs) > 0 {
		m.retire(ctx, recs, "")
	}
	return len(marked(m.d.Store.CF().Tokens)) == 0
}

// deleteItem deletes l's item and reports whether it is gone. A revoke is
// logged as done once its item is.
func (m *Manager) deleteItem(ctx context.Context, w StoredWriter, l store.CFItemLeft) bool {
	err := w.Delete(ctx, l.Vault, l.Item)
	if err != nil && !errors.Is(err, ErrItemNotFound) {
		m.itemLeft(l, writeClass(err))
		return false
	}
	m.d.Log(audit.Event{Type: "cf-delete", Result: "ok", Project: l.Project, Detail: "the stored token's 1Password item",
		CF: &audit.CF{Minter: l.Minter, Mode: "stored", Vault: l.Vault, Item: l.Item}})
	_ = m.d.Store.UpdateCF(func(s *store.CFState) error {
		s.ItemsLeft = slices.DeleteFunc(s.ItemsLeft, func(x store.CFItemLeft) bool { return x.Vault == l.Vault && x.Item == l.Item })
		return nil
	})
	if l.Revoked {
		m.d.Log(audit.Event{Type: "cf-scope-revoke", Result: "ok", Word: "done", Project: l.Project, Detail: "the stored token and its 1Password item are deleted",
			CF: &audit.CF{Minter: l.Minter, Mode: "stored", Vault: l.Vault, Item: l.Item}})
	}
	return true
}

func (m *Manager) itemLeft(l store.CFItemLeft, why string) {
	m.d.Log(audit.Event{Type: "cf-delete", Result: "failed", Project: l.Project,
		Detail: "the stored token's 1Password item could not be deleted (" + why + ")",
		CF:     &audit.CF{Minter: l.Minter, Mode: "stored", Vault: l.Vault, Item: l.Item}})
	m.setItemLeft(l, why)
}

// setItemLeft records l in ItemsLeft with why, replacing an earlier entry
// for the same item.
func (m *Manager) setItemLeft(l store.CFItemLeft, why string) {
	l.Error, l.At = why, m.d.Now().UTC()
	_ = m.d.Store.UpdateCF(func(s *store.CFState) error {
		s.ItemsLeft = slices.DeleteFunc(s.ItemsLeft, func(x store.CFItemLeft) bool { return x.Vault == l.Vault && x.Item == l.Item })
		s.ItemsLeft = append(s.ItemsLeft, l)
		return nil
	})
}

// storedPass is the stored-mode part of a reconcile pass. It retries the
// items in ItemsLeft whose tokens are deleted, and, while the daily arm is
// on, refreshes each item's token (StoredToken) once less than a fifth of
// its lifetime is left. Both need the seal open: the vault's project service-account token
// is read through Deps.ProjectToken for each write and zeroed after it, and
// a refresh loads its minter. With the seal closed it does nothing. It runs
// without the pass lock, which a refresh's retire takes.
func (m *Manager) storedPass(ctx context.Context) {
	if m.d.ProjectToken == nil || m.d.Vault == nil {
		return
	}
	m.storedMu.Lock()
	defer m.storedMu.Unlock()
	m.retryItems(ctx)
	m.refreshStored(ctx)
}

// retryItems deletes each item left in ItemsLeft once no stored token of
// its project awaits deletion. A failed delete is tried again after
// SweepEvery. Needs storedMu.
func (m *Manager) retryItems(ctx context.Context) {
	now := m.d.Now()
	st := m.d.Store.CF()
	for _, l := range st.ItemsLeft {
		key := l.Vault + "/" + l.Item
		if now.Before(m.itemRetry[key]) || slices.ContainsFunc(st.Tokens, func(t store.CFToken) bool {
			return t.Mode == "stored" && t.Project == l.Project && t.Deleting
		}) {
			continue
		}
		sa, err := m.d.ProjectToken(l.Vault)
		if err != nil {
			if !errors.Is(err, seal.ErrLocked) {
				m.itemRetry[key] = now.Add(SweepEvery)
				if why := projectTokenClass(err); l.Error != why {
					// Audited once: the entry keeps the class until it changes.
					m.itemLeft(l, why)
				}
			}
			continue
		}
		ok := m.deleteItem(ctx, m.d.Vault(sa), l)
		zero(sa)
		if ok {
			delete(m.itemRetry, key)
		} else {
			m.itemRetry[key] = now.Add(SweepEvery)
		}
	}
}

// refreshStored refreshes each stored token that is due, while the arm is
// on, and mints again for an approval whose item holds no live token of
// its own: its first mint failed or stopped (a restart mid-mint), or the
// token it kept was retired by a re-approval with a shorter lifetime. A
// mint that fails is tried again after SweepEvery, so a failing write does
// not mint a token on every wake; one refused as expired is not tried
// again. An approval is left alone until its own mint, started at
// approval, has finished or timed out. Needs storedMu.
func (m *Manager) refreshStored(ctx context.Context) {
	if m.d.Arm().Until.IsZero() {
		return
	}
	now := m.d.Now()
	st := m.d.Store.CF()
	for _, a := range st.Scopes {
		if a.Mode != "stored" || now.Before(m.refRetry[a.Project]) || now.Before(a.ApprovedAt.Add(storedTimeout)) {
			continue
		}
		t, ok := itemToken(st.Tokens, a)
		replaces, hold := "", "retry "+a.Project
		switch {
		case a.StoredItem != "" && ok:
			if !refreshDue(a, t, now) {
				continue
			}
			replaces, hold = t.ID, "refresh "+t.ID
		case strings.HasPrefix(a.StoredError, "expired: "):
			continue
		}
		failed := func(me *Error) {
			m.refRetry[a.Project] = now.Add(SweepEvery)
			m.d.Log(audit.Event{Type: "cf-mint", Result: "failed", Word: me.Word, Project: a.Project, Detail: me.Detail,
				CF: &audit.CF{Minter: a.Minter, Scope: ScopeSummary(a, st.Minters[a.Minter]), Mode: "stored", Vault: a.Vault, Item: a.StoredItem}})
			m.setStoredError(a, me)
		}
		sa, err := m.d.ProjectToken(a.Vault)
		if err != nil {
			if !errors.Is(err, seal.ErrLocked) {
				failed(&Error{"mint_failed", projectTokenClass(err)})
			}
			continue
		}
		if err := m.Load(a.Minter, hold); err != nil {
			zero(sa)
			var me *Error
			if errors.As(err, &me) && me.Word != "locked" {
				failed(me)
			}
			continue
		}
		// Each refresh has its own time, so a slow one early in a pass
		// cannot cut a later one off mid-write.
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storedTimeout)
		err = m.Stored(rctx, StoredJob{Project: a.Project, Minter: a.Minter, Hold: hold, Vault: a.Vault, ApprovedAt: a.ApprovedAt,
			SAToken: sa, replaces: replaces})
		cancel()
		if err != nil {
			m.refRetry[a.Project] = now.Add(SweepEvery)
		} else {
			delete(m.refRetry, a.Project)
		}
	}
}
