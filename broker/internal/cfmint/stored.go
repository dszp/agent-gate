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
	"github.com/dszp/agent-gate/broker/internal/store"
)

// A stored-mode token is minted once per approval, with the lifetime the
// owner chose, and written into a 1Password item in a project vault. From
// there the project's secrets list serves it like any other ref. opgate
// never holds its value: the value goes from Cloudflare's create response
// into the item write and nowhere else. Lock, arm epochs and cleanup leave
// the token alone; the owner chose that trade per project.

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
// could miss a truncated copy of it.
type WriteFailure struct{ Class string }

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
// it into the approval's item, creating the item the first time. The record
// of the token and the item ID are written together, once the item holds
// the value. A token replaced by this one is deleted afterwards. A failure
// is recorded on the approval as StoredError.
func (m *Manager) Stored(ctx context.Context, job StoredJob) error {
	defer zero(job.SAToken)
	defer m.Release(job.Minter, job.Hold)
	turn := m.projectTurn(job.Project)
	select {
	case turn <- struct{}{}:
	case <-ctx.Done():
		return &Error{"unavailable", "the stored-mode mint was cancelled"}
	}
	retired, err := m.storedHeld(ctx, job)
	<-turn
	// Deleted with the minter still held by job.Hold.
	m.retire(ctx, retired, "replaced by a new stored token")
	return err
}

func (m *Manager) storedHeld(ctx context.Context, job StoredJob) ([]store.CFToken, error) {
	st := m.d.Store.CF()
	i := slices.IndexFunc(st.Scopes, func(a store.CFScopeApproval) bool { return a.Project == job.Project })
	if i < 0 {
		return nil, nil
	}
	a := st.Scopes[i]
	if a.Mode != "stored" || !a.ApprovedAt.Equal(job.ApprovedAt) || a.Vault != job.Vault || a.Minter != job.Minter {
		// Replaced or revoked since the job started: the approval that
		// replaced it has a job of its own, with its own vault's token.
		return nil, nil
	}
	fail := func(me *Error) ([]store.CFToken, error) {
		m.setStoredError(a, me)
		return nil, me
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
	expires := a.ApprovedAt.Add(a.Lifetime).UTC().Truncate(time.Second)
	if a.Lifetime <= 0 || !m.d.Now().Before(expires) {
		return fail(&Error{"expired", "the stored-mode approval's lifetime has passed; approve it again"})
	}
	tok := m.token(a.Minter)
	if tok == nil {
		return fail(&Error{"locked", "the Cloudflare minter " + a.Minter + " is not loaded"})
	}
	defer zero(tok)
	am := apiMinter(mc, tok)
	// Shared with every other mint, from the create to the record write;
	// cleanup's listing waits for this token to be recorded or discarded.
	m.gate.RLock()
	defer m.gate.RUnlock()

	name := StoredName(cfg.HostLabel, a.Project, a.Origin, m.d.Now())
	summary := ScopeSummary(a, st.Minters[a.Minter])
	event := audit.Event{Type: "cf-mint", Project: a.Project,
		CF: &audit.CF{Minter: a.Minter, Scope: summary, Mode: "stored", Expires: expires, Vault: a.Vault, Item: a.StoredItem}}
	logFail := func(me *Error) ([]store.CFToken, error) {
		event.Result, event.Word, event.Detail = "failed", me.Word, me.Detail
		m.d.Log(event)
		return fail(me)
	}
	// The IP filter is recorded with the token. A later change to the
	// minter's minted_ip does not touch a stored token (it is not served by
	// opgate); the page flags the mismatch and a refresh mints with the
	// filter then configured.
	cidrs, ip, ferr := m.mintFilter(ctx, mc, a.Origin)
	if ferr != nil {
		return logFail(ferr)
	}
	created, err := m.d.API.Create(ctx, am, cfapi.TokenSpec{Name: name, Policies: policies, IPIn: cidrs, ExpiresOn: expires})
	if err != nil {
		return logFail(m.mintError(err, tok, policies))
	}
	event.CF.TokenID = created.ID
	rec := store.CFToken{ID: created.ID, Minter: a.Minter, Name: name, Project: a.Project, Origin: a.Origin,
		Mode: "stored", Expires: expires, IP: ip, Filter: cidrs}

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
		detail := "the 1Password item could not be written (" + writeClass(werr) + ")"
		m.discard(ctx, am, rec, summary, "the 1Password item write failed")
		return logFail(&Error{"mint_failed", detail})
	}
	event.CF.Item = itemID

	var retired []store.CFToken
	err = m.d.Store.UpdateCF(func(s *store.CFState) error {
		retired = nil
		j := slices.IndexFunc(s.Scopes, func(x store.CFScopeApproval) bool { return x.Project == a.Project })
		if j < 0 || s.Scopes[j].Mode != "stored" || s.Scopes[j].Digest != a.Digest || s.Scopes[j].Minter != a.Minter ||
			s.Scopes[j].Vault != a.Vault || !s.Scopes[j].ApprovedAt.Equal(a.ApprovedAt) {
			return errStoredMoved
		}
		s.Scopes[j].StoredItem, s.Scopes[j].StoredError = itemID, ""
		for k := range s.Tokens {
			if t := &s.Tokens[k]; t.Mode == "stored" && t.Project == a.Project && !t.Deleting {
				t.Deleting = true
				retired = append(retired, *t)
			}
		}
		s.Tokens = append(s.Tokens, rec)
		return nil
	})
	if err != nil {
		why := "the token record could not be written"
		me := &Error{"mint_failed", why}
		if errors.Is(err, errStoredMoved) {
			why = "the stored approval changed during the mint"
			me = &Error{"scope_changed", why}
		}
		m.discard(ctx, am, rec, summary, why)
		if made {
			// An item this mint created holds a token that no longer
			// exists; nothing else knows its ID.
			m.deleteItem(context.WithoutCancel(ctx), w, a.Project, a.Minter, a.Vault, itemID)
		}
		return logFail(me)
	}
	event.Result = "ok"
	m.d.Log(event)
	return retired, nil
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
// Item is the ID opgate recorded, never one a caller named.
type StoredItemJob struct {
	Project, Minter, Vault, Item string
	SAToken                      []byte
}

// DeleteStoredItem deletes job's item. A failure is audited and recorded
// in ItemsLeft for the page.
func (m *Manager) DeleteStoredItem(ctx context.Context, job StoredItemJob) {
	defer zero(job.SAToken)
	if m.d.Vault == nil {
		m.itemLeft(job.Project, job.Minter, job.Vault, job.Item, "no 1Password writer")
		return
	}
	m.deleteItem(ctx, m.d.Vault(job.SAToken), job.Project, job.Minter, job.Vault, job.Item)
}

// ItemLeft records, for the page and the audit log, a stored item that
// could not be deleted, with why as a fixed classification.
func (m *Manager) ItemLeft(project, minter, vault, item, why string) {
	m.itemLeft(project, minter, vault, item, why)
}

func (m *Manager) deleteItem(ctx context.Context, w StoredWriter, project, minter, vault, item string) {
	err := w.Delete(ctx, vault, item)
	if err != nil && !errors.Is(err, ErrItemNotFound) {
		m.itemLeft(project, minter, vault, item, writeClass(err))
		return
	}
	m.d.Log(audit.Event{Type: "cf-delete", Result: "ok", Project: project, Detail: "the stored token's 1Password item",
		CF: &audit.CF{Minter: minter, Mode: "stored", Vault: vault, Item: item}})
	_ = m.d.Store.UpdateCF(func(s *store.CFState) error {
		s.ItemsLeft = slices.DeleteFunc(s.ItemsLeft, func(l store.CFItemLeft) bool { return l.Vault == vault && l.Item == item })
		return nil
	})
}

func (m *Manager) itemLeft(project, minter, vault, item, why string) {
	m.d.Log(audit.Event{Type: "cf-delete", Result: "failed", Project: project,
		Detail: "the stored token's 1Password item could not be deleted (" + why + ")",
		CF:     &audit.CF{Minter: minter, Mode: "stored", Vault: vault, Item: item}})
	_ = m.d.Store.UpdateCF(func(s *store.CFState) error {
		s.ItemsLeft = slices.DeleteFunc(s.ItemsLeft, func(l store.CFItemLeft) bool { return l.Vault == vault && l.Item == item })
		s.ItemsLeft = append(s.ItemsLeft, store.CFItemLeft{Project: project, Vault: vault, Item: item, Error: why, At: m.d.Now().UTC()})
		return nil
	})
}
