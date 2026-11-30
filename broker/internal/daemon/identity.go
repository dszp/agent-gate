package daemon

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/manifest"
	"github.com/dszp/agent-gate/broker/internal/opcli"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/seal"
	"github.com/dszp/agent-gate/broker/internal/store"
)

func refIdentity(account, ref string) string { return account + "\x00" + ref }

type accountApprovals struct {
	*store.Store
	account string
}

func (s accountApprovals) IsApproved(project, ref string) bool {
	return s.IsApprovedAccount(project, ref, s.account)
}

type accountDenies struct {
	*store.Store
	account string
	ref     manifest.Ref
}

func (s accountDenies) DeniedUntil(project, _ string) time.Time {
	return maxTime(s.Store.DeniedUntil(project, refIdentity(s.account, s.ref.String())),
		s.Store.DeniedUntil(project, s.ref.Vault+"/"+s.ref.Item))
}

func (b *broker) resolveRefs(ctx context.Context, req rpc.Req, project *manifest.Project, refs []refRequest) rpc.Resp {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for i := range refs {
		r := &refs[i]
		b.mu.Lock()
		cfg := b.cfg
		idOnly := r.ref.IsIDOnly()
		if !idOnly && !b.seal.Unlocked() {
			b.mu.Unlock()
			return failure("locked", "unlock to verify the reference")
		}
		if project != nil {
			if cfg.RequireIDRefs && !idOnly {
				b.mu.Unlock()
				return failure("name_ref", "use IDs, not names")
			}
			covered := false
			for _, declared := range project.Refs {
				covered = covered || declared.Covers(r.ref)
			}
			if !covered {
				b.mu.Unlock()
				return failure("not_approved", "reference is not in the project manifest")
			}
			if req.Op != "check" && !idOnly && (strings.TrimSpace(req.Reason) == "" || utf8.RuneCountInString(req.Reason) > cfg.ReasonMax) {
				b.mu.Unlock()
				return failure("no_reason", "a reason within the configured limit is required")
			}
		} else if !req.Once && !b.grants.OpenFor("shared") && !b.grants.OpenFor("project") {
			b.mu.Unlock()
			return failure("locked", "not unlocked")
		}
		v := accountVaults{vaults{b.names}, req.Account, b.writeRoutes}
		id := r.ref.Vault
		key, ok := v.ByID(id)
		var err error
		if !ok && !manifest.IsID(id) {
			id, key, err = v.ByName(id, req.Account)
			ok = err == nil
		}
		if !ok {
			b.mu.Unlock()
			if errors.Is(err, opcli.ErrAmbiguous) {
				return refFailure(err)
			}
			return refFailure(opcli.ErrNotFound)
		}
		if !idOnly {
			if b.names.SensitiveVaults[id] || key.Set == "sensitive" {
				b.mu.Unlock()
				return failure("name_ref", "use IDs, not names")
			}
			if (project != nil && !b.grants.Armed()) || (project == nil && !b.grants.OpenFor(key.Set)) {
				b.mu.Unlock()
				return failure("locked", "unlock to verify the reference")
			}
		}
		r.route = key
		r.tokenName = tokenName(cfg, key)
		r.account = key.Account
		if idOnly {
			r.target = r.ref
			d := b.decide(req, project, *r, false)
			if !d.Allow && !d.Pend {
				b.mu.Unlock()
				return failure(d.Word, d.Detail)
			}
		}
		token, err := b.seal.Get(r.tokenName)
		b.mu.Unlock()
		if idOnly && errors.Is(err, seal.ErrLocked) {
			continue
		}
		if err != nil {
			return failure("locked", "token unavailable")
		}
		target := r.ref
		target.Vault = id
		r.target, err = b.runner(cfg).Resolve(ctx, token, target)
		clear(token)
		if err != nil {
			return refFailure(err)
		}
		r.verified = true
	}
	return rpc.Resp{}
}

// verifyPendingRef checks the exact account and ref that the owner signed.
// The caller holds b.mu so routing cannot change before the approval commits.
func (b *broker) verifyPendingRef(ctx context.Context, row store.Pending) bool {
	ref, err := manifest.ParseRef(row.Ref)
	if err != nil || !ref.IsIDOnly() || row.Account == "" || ctx.Err() != nil {
		return false
	}
	v := accountVaults{vaults{b.names}, row.Account, b.writeRoutes}
	key, ok := v.ByID(ref.Vault)
	if !ok || (b.names.SensitiveVaults[ref.Vault] && key.Set != "sensitive") {
		return false
	}
	token, err := b.seal.Get(tokenName(b.cfg, key))
	if err != nil {
		return false
	}
	defer clear(token)
	resolved, err := b.runner(b.cfg).Resolve(ctx, token, ref)
	return err == nil && resolved == ref
}

func opFailureWord(err error) string {
	switch {
	case errors.Is(err, opcli.ErrNotFound):
		return "not_found"
	case errors.Is(err, opcli.ErrAmbiguous):
		return "ambiguous"
	default:
		return "unavailable"
	}
}

func opFailure(err error) rpc.Resp {
	return failure(opFailureWord(err), err.Error())
}

func refFailure(err error) rpc.Resp {
	return failure(opFailureWord(err), "could not verify the 1Password reference")
}

// A queued refresh represents the current persistent backlog. Coalesce wakes
// while one worker drains it, keeping each account/ref once per sweep.
func (b *broker) scheduleDisplay(refresh bool) {
	b.displayRefresh = b.displayRefresh || refresh
	select {
	case b.displayWake <- struct{}{}:
	default:
	}
}

func (b *broker) displayWorker() {
	defer close(b.displayDone)
	for {
		select {
		case <-b.ctx.Done():
			return
		case <-b.displayWake:
			b.mu.Lock()
			refresh := b.displayRefresh
			b.displayRefresh = false
			b.mu.Unlock()
			targets := b.store.DisplayTargets()
			labels := make(map[string]string, len(targets))
			cached := b.store.DisplayNames()
			for key, target := range targets {
				if b.ctx.Err() != nil {
					return
				}
				if !refresh && cached[key] != "" {
					continue
				}
				if label := b.lookupDisplay(target); label != "" {
					labels[key] = label
				}
			}
			if b.ctx.Err() != nil {
				return
			}
			if err := b.store.RefreshDisplays(targets, labels); err != nil && b.ctx.Err() == nil {
				b.mu.Lock()
				b.log(audit.Event{Type: "display-refresh", Result: "failed"})
				b.mu.Unlock()
			}
		}
	}
}

func (b *broker) lookupDisplay(target store.Approval) string {
	ref, err := manifest.ParseRef(target.Ref)
	if err != nil || !ref.IsIDOnly() {
		return ""
	}
	b.mu.Lock()
	v := accountVaults{vaults{b.names}, target.Account, b.writeRoutes}
	key, ok := v.ByID(ref.Vault)
	cfg := b.cfg
	var token []byte
	if ok && b.ctx.Err() == nil {
		token, _ = b.seal.Get(tokenName(cfg, key))
	}
	b.mu.Unlock()
	if len(token) == 0 {
		return ""
	}
	defer clear(token)
	ctx, cancel := context.WithTimeout(b.ctx, 2*time.Second)
	defer cancel()
	_, item, field, err := b.runner(cfg).Describe(ctx, token, ref)
	if err != nil {
		return ""
	}
	if field != "" {
		item += " / " + field
	}
	return item
}
