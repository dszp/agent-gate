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
		target := r.ref
		target.Vault = id
		if b.isMissing(key.Account, target.String()) {
			b.mu.Unlock()
			return refFailure(opcli.ErrNotFound)
		}
		token, err := b.seal.Get(r.tokenName)
		b.mu.Unlock()
		if idOnly && errors.Is(err, seal.ErrLocked) {
			continue
		}
		if err != nil {
			return failure("locked", "token unavailable")
		}
		r.target, err = b.runner(cfg).Resolve(ctx, token, target)
		clear(token)
		if err != nil {
			if absentErr(err) {
				b.mu.Lock()
				b.rememberMissing(key.Account, target.String())
				b.mu.Unlock()
			}
			return refFailure(err)
		}
		r.verified = true
	}
	return rpc.Resp{}
}

// missingTTL bounds how long a ref 1Password reported absent is answered
// from memory. It keeps repeated requests for a nonexistent ID from
// spending the service account's request quota.
const (
	missingTTL = 10 * time.Minute
	missingMax = 4096
)

// rememberMissing, forgetMissing and isMissing need b.mu.
func (b *broker) rememberMissing(account, ref string) {
	now := time.Now()
	if len(b.missing) >= missingMax {
		for k, until := range b.missing {
			if !now.Before(until) {
				delete(b.missing, k)
			}
		}
		if len(b.missing) >= missingMax {
			return
		}
	}
	b.missing[refIdentity(account, ref)] = now.Add(missingTTL)
}

func (b *broker) forgetMissing(account, ref string) { delete(b.missing, refIdentity(account, ref)) }

func (b *broker) isMissing(account, ref string) bool {
	until, ok := b.missing[refIdentity(account, ref)]
	if ok && !time.Now().Before(until) {
		delete(b.missing, refIdentity(account, ref))
		return false
	}
	return ok
}

func absentErr(err error) bool {
	return errors.Is(err, opcli.ErrNotFound) || errors.Is(err, opcli.ErrAmbiguous)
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
	if ok && b.ctx.Err() == nil && !b.isMissing(target.Account, target.Ref) {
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
		if absentErr(err) {
			b.mu.Lock()
			b.rememberMissing(target.Account, target.Ref)
			b.mu.Unlock()
		}
		return ""
	}
	if field != "" {
		item += " / " + field
	}
	return item
}
