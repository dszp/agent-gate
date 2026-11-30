package daemon

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dszp/agent-gate/broker/internal/manifest"
	"github.com/dszp/agent-gate/broker/internal/opcli"
	"github.com/dszp/agent-gate/broker/internal/rpc"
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
		if project != nil {
			if cfg.RequireIDRefs && !r.ref.IsIDOnly() {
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
			if req.Op != "check" && !r.ref.IsIDOnly() && (strings.TrimSpace(req.Reason) == "" || utf8.RuneCountInString(req.Reason) > cfg.ReasonMax) {
				b.mu.Unlock()
				return failure("no_reason", "a reason within the configured limit is required")
			}
		} else if !req.Once && !b.grants.OpenFor("shared") && !b.grants.OpenFor("project") {
			b.mu.Unlock()
			return failure("locked", "not unlocked")
		}
		v := accountVaults{vaults{b.names}, req.Account, b.writeRoutes}
		id, key := r.ref.Vault, opcli.TokenKey{}
		var ok bool
		var err error
		if key, ok = v.ByID(id); !ok && !r.ref.IsIDOnly() {
			id, key, err = v.ByName(id, req.Account)
			ok = err == nil
		}
		if !ok {
			b.mu.Unlock()
			if errors.Is(err, opcli.ErrAmbiguous) {
				return failure("ambiguous", "select an account or use a vault ID")
			}
			return failure("not_found", "vault not found")
		}
		r.target, r.account = r.ref, key.Account
		if r.ref.IsIDOnly() {
			b.mu.Unlock()
			continue
		}
		if b.names.SensitiveVaults[id] || key.Set == "sensitive" {
			b.mu.Unlock()
			return failure("name_ref", "use IDs, not names")
		}
		// Only use a token while its normal tier is unlocked. Never let name
		// resolution turn an open grant in one set into access to another.
		if (project != nil && !b.grants.Armed()) || (project == nil && !b.grants.OpenFor(key.Set)) {
			b.mu.Unlock()
			return failure("locked", "unlock to resolve a named reference")
		}
		token, err := b.seal.Get(tokenName(cfg, key))
		b.mu.Unlock()
		if err != nil {
			return failure("locked", "token unavailable")
		}
		r.target.Vault = id
		target, err := b.runner(cfg).ToIDRef(ctx, token, r.target.String())
		clear(token)
		if err != nil {
			return opFailure(err)
		}
		r.target, err = manifest.ParseRef(target)
		if err != nil || !r.target.IsIDOnly() || r.target.Vault != id {
			return failure("unavailable", "1Password returned an invalid identity")
		}
	}
	return rpc.Resp{}
}

func opFailure(err error) rpc.Resp {
	switch {
	case errors.Is(err, opcli.ErrNotFound):
		return failure("not_found", err.Error())
	case errors.Is(err, opcli.ErrAmbiguous):
		return failure("ambiguous", err.Error())
	default:
		return failure("unavailable", err.Error())
	}
}

// scheduleDisplay starts bounded, best-effort lookups away from approval and
// unlock. The page can show the full canonical identity without a label.
func (b *broker) scheduleDisplay(row store.Pending) {
	ref, err := manifest.ParseRef(row.Ref)
	if err != nil || row.Account == "" {
		return
	}
	cacheKey := refIdentity(row.Account, row.Ref)
	select {
	case b.displaySlots <- struct{}{}:
	default:
		return
	}
	v := accountVaults{vaults{b.names}, row.Account, b.writeRoutes}
	key, ok := v.ByID(ref.Vault)
	if !ok || b.store.HasDisplay(cacheKey) {
		<-b.displaySlots
		return
	}
	token, err := b.seal.Get(tokenName(b.cfg, key))
	if err != nil {
		<-b.displaySlots
		return
	}
	runner := b.runner(b.cfg)
	go func() {
		defer func() { <-b.displaySlots }()
		defer clear(token)
		ctx, cancel := context.WithTimeout(b.ctx, 2*time.Second)
		defer cancel()
		_, item, field, err := runner.Describe(ctx, token, ref)
		if err != nil {
			return
		}
		if field != "" {
			item += " / " + field
		}
		b.store.SetDisplay(cacheKey, item)
	}()
}
