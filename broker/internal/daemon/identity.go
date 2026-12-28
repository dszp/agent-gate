package daemon

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/manifest"
	"github.com/dszp/agent-gate/broker/internal/opcli"
	"github.com/dszp/agent-gate/broker/internal/policy"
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

// accountDenies looks up a ref's cooldown. A project key already names the
// origin; without a project the key is scoped by origin (remoteDenyKey), as
// decide scopes the row's DenyKey, so a deny on one origin does not cool
// down another.
type accountDenies struct {
	*store.Store
	account string
	ref     manifest.Ref
	origin  string
}

func (s accountDenies) DeniedUntil(project, _ string) time.Time {
	key := func(k string) string {
		if project == "" {
			return remoteDenyKey(s.origin, k)
		}
		return k
	}
	return maxTime(s.Store.DeniedUntil(project, key(refIdentity(s.account, s.ref.String()))),
		s.Store.DeniedUntil(project, key(s.ref.Vault+"/"+s.ref.Item)))
}

// lookupConcurrency bounds the op processes one request runs at once.
const lookupConcurrency = 4

// lookupBudget sizes a request's backend budget to its distinct items:
// one per-call timeout per round of lookupConcurrency calls.
func lookupBudget(items int) time.Duration {
	return refLookupTimeout * time.Duration(max(1, (items+lookupConcurrency-1)/lookupConcurrency))
}

// eachBounded runs fn(0..n-1) with at most lookupConcurrency at a time.
func eachBounded(n int, fn func(int)) {
	slots := make(chan struct{}, lookupConcurrency)
	var wg sync.WaitGroup
	for i := range n {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			fn(i)
		})
	}
	wg.Wait()
}

// resolveJob is one op item get covering every ref of a request that names
// the same token, vault and item.
type resolveJob struct {
	cfg     *config.Config
	token   []byte
	account string
	gen     uint64
	idx     []int
	targets []manifest.Ref
	out     []manifest.Ref
	errs    []error
}

// resolveRefs needs the caller's origin ("" for this host): outside a
// project, only that origin's open window lets a name be looked up.
func (b *broker) resolveRefs(ctx context.Context, req rpc.Req, origin string, project *manifest.Project, refs []refRequest) rpc.Resp {
	jobs := map[string]*resolveJob{}
	var order []*resolveJob
	defer func() {
		for _, j := range order {
			clear(j.token)
		}
	}()
	for i := range refs {
		r := &refs[i]
		b.mu.Lock()
		cfg := b.cfg
		idOnly := r.ref.IsIDOnly()
		if !idOnly && !b.seal.Unlocked() {
			b.mu.Unlock()
			return failure("locked", "unlock to verify the reference")
		}
		// A ref the manifest does not list is handled as if outside the
		// project, so open access can still serve it (policy.Decide does
		// the same).
		inProject := project != nil
		if inProject {
			covered := false
			for _, declared := range project.Refs {
				covered = covered || declared.Covers(r.ref)
			}
			if !covered {
				if !b.grants.OpenFor(origin, "shared") && !b.grants.OpenFor(origin, "project") {
					b.mu.Unlock()
					return failure("not_approved", "reference is not in the project manifest")
				}
				inProject = false
			}
		}
		if inProject {
			if cfg.RequireIDRefs && !r.ref.HasIDPath() {
				b.mu.Unlock()
				return failure("name_ref", r.ref.NameRefDetail())
			}
			if req.Op != "check" && !idOnly && (strings.TrimSpace(req.Reason) == "" || utf8.RuneCountInString(req.Reason) > cfg.ReasonMax) {
				b.mu.Unlock()
				return failure("no_reason", "a reason within the configured limit is required")
			}
		} else if !req.Once && !b.grants.OpenFor(origin, "shared") && !b.grants.OpenFor(origin, "project") {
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
			if !r.ref.HasIDPath() && (b.names.SensitiveVaults[id] || key.Set == "sensitive") {
				b.mu.Unlock()
				return failure("name_ref", r.ref.NameRefDetail())
			}
			if !b.mayResolveName(origin, key, id, r.ref.Item, project, inProject) {
				b.mu.Unlock()
				return failure("locked", "unlock to verify the reference")
			}
		}
		r.route = key
		r.tokenName = tokenName(cfg, key)
		r.account = key.Account
		if idOnly {
			r.target = r.ref
			d := b.decide(origin, req, project, *r, false)
			if !d.Allow && !d.Pend {
				b.mu.Unlock()
				return failure(d.Word, d.Detail)
			}
		}
		target := r.ref
		target.Vault = id
		if err := b.missingErr(key.Account, target.String()); err != nil {
			b.mu.Unlock()
			return refFailure(err)
		}
		group := r.tokenName + "\x00" + target.Vault + "\x00" + target.Item
		j := jobs[group]
		if j == nil {
			token, err := b.seal.Get(r.tokenName)
			gen := b.routeGen
			b.mu.Unlock()
			if idOnly && errors.Is(err, seal.ErrLocked) {
				continue
			}
			if err != nil {
				return failure("locked", "token unavailable")
			}
			j = &resolveJob{cfg: cfg, token: token, account: key.Account, gen: gen}
			jobs[group] = j
			order = append(order, j)
		} else {
			b.mu.Unlock()
		}
		j.idx = append(j.idx, i)
		j.targets = append(j.targets, target)
	}
	if len(order) == 0 {
		return rpc.Resp{}
	}
	ctx, cancel := context.WithTimeout(ctx, lookupBudget(len(order)))
	defer cancel()
	eachBounded(len(order), func(n int) {
		j := order[n]
		j.out, j.errs = b.runner(j.cfg).ResolveItem(ctx, j.token, j.targets)
	})
	failed := -1
	var failErr error
	b.mu.Lock()
	for _, j := range order {
		for k, i := range j.idx {
			if err := j.errs[k]; err != nil {
				if absentErr(err) {
					b.rememberMissing(j.account, j.targets[k].String(), j.gen, err)
				}
				if failed < 0 || i < failed {
					failed, failErr = i, err
				}
				continue
			}
			refs[i].target, refs[i].verified = j.out[k], true
		}
	}
	b.mu.Unlock()
	if failed >= 0 {
		return refFailure(failErr)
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

// miss is a cached lookup failure: until when, and the error to answer
// with, so a cached ambiguity still answers ambiguous.
type miss struct {
	until time.Time
	err   error
}

// rememberMissing, forgetMissing and missingErr need b.mu. gen is the
// routeGen read before the lookup started: a result from before a token
// was replaced or routes were rediscovered is not cached. err is the
// failure to answer with; anything but an ambiguity is cached as absent.
func (b *broker) rememberMissing(account, ref string, gen uint64, err error) {
	if gen != b.routeGen {
		return
	}
	now := time.Now()
	if len(b.missing) >= missingMax {
		for k, m := range b.missing {
			if !now.Before(m.until) {
				delete(b.missing, k)
			}
		}
		if len(b.missing) >= missingMax {
			return
		}
	}
	if !errors.Is(err, opcli.ErrAmbiguous) {
		err = opcli.ErrNotFound
	}
	b.missing[refIdentity(account, ref)] = miss{now.Add(missingTTL), err}
}

func (b *broker) forgetMissing(account, ref string) { delete(b.missing, refIdentity(account, ref)) }

// routesChanged starts a new route generation and drops every cached miss:
// a replaced token or new inventory can make an absent ref reachable. It
// needs b.mu.
func (b *broker) routesChanged() {
	b.routeGen++
	clear(b.missing)
}

func (b *broker) isMissing(account, ref string) bool { return b.missingErr(account, ref) != nil }

// missingErr returns the cached failure for a ref, or nil.
func (b *broker) missingErr(account, ref string) error {
	m, ok := b.missing[refIdentity(account, ref)]
	if !ok {
		return nil
	}
	if !time.Now().Before(m.until) {
		delete(b.missing, refIdentity(account, ref))
		return nil
	}
	return m.err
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
	case errors.Is(err, opcli.ErrUnusableID):
		return "unsupported"
	default:
		return "unavailable"
	}
}

func opFailure(err error) rpc.Resp {
	return failure(opFailureWord(err), err.Error())
}

func refFailure(err error) rpc.Resp {
	if errors.Is(err, opcli.ErrUnusableID) {
		return failure("unsupported", err.Error())
	}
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
	// staleUntil spaces out lookups of a ref that no longer names its field,
	// which has no label to stop the next sweep from looking it up again.
	// It is the worker's own, apart from the intake cache, so the ref still
	// resolves normally at intake.
	staleUntil := map[string]time.Time{}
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
			drop := map[string]bool{}
			cached := b.store.DisplayNames()
			for k := range staleUntil {
				if _, ok := targets[k]; !ok {
					delete(staleUntil, k)
				}
			}
			for key, target := range targets {
				if b.ctx.Err() != nil {
					return
				}
				if !refresh && (cached[key] != "" || time.Now().Before(staleUntil[key])) {
					continue
				}
				label, stale := b.lookupDisplay(target)
				if label != "" {
					labels[key] = label
				}
				delete(staleUntil, key)
				if stale {
					drop[key] = true
					staleUntil[key] = time.Now().Add(missingTTL)
				}
			}
			if b.ctx.Err() != nil {
				return
			}
			if err := b.store.RefreshDisplays(targets, labels, drop); err != nil && b.ctx.Err() == nil {
				b.mu.Lock()
				b.log(audit.Event{Type: "display-refresh", Result: "failed"})
				b.mu.Unlock()
			}
		}
	}
}

// lookupDisplay returns the label for an approval's ref. stale reports that
// the ref no longer names the field it was labeled for (the field moved into
// a section the ref does not name), so a cached label must be dropped; any
// other failure keeps it.
func (b *broker) lookupDisplay(target store.Approval) (label string, stale bool) {
	ref, err := manifest.ParseRef(target.Ref)
	if err != nil || !ref.IsCanonical() {
		return "", false
	}
	b.mu.Lock()
	v := accountVaults{vaults{b.names}, target.Account, b.writeRoutes}
	key, ok := v.ByID(ref.Vault)
	cfg := b.cfg
	gen := b.routeGen
	var token []byte
	if ok && b.ctx.Err() == nil && !b.isMissing(target.Account, target.Ref) {
		token, _ = b.seal.Get(tokenName(cfg, key))
	}
	b.mu.Unlock()
	if len(token) == 0 {
		return "", false
	}
	defer clear(token)
	ctx, cancel := context.WithTimeout(b.ctx, 2*time.Second)
	defer cancel()
	_, item, field, err := b.runner(cfg).Describe(ctx, token, ref)
	if err != nil {
		if errors.Is(err, opcli.ErrNotPinned) {
			return "", true
		}
		if absentErr(err) {
			b.mu.Lock()
			b.rememberMissing(target.Account, target.Ref, gen, err)
			b.mu.Unlock()
		}
		return "", false
	}
	if field != "" {
		item += " / " + field
	}
	return item, false
}

// mayResolveName reports whether a ref with a name segment may be looked up
// in 1Password. Outside a project (or for a ref the manifest does not list)
// that needs the caller origin's open access to the ref's set. Inside a project it needs Daily
// Arm, except in a sensitive vault, where only a field name is possible
// (HasIDPath) and the lookup needs what serving would: a configured item at
// that vault and item ID, listed for the project, unlocked unless per-use.
// It needs b.mu.
func (b *broker) mayResolveName(origin string, key opcli.TokenKey, vaultID, item string, project *manifest.Project, inProject bool) bool {
	if !inProject {
		return b.grants.OpenFor(origin, key.Set)
	}
	if key.Set != "sensitive" && !b.names.SensitiveVaults[vaultID] {
		return b.grants.Armed()
	}
	for name, it := range b.items.Items {
		if it.Kind != "op-ref" {
			continue
		}
		ref, err := manifest.ParseRef(it.Ref)
		if err != nil || ref.Vault != vaultID || ref.Item != item {
			continue
		}
		return policy.ProjectListed(it, project.Root) && (it.Mode == "per-use" || b.grants.ItemUnlocked(name))
	}
	return false
}
