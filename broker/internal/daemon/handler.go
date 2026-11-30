package daemon

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/manifest"
	"github.com/dszp/agent-gate/broker/internal/opcli"
	"github.com/dszp/agent-gate/broker/internal/policy"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/store"
)

func failure(word, detail string) rpc.Resp { return rpc.Resp{Word: word, Detail: detail} }
func internal() rpc.Resp                   { return failure("internal", "broker operation failed") }

func (b *broker) loadManifest(ctx context.Context, f *os.File, label string, uid int) (*manifest.Project, rpc.Resp) {
	if f == nil {
		return nil, rpc.Resp{}
	}
	if label == "" {
		return nil, failure("no_manifest", "missing project label")
	}
	select {
	case b.manifestSlots <- struct{}{}:
	default:
		return nil, failure("unavailable", "too many manifest reads")
	}
	// A duplicate gives the bounded worker ownership even if the connection
	// returns before an untrusted filesystem finishes the read.
	fd, err := unix.FcntlInt(f.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		<-b.manifestSlots
		return nil, internal()
	}
	copy := os.NewFile(uintptr(fd), "manifest")
	type result struct {
		p   manifest.Project
		err error
	}
	ch := make(chan result, 1)
	go func() {
		defer func() { <-b.manifestSlots }()
		defer copy.Close()
		p, err := manifest.LoadFD(copy, label, uid)
		ch <- result{p, err}
	}()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, failure("unsupported", "invalid manifest")
		}
		return &r.p, rpc.Resp{}
	case <-ctx.Done():
		return nil, failure("unavailable", "connection closed")
	case <-timer.C:
		return nil, failure("unavailable", "manifest read timed out")
	}
}

type refRequest struct {
	raw string
	ref manifest.Ref
}

var templateRef = regexp.MustCompile(`\{\{[ \t]*(op://[^{}\r\n]+?)[ \t]*\}\}`)

func requestedRefs(req rpc.Req, p *manifest.Project, vaultPassword string) ([]refRequest, rpc.Resp) {
	var raw []string
	switch req.Op {
	case "read":
		if len(req.Args) != 1 {
			return nil, failure("unsupported", "read needs one reference")
		}
		raw = req.Args
	case "vault-pass":
		if p == nil {
			return nil, failure("no_manifest", "vault-pass needs a project")
		}
		if vaultPassword == "" {
			return nil, failure("not_found", "no vault password item configured")
		}
		raw = []string{vaultPassword}
	case "inject":
		for _, m := range templateRef.FindAllSubmatch(req.Stdin, -1) {
			raw = append(raw, string(m[1]))
		}
	case "run":
		for _, r := range req.Env {
			raw = append(raw, r)
		}
	case "check":
		if p == nil {
			return nil, failure("no_manifest", "check needs a project")
		}
		for _, r := range p.Refs {
			raw = append(raw, r.String())
		}
	}
	sort.Strings(raw)
	out := make([]refRequest, 0, len(raw))
	for _, s := range slices.Compact(raw) {
		if len(s) > 256 {
			return nil, failure(rpc.WordBadRequest, "reference exceeds 256 bytes")
		}
		r, err := manifest.ParseRef(s)
		if err != nil {
			return nil, failure("unsupported", "invalid 1Password reference")
		}
		if strings.ContainsAny(s, "\x00\r\n") {
			return nil, failure(rpc.WordBadRequest, "invalid reference characters")
		}
		out = append(out, refRequest{s, r})
	}
	return out, rpc.Resp{}
}

func (b *broker) Handle(ctx context.Context, caller audit.Caller, req rpc.Req, mf *os.File) (resp rpc.Resp, commit func(bool)) {
	var p *manifest.Project
	var res rpc.Resp
	switch req.Op {
	case "read", "inject", "run", "check", "vault-pass":
		p, res = b.loadManifest(ctx, mf, req.ProjectLabel, caller.UID)
	}
	project := ""
	if p != nil {
		project = p.Root
	}
	event := audit.Event{Caller: &caller, Project: project}
	if utf8.RuneCountInString(req.Reason) <= 300 {
		event.Reason = req.Reason
	}
	defer func() {
		if !resp.OK {
			b.mu.Lock()
			defer b.mu.Unlock()
			event.Type, event.Result, event.Word = "refused", "refused", resp.Word
			b.log(event)
		}
	}()
	if res.Word != "" {
		return res, nil
	}
	b.mu.Lock()
	switch req.Op {
	case "status":
		s := b.grants.Snapshot()
		b.mu.Unlock()
		return rpc.Resp{OK: true, Status: &s}, nil
	case "lock":
		if len(req.Args) > 1 {
			b.mu.Unlock()
			return failure("unsupported", "lock takes at most one target"), nil
		}
		what := ""
		if len(req.Args) > 0 {
			what = req.Args[0]
		}
		err := b.lock(what)
		b.mu.Unlock()
		if err != nil {
			return failure("not_found", err.Error()), nil
		}
		return rpc.Resp{OK: true}, nil
	}
	wait := min(req.Wait, b.cfg.WaitMax)
	var vaultPassword string
	if req.Op == "vault-pass" {
		for _, name := range []string{"ansible-vault", "vault-pass"} {
			if item := b.items.Items[name]; item.Kind == "op-ref" {
				vaultPassword = item.Ref
				break
			}
		}
	}
	b.mu.Unlock()
	refs, res := requestedRefs(req, p, vaultPassword)
	if res.Word != "" {
		return res, nil
	}
	switch req.Op {
	case "read", "vault-pass", "run", "inject", "check":
	default:
		return b.openOp(ctx, caller, req), nil
	}
	if len(refs) == 1 {
		event.Ref = refs[0].raw
	}
	if len(refs) == 0 {
		return rpc.Resp{OK: true, Out: req.Stdin, Values: map[string]string{}}, nil
	}

	end := time.Now().Add(wait)
	held := map[string]*waiter{}
	holding := false
	defer func() {
		for id, w := range held {
			b.releaseWaiter(id, w)
		}
		if holding {
			b.releaseWaitSlot()
		}
	}()
	once := map[string]*waiter{}
	for {
		b.mu.Lock()
		if ctx.Err() != nil {
			b.mu.Unlock()
			return failure("unavailable", "connection closed"), nil
		}
		for _, w := range once {
			if !b.onceAvailable(w) {
				b.mu.Unlock()
				return failure("expired", "one-time approval expired"), nil
			}
		}
		var pending *store.Pending
		var refused rpc.Resp
		decisions := make([]policy.Decision, len(refs))
		for i, r := range refs {
			d := b.decide(req, p, r, b.onceAvailable(once[r.raw]))
			decisions[i] = d
			if d.Allow {
				continue
			}
			if !d.Pend || req.Op == "check" {
				refused = failure(d.Word, d.Detail)
				break
			}
			if pending == nil {
				row := store.Pending{Kind: d.PendKind, Project: project, Ref: d.Key, DenyKey: d.DenyKey, Reason: req.Reason, Sensitive: d.Sensitive}
				if row.Kind == store.KindAction {
					row.Action = req.Op + " " + r.raw
				}
				pending = &row
			}
		}
		if refused.Word != "" {
			b.mu.Unlock()
			return refused, nil
		}
		if pending == nil {
			if req.Op == "check" {
				b.mu.Unlock()
				return rpc.Resp{OK: true, Out: []byte("available\n")}, nil
			}
			return b.serveRefs(ctx, req, p, refs, decisions, once, event), nil // releases b.mu
		}
		if wait > 0 && !holding && b.nwait >= min(3, b.cfg.MaxWaiters) {
			b.mu.Unlock()
			return failure("not_approved", "too many waiting clients"), nil
		}
		if wait > 0 && time.Until(end) <= 0 {
			b.mu.Unlock()
			return failure("not_approved", "approval wait expired"), nil
		}
		if wait > 0 {
			pending.Waiting = 1
		}
		row, err := b.store.AddPending(*pending)
		if err != nil {
			b.mu.Unlock()
			return internal(), nil
		}
		b.notify(row, wait > 0)
		if wait <= 0 {
			b.mu.Unlock()
			return rpc.Resp{Word: "not_approved", Detail: "approval requested", RequestID: row.ID}, nil
		}
		if !holding {
			b.nwait++
			holding = true
		}
		w := b.addWaiter(row)
		held[row.ID] = w
		b.mu.Unlock()
		if r := waitFor(ctx, time.Until(end), w); r.Word != "" {
			return r, nil
		}
		if w.once {
			once[row.Ref] = w
		} else {
			b.releaseWaiter(row.ID, w)
			delete(held, row.ID)
		}
	}
}

func (b *broker) decide(req rpc.Req, p *manifest.Project, r refRequest, once bool) policy.Decision {
	q := policy.Request{Verb: req.Op, Project: p, Ref: &r.ref, Reason: req.Reason, Account: req.Account, OnceAvailable: once}
	if req.Op == "check" || req.Op == "vault-pass" {
		q.Verb = "read"
	}
	if req.Op == "check" {
		q.Reason = "availability check"
	}
	deps := policy.Deps{Grants: b.grants, Approvals: b.store, Denies: b.store, Vaults: vaults{b.names}}
	// A duplicate still routes to its first sorted token. Membership in the
	// sensitive set prevents a non-sensitive route from serving that vault.
	v := vaults{b.names}
	id := r.ref.Vault
	key, ok := v.ByID(id)
	if !ok && !r.ref.IsIDOnly() {
		id, key, _ = v.ByName(r.ref.Vault, req.Account)
	}
	if b.names.SensitiveVaults[id] && key.Set != "sensitive" {
		return policy.Decision{Word: "locked", Detail: "sensitive vault"}
	}
	d := policy.Decide(q, deps, *b.items, b.cfg, time.Now())
	if !once && req.Once && !d.Allow {
		q.OnceAvailable = true
		if candidate := policy.Decide(q, deps, *b.items, b.cfg, time.Now()); candidate.Allow && candidate.NeedsOnce {
			candidate.Allow, candidate.NeedsOnce, candidate.Pend = false, false, true
			candidate.PendKind, candidate.Word, candidate.Detail = policy.PendAction, "not_approved", "one-time approval requested"
			return candidate
		}
	}
	return d
}

// serveRefs reserves no grant during op I/O. It rechecks the policy and
// consumes budgets/once grants atomically before releasing the response.
func (b *broker) serveRefs(ctx context.Context, req rpc.Req, p *manifest.Project, refs []refRequest, ds []policy.Decision, once map[string]*waiter, event audit.Event) rpc.Resp {
	cfg := b.cfg
	workCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	runner := b.runner(cfg)
	tokens := make(map[opcli.TokenKey][]byte)
	defer func() {
		for _, t := range tokens {
			clear(t)
		}
	}()
	for _, d := range ds {
		if _, ok := tokens[d.Token]; ok {
			continue
		}
		t, err := b.seal.Get(tokenName(cfg, d.Token))
		if err != nil {
			b.mu.Unlock()
			return failure("locked", "token unavailable")
		}
		tokens[d.Token] = t
	}
	b.mu.Unlock()
	values := make(map[string]string, len(refs))
	for i, r := range refs {
		target := r.ref
		target.Vault, _, _ = strings.Cut(ds[i].DenyKey, "/")
		value, err := runner.Read(workCtx, tokens[ds[i].Token], target.String())
		if err != nil {
			return failure("not_found", "1Password read failed")
		}
		values[r.raw] = string(value)
		clear(value)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if ctx.Err() != nil {
		return failure("unavailable", "connection closed")
	}
	if b.cfg != cfg {
		return failure("locked", "configuration changed")
	}
	budgets := map[string]int{}
	for i, r := range refs {
		d := b.decide(req, p, r, b.onceAvailable(once[r.raw]))
		if !d.Allow || d.Token != ds[i].Token {
			if d.Word == "locked" {
				return failure("expired", "unlock ended while serving")
			}
			return failure("not_approved", "approval changed")
		}
		ds[i] = d
		if d.UseBudget != "" {
			budgets[d.UseBudget]++
		}
	}
	for item, n := range budgets {
		if b.grants.BudgetLeft(item) < n {
			return failure("locked", "budget exhausted")
		}
	}
	for i, d := range ds {
		if d.NeedsOnce {
			w := once[refs[i].raw]
			if w == nil || !b.grants.UseOnce(w.key) {
				return failure("expired", "one-time approval expired")
			}
			delete(b.onceKeys, w.key)
		}
		if d.UseBudget != "" && !b.grants.UseBudget(d.UseBudget) {
			return failure("expired", "unlock expired")
		}
	}
	defer b.lockIdle()
	for i, r := range refs {
		e := event
		e.Type, e.Result, e.Ref, e.Tier, e.Account = "served", "served", r.raw, ds[i].Mode, ds[i].Token.Account
		// A failed append/rotation is ambiguous. Never retry the event or
		// return a secret unless this call confirmed the audit write.
		if err := b.writeAudit(e); err != nil {
			return internal()
		}
		switch ds[i].Mode {
		case policy.ModeProject:
			b.markUse("arm")
		case policy.ModeOpen:
			b.markUse("open")
		case policy.ModeSensitive:
			for name, item := range b.items.Items {
				if item.Kind == "op-ref" && sameItem(item.Ref, r.raw) {
					b.markUse(name)
					break
				}
			}
		}
	}
	switch req.Op {
	case "run":
		out := map[string]string{}
		for k, r := range req.Env {
			out[k] = values[r]
		}
		return rpc.Resp{OK: true, Values: out}
	case "inject":
		out := templateRef.ReplaceAllFunc(req.Stdin, func(m []byte) []byte { return []byte(values[string(templateRef.FindSubmatch(m)[1])]) })
		return rpc.Resp{OK: true, Out: out}
	default:
		return rpc.Resp{OK: true, Out: []byte(values[refs[0].raw])}
	}
}

func (b *broker) notify(row store.Pending, waiting bool) {
	if len(b.cfg.Origins) == 0 || b.cfg.PushoverUser == "" {
		return
	}
	link := b.cfg.Origins[0].Origin + "/r/" + row.ID
	p := b.pusher
	what := row.Ref
	if row.Action != "" {
		what = row.Action
	}
	b.sendNotification(func() error { return p.Pending(row.Project, what, row.Reason, link, waiting) })
}

func (b *broker) lock(what string) error {
	if what != "" && what != "arm" && what != "open" {
		if _, ok := b.items.Items[what]; !ok {
			return fmt.Errorf("unknown lock target")
		}
	}
	b.grants.Lock(what)
	b.clearOnce()
	b.lockIdle()
	b.log(audit.Event{Type: "lock", Item: what, Result: "ok"})
	return nil
}
