package daemon

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"regexp"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/grants"
	"github.com/dszp/agent-gate/broker/internal/manifest"
	"github.com/dszp/agent-gate/broker/internal/opcli"
	"github.com/dszp/agent-gate/broker/internal/policy"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// exitOnPanic ends the process. A panic recovered by rpc.Serve or net/http
// while b.mu is held would leave the daemon wedged (page approvals, Lock
// and restart all wait on b.mu); systemd restarts it locked instead.
var exitOnPanic = func(v any) {
	log.Printf("opgate: panic: %v\n%s", v, debug.Stack())
	os.Exit(70)
}

// crashOnPanic is deferred first by every entry point that takes b.mu on a
// goroutine whose panics are otherwise recovered.
func (b *broker) crashOnPanic() {
	v := recover()
	if v == nil {
		return
	}
	if v == http.ErrAbortHandler {
		panic(v)
	}
	_ = b.writeAudit(audit.Event{Type: "panic", Result: "failed"})
	exitOnPanic(v)
}

func failure(word, detail string) rpc.Resp { return rpc.Resp{Word: word, Detail: detail} }
func internal() rpc.Resp                   { return failure("internal", "broker operation failed") }

func (b *broker) loadManifest(ctx context.Context, f *os.File, label string, caller audit.Caller) (*manifest.Project, rpc.Resp) {
	if f == nil {
		return nil, rpc.Resp{}
	}
	if label == "" {
		return nil, failure("no_manifest", "missing project label")
	}
	key, err := projectKey(caller, label)
	if err != nil {
		return nil, failure(rpc.WordBadRequest, err.Error())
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
		p, err := manifest.LoadFD(copy, key, caller.UID)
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
	raw       string
	ref       manifest.Ref
	target    manifest.Ref
	account   string
	route     opcli.TokenKey
	tokenName string
	verified  bool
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
		// An item-level entry declares coverage for the fields it names; it
		// is not itself something that can be served, so check skips it.
		for _, r := range p.Refs {
			if r.Field != "" {
				raw = append(raw, r.String())
			}
		}
		if len(raw) == 0 {
			return nil, failure("unsupported", "the manifest lists no field references to check")
		}
	}
	sort.Strings(raw)
	out := make([]refRequest, 0, len(raw))
	for _, s := range slices.Compact(raw) {
		if len(s) > manifest.MaxRefBytes {
			return nil, failure(rpc.WordBadRequest, "reference exceeds 256 bytes")
		}
		r, err := manifest.ParseRef(s)
		if err != nil {
			return nil, failure("unsupported", "invalid 1Password reference")
		}
		if strings.ContainsAny(s, "\x00\r\n") {
			return nil, failure(rpc.WordBadRequest, "invalid reference characters")
		}
		if r.Field == "" {
			// Only a field has a value; an item-level ref could be queued and
			// approved but never served.
			return nil, failure("unsupported", "reference must name a field")
		}
		out = append(out, refRequest{raw: s, ref: r})
	}
	return out, rpc.Resp{}
}

func (b *broker) Handle(ctx context.Context, caller audit.Caller, req rpc.Req, mf *os.File) (resp rpc.Resp, commit func(bool)) {
	defer b.crashOnPanic()
	// Before anything logs or queues: every audit event carries caller.
	b.mu.Lock()
	// entry stays zero for a local caller; queueing paths check it again
	// with remoteRevoked.
	entry, mapped := b.remoteFor(caller.UID)
	if mapped {
		caller.Remote = entry.Name
	}
	b.mu.Unlock()
	var p *manifest.Project
	var res rpc.Resp
	if !mapped {
		if why := b.unmappedRemote(caller.UID); why != "" {
			// Refused below, after the audit defer is in place.
			res = failure("unsupported", why)
		}
	}
	if mapped && req.Op == "vault-pass" {
		// The vault password unlocks a whole ansible vault; a remote client
		// has no business holding it. Refused before the manifest loads.
		res = failure("unsupported", "not available to remote callers")
	}
	switch req.Op {
	case "read", "inject", "run", "check", "vault-pass", "cf-token", "cf-request", "gh-token", "gh-request":
		if res.Word != "" {
			break
		}
		p, res = b.loadManifest(ctx, mf, req.ProjectLabel, caller)
	case "ref-id":
		// The project only widens what ref-id may look up in a sensitive
		// vault, so a manifest that does not load leaves the caller outside
		// any project instead of failing the conversion.
		if res.Word == "" {
			if lp, lres := b.loadManifest(ctx, mf, req.ProjectLabel, caller); lres.Word == "" {
				p = lp
			}
		}
	}
	project := ""
	if p != nil {
		project = p.Root
	}
	event := audit.Event{Caller: &caller, Project: project}
	switch req.Op {
	case "cf-token", "cf-request":
		// Logged as refused, so it stays out of decisions.jsonl (ruling F24).
		event.Type = "cf-refused"
	case "gh-token", "gh-request":
		event.Type = "gh-refused"
	}
	if utf8.RuneCountInString(req.Reason) <= 300 {
		event.Reason = req.Reason
	}
	defer func() {
		if !resp.OK && req.Op == "gh-token" {
			// The credential helper does what the config says on any
			// refusal: quit, or fall back to askpass.
			if cfg := b.ghCfg.Load(); cfg != nil {
				resp.GHFallback = cfg.HelperFallback
			}
		}
		if !resp.OK {
			b.mu.Lock()
			defer b.mu.Unlock()
			// An op may name its own event type (git-sign); the result
			// still says refused, so it stays out of decisions.jsonl and
			// under the same per-caller limit.
			if event.Type == "" {
				event.Type = "refused"
			}
			event.Result, event.Word = "refused", resp.Word
			b.logLimited(event)
			if resp.PageURL == "" && (resp.Word == "locked" || resp.Word == "expired") && len(b.cfg.Origins) > 0 {
				// The client prints the page so the owner can open it.
				resp.PageURL = b.cfg.Origins[0].Origin
			}
		}
	}()
	// Deferred calls run last-first, so each guard below sits after a
	// deferred call that takes b.mu: a panic exits before that call can
	// block on the mutex the panicking code still holds.
	defer b.crashOnPanic()
	if res.Word != "" {
		return res, nil
	}
	b.mu.Lock()
	switch req.Op {
	case "status":
		// A caller sees its own origin's open window, never another's.
		s := b.grants.Snapshot().For(caller.Remote)
		// Every configured item is listed, locked or not, so an agent can
		// name the one to request.
		kinds, modes := map[string]string{}, map[string]string{}
		for name, it := range b.items.Items {
			kinds[name], modes[name] = it.Kind, it.Mode
		}
		page := ""
		if len(b.cfg.Origins) > 0 {
			page = b.cfg.Origins[0].Origin
		}
		b.mu.Unlock()
		resp := rpc.Resp{OK: true, Status: &s, ItemKinds: kinds, ItemModes: modes, PageURL: page}
		// Reads the store and the clock only: no network, no b.mu.
		resp.CFConfigured, resp.CF = b.cfStatus(caller.Remote)
		resp.GHConfigured, resp.GHFallback, resp.GH = b.ghStatus(caller.Remote, originBind(entry))
		if cfg := b.ghCfg.Load(); cfg.Active() {
			resp.GHMinters = map[string]string{}
			for name, m := range cfg.Minters {
				resp.GHMinters[name] = m.Account
			}
		}
		if resp.CFConfigured && caller.Remote == "" {
			// Like the page, which shows the count on this host's tab only.
			resp.CFCleanup = b.cf.AwaitingCleanup()
		}
		return resp, nil
	case "request-unlock":
		defer b.mu.Unlock()
		if b.remoteRevoked(entry) {
			return errRemoteRevoked(), nil
		}
		return b.requestUnlock(req, caller.Remote, &event), nil
	case "wait":
		b.mu.Unlock()
		return b.watchOp(ctx, caller, req), nil
	case "git-sign":
		b.mu.Unlock()
		return b.gitSignOp(ctx, caller, entry, req, &event), nil
	case "lock":
		if len(req.Args) > 1 {
			b.mu.Unlock()
			return failure("unsupported", "lock takes at most one target"), nil
		}
		what := ""
		if len(req.Args) > 0 {
			what = req.Args[0]
		}
		target := grants.LockTarget(what)
		switch target.Kind {
		case "cf":
			// Network calls: not under b.mu (ruling F14).
			b.mu.Unlock()
			return b.cfLockOp(caller), nil
		case "gh":
			b.mu.Unlock()
			return b.ghLockOp(caller), nil
		}
		if target == grants.Tier("open") {
			// "open" names the caller's own window; a remote machine
			// cannot end this host's open access by that name.
			target = grants.OpenTier(caller.Remote)
		}
		err := b.lock(target, &caller)
		b.mu.Unlock()
		if err != nil {
			return failure("not_found", err.Error()), nil
		}
		if target == grants.All() {
			// lock all ends every daily and per-change token: delete or
			// revoke them before answering, as lock cf and lock gh do, not
			// only on the next pass. Both run; the first failure answers.
			res := rpc.Resp{OK: true}
			if b.cfCfg.Load().Active() {
				res = b.cfLockOp(caller)
			}
			if b.ghPresent() {
				if gh := b.ghLockOp(caller); res.OK {
					res = gh
				}
			}
			return res, nil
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
	case "cf-token":
		return b.cfTokenOp(ctx, caller, entry, req, p), nil
	case "cf-request":
		return b.cfRequestOp(caller, entry, req, p), nil
	case "gh-token":
		return b.ghTokenOp(ctx, caller, entry, req, p, &event), nil
	case "gh-request":
		return b.ghRequestOp(caller, entry, req, p, &event), nil
	case "ref-id":
		return b.refIDOp(ctx, caller, req, p), nil
	default:
		return b.openOp(ctx, caller, req), nil
	}
	if len(refs) == 1 {
		event.Ref = refs[0].raw
	}
	if len(refs) == 0 {
		return rpc.Resp{OK: true, Out: req.Stdin, Values: map[string]string{}}, nil
	}

	if res := b.resolveRefs(ctx, req, caller.Remote, p, refs); res.Word != "" {
		return res, nil
	}
	end := time.Now().Add(wait)
	held := map[string]*waiter{}
	holding := false
	defer func() {
		for id, w := range held {
			b.releaseWaiter(id, w)
		}
		if holding {
			b.releaseWaitSlot(caller.Remote)
		}
	}()
	defer b.crashOnPanic()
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
			d := b.decide(caller.Remote, req, p, r, b.onceAvailable(once[refIdentity(r.account, r.target.String())]))
			decisions[i] = d
			if d.Allow {
				continue
			}
			if !d.Pend || req.Op == "check" {
				refused = failure(d.Word, d.Detail)
				break
			}
			if pending == nil {
				row := store.Pending{Kind: d.PendKind, Project: project, Ref: d.Key, Account: d.Token.Account, DenyKey: d.DenyKey, Reason: req.Reason, Sensitive: d.Sensitive, VerifiedRef: r.verified, Origin: caller.Remote}
				if row.Kind == store.KindAction {
					row.Action = req.Op + " " + d.Key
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
			res := b.serveRefs(ctx, req, caller.Remote, p, refs, decisions, once, event, &commit) // releases b.mu
			return res, commit
		}
		if wait > 0 && !holding && b.waitSlotsFull(caller.Remote) {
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
		if b.remoteRevoked(entry) {
			b.mu.Unlock()
			return errRemoteRevoked(), nil
		}
		row, err := b.store.AddPending(*pending)
		if err != nil {
			b.mu.Unlock()
			if errors.Is(err, store.ErrPendingFull) {
				return failure("unavailable", "approval queue is full"), nil
			}
			return internal(), nil
		}
		b.scheduleDisplay(false)
		b.notify(row, wait > 0)
		if wait <= 0 {
			b.mu.Unlock()
			return rpc.Resp{Word: "not_approved", Detail: "approval requested", RequestID: row.ID, PageURL: b.requestLink(row.ID)}, nil
		}
		if !holding {
			b.takeWaitSlot(caller.Remote)
			holding = true
		}
		w := b.addWaiter(row)
		held[row.ID] = w
		b.mu.Unlock()
		if r := b.waitFor(ctx, time.Until(end), row, w); r.Word != "" {
			return r, nil
		}
		if w.once {
			once[refIdentity(row.Account, row.Ref)] = w
		} else {
			b.releaseWaiter(row.ID, w)
			delete(held, row.ID)
		}
	}
}

// refusalsPerMinute bounds the events per caller UID that cost the caller
// no approval: refusals, no-op locks and admin requests. Past the bound
// they are counted and the count is written as one refused-summary event
// when that UID's next window opens.
const refusalsPerMinute = 30

type refusalWindow struct {
	start             time.Time
	count, suppressed int
}

// logLimited needs b.mu.
func (b *broker) logLimited(e audit.Event) {
	uid := -1
	if e.Caller != nil {
		uid = e.Caller.UID
	}
	if b.refusals == nil {
		b.refusals = map[int]*refusalWindow{}
	}
	now := time.Now()
	w := b.refusals[uid]
	if w == nil || now.Sub(w.start) >= time.Minute {
		if w != nil && w.suppressed > 0 {
			b.log(audit.Event{Type: "refused-summary", Result: "refused", Caller: &audit.Caller{UID: uid},
				Detail: fmt.Sprintf("%d similar events suppressed since %s", w.suppressed, w.start.UTC().Format(time.RFC3339))})
		}
		if len(b.refusals) >= 1024 {
			for k, old := range b.refusals {
				if now.Sub(old.start) >= time.Minute && old.suppressed == 0 {
					delete(b.refusals, k)
				}
			}
		}
		w = &refusalWindow{start: now}
		b.refusals[uid] = w
	}
	if w.count >= refusalsPerMinute {
		w.suppressed++
		return
	}
	w.count++
	b.log(e)
}

// decide needs the caller's origin ("" for this host) so open access is
// checked against that origin's own window.
func (b *broker) decide(origin string, req rpc.Req, p *manifest.Project, r refRequest, once bool) policy.Decision {
	target := r.target
	q := policy.Request{Verb: req.Op, Project: p, Ref: &r.ref, Resolved: &target, Reason: req.Reason, Account: r.account, OnceAvailable: once, Origin: origin}
	if req.Op == "check" || req.Op == "vault-pass" {
		q.Verb = "read"
	}
	if req.Op == "check" {
		q.Reason = "availability check"
	}
	v := accountVaults{vaults{b.names}, r.account, b.writeRoutes}
	deps := policy.Deps{Grants: b.grants, Approvals: accountApprovals{b.store, r.account}, Denies: accountDenies{b.store, r.account, target, origin}, Vaults: v}
	// A duplicate still routes to its first sorted token. Membership in the
	// sensitive set prevents a non-sensitive route from serving that vault.
	id := r.target.Vault
	key, _ := v.ByID(id)
	if key != r.route || tokenName(b.cfg, key) != r.tokenName {
		return policy.Decision{Word: "locked", Detail: "reference routing changed"}
	}
	if b.names.SensitiveVaults[id] && key.Set != "sensitive" {
		return policy.Decision{Word: "locked", Detail: "sensitive vault"}
	}
	if key.Set != "sensitive" && b.sensitiveUnknown(key.Account) {
		return policy.Decision{Word: "locked", Detail: "sensitive vault inventory unavailable"}
	}
	d := policy.Decide(q, deps, *b.items, b.cfg, time.Now())
	if !once && req.Once && !d.Allow {
		q.OnceAvailable = true
		if candidate := policy.Decide(q, deps, *b.items, b.cfg, time.Now()); candidate.Allow && candidate.NeedsOnce {
			candidate.Allow, candidate.NeedsOnce, candidate.Pend = false, false, true
			candidate.DenyKey = projectlessDenyKey(origin, p, refIdentity(r.account, target.String()))
			candidate.PendKind, candidate.Word, candidate.Detail = policy.PendAction, "not_approved", "one-time approval requested"
			return candidate
		}
	}
	d.DenyKey = target.String()
	if r.account != "" {
		d.DenyKey = refIdentity(r.account, d.DenyKey)
	}
	d.DenyKey = projectlessDenyKey(origin, p, d.DenyKey)
	return d
}

// projectlessDenyKey scopes a ref's deny key by origin when there is no
// project to scope it; accountDenies checks the same key.
func projectlessDenyKey(origin string, p *manifest.Project, key string) string {
	if p != nil {
		return key
	}
	return remoteDenyKey(origin, key)
}

type budgetReservation struct {
	item  string
	lease grants.Lease
}

// availableBudget excludes responses whose delivery is still being settled.
func (b *broker) availableBudget(item string, lease grants.Lease) int {
	return b.grants.BudgetLeft(item) - b.budgetReservations[budgetReservation{item, lease}]
}

// serveRefs rechecks authorization after backend I/O. Only audited reads
// reserve budget before handing the response to the transport.
func (b *broker) serveRefs(ctx context.Context, req rpc.Req, origin string, p *manifest.Project, refs []refRequest, ds []policy.Decision, once map[string]*waiter, event audit.Event, commit *func(bool)) rpc.Resp {
	cfg := b.cfg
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
	// One op call per (token, vault, item), distinct items concurrently.
	type readJob struct {
		token   opcli.TokenKey
		idx     []int
		targets []manifest.Ref
		values  [][]byte
		errs    []error
	}
	jobs := map[string]*readJob{}
	var order []*readJob
	for i, r := range refs {
		key := ds[i].Token.Account + "\x00" + ds[i].Token.Set + "\x00" + r.target.Vault + "\x00" + r.target.Item
		j := jobs[key]
		if j == nil {
			j = &readJob{token: ds[i].Token}
			jobs[key] = j
			order = append(order, j)
		}
		j.idx = append(j.idx, i)
		j.targets = append(j.targets, r.target)
	}
	workCtx, cancel := context.WithTimeout(ctx, lookupBudget(len(order)))
	defer cancel()
	eachBounded(len(order), func(n int) {
		j := order[n]
		j.values, j.errs = runner.ReadVerifiedItem(workCtx, tokens[j.token], j.targets)
	})
	values := make(map[string]string, len(refs))
	failed := -1
	var failErr error
	for _, j := range order {
		for k, i := range j.idx {
			if err := j.errs[k]; err != nil {
				if failed < 0 || i < failed {
					failed, failErr = i, err
				}
				continue
			}
			values[refs[i].raw] = string(j.values[k])
			clear(j.values[k])
		}
	}
	if failed >= 0 {
		return refFailure(failErr)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if ctx.Err() != nil {
		return failure("unavailable", "connection closed")
	}
	if b.cfg != cfg {
		return failure("locked", "configuration changed")
	}
	budgets := map[budgetReservation]int{}
	for i, r := range refs {
		d := b.decide(origin, req, p, r, b.onceAvailable(once[refIdentity(r.account, r.target.String())]))
		if !d.Allow || d.Token != ds[i].Token {
			if d.Word == "locked" {
				return failure("expired", "unlock ended while serving")
			}
			return failure("not_approved", "approval changed")
		}
		ds[i] = d
		if d.UseBudget != "" {
			budgets[budgetReservation{d.UseBudget, b.grants.Lease(grants.Item(d.UseBudget))}]++
		}
	}
	for reservation, n := range budgets {
		if b.availableBudget(reservation.item, reservation.lease) < n {
			return failure("locked", "budget exhausted")
		}
	}
	for i, r := range refs {
		e := event
		e.Type, e.Result, e.Ref, e.Tier, e.Account = "served", "served", r.target.String(), ds[i].Mode, ds[i].Token.Account
		// A failed append/rotation is ambiguous. Never retry the event or
		// return a secret unless this call confirmed the audit write.
		if err := b.writeAudit(e); err != nil {
			return internal()
		}
		switch ds[i].Mode {
		case policy.ModeProject:
			b.markUse("arm")
		case policy.ModeOpen:
			b.markUse(grants.OpenTier(origin).Name)
		case policy.ModeSensitive:
			for name, item := range b.items.Items {
				if item.Kind == "op-ref" && sameItem(item.Ref, r.target.String()) {
					b.markUse(name)
					break
				}
			}
		}
	}
	if ctx.Err() != nil {
		return failure("unavailable", "connection closed")
	}
	for i, d := range ds {
		ref := refs[i]
		final := b.decide(origin, req, p, ref, b.onceAvailable(once[refIdentity(ref.account, ref.target.String())]))
		if !final.Allow || final.Mode != d.Mode || final.Token != d.Token {
			return failure("expired", "authorization ended while serving")
		}
	}

	if b.budgetReservations == nil {
		b.budgetReservations = map[budgetReservation]int{}
	}
	for reservation, n := range budgets {
		b.budgetReservations[reservation] += n
	}
	issued := map[*waiter]bool{}
	for i, d := range ds {
		if d.NeedsOnce {
			w := once[refIdentity(refs[i].account, refs[i].target.String())]
			if !issued[w] {
				b.discardOnce(w.key)
				issued[w] = true
			}
		}
	}
	*commit = func(mayHaveDelivered bool) {
		b.mu.Lock()
		defer b.mu.Unlock()
		defer b.lockIdle()
		for reservation, n := range budgets {
			b.budgetReservations[reservation] -= n
			if b.budgetReservations[reservation] == 0 {
				delete(b.budgetReservations, reservation)
			}
			if mayHaveDelivered && b.grants.Lease(grants.Item(reservation.item)) == reservation.lease {
				for range n {
					b.grants.UseBudget(reservation.item)
				}
			}
		}
		for i, d := range ds {
			e := event
			e.Type, e.Result = "grant-use", "ok"
			if !mayHaveDelivered {
				e.Type, e.Result = "delivery-failed", "failed"
			}
			e.Ref, e.Account, e.Tier = refs[i].target.String(), d.Token.Account, d.Mode
			b.log(e)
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

// requestLink is the page address that opens one pending request, or "" when
// no origin is configured. Notifications and the client print the same link.
func (b *broker) requestLink(id string) string {
	if len(b.cfg.Origins) == 0 {
		return ""
	}
	return b.cfg.Origins[0].Origin + "/r/" + id
}

func (b *broker) notify(row store.Pending, waiting bool) {
	if len(b.cfg.Origins) == 0 || b.cfg.PushoverUser == "" {
		return
	}
	link := b.requestLink(row.ID)
	p := b.pusher
	what := row.Ref
	if row.Action != "" {
		what = row.Action
	}
	switch row.Kind {
	case store.KindCFScope:
		what = "Cloudflare deploy token scope (minter " + row.CFMinter + ")"
	case store.KindGHScope:
		what = "GitHub token scope (minter " + row.GHMinter + ")"
	case store.KindGHChange:
		what = "GitHub per-change token (minter " + row.GHMinter + ", " + row.GHWindow.String() + ")"
	}
	for _, f := range row.Facts {
		what += " · " + f.Label + " " + f.Value
	}
	if row.Account != "" {
		what = "Account " + row.Account + " · " + what
	}
	if row.Origin != "" {
		what = "from " + b.remoteLabel(row.Origin) + ": " + what
	}
	event := audit.Event{Project: row.Project, Ref: row.Ref, Account: row.Account, Detail: row.ID}
	if row.Ref == "" {
		event.Item = row.Action
	}
	project := row.Project
	if row.Kind == store.KindUnlock {
		// Titles and coalescing go by project; an unlock request has none,
		// so its action ("unlock <name>") stands in, one key per item.
		project = row.Action
	}
	b.sendNotification(event, func(sent func()) error {
		return p.Pending(project, what, row.Reason, link, waiting, sent)
	})
}

// lock needs b.mu. caller is the client that asked, nil for the page (which
// writes its own web-lock event). A lock that ended a grant is a decision
// event; one that changed nothing costs no approval, so it goes through the
// caller's rate-limited window and never reaches decisions.jsonl.
func (b *broker) lock(target grants.Target, caller *audit.Caller) error {
	if target.Kind == "cf" || target.Kind == "gh" {
		// Deleting Cloudflare tokens or revoking GitHub ones is network
		// work, never under b.mu: clients use cfLockOp and ghLockOp, the
		// page its own path.
		return fmt.Errorf("unknown lock target")
	}
	if target.Kind == "item" {
		if _, ok := b.items.Items[target.Name]; !ok {
			return fmt.Errorf("unknown lock target")
		}
	}
	changed := b.grants.Lock(target)
	if target.Kind != "item" {
		// A tier or all lock may end daily tokens: delete them now (F15).
		b.kickCF()
		b.kickGH()
	}
	b.cancelOpenIfChanged()
	discarded := 0
	if target.Kind == "item" {
		discarded = b.clearOnceFor(target.Name)
	} else {
		discarded = b.clearOnce()
	}
	b.lockIdle()
	e := audit.Event{Type: "lock", Result: "ok", Caller: caller}
	if target.Kind == "item" {
		e.Item = target.Name
	} else {
		e.Tier = target.Kind
		if target.Name != "" {
			e.Tier = target.Name
		}
	}
	switch {
	case changed || discarded > 0:
		b.log(e)
	case caller != nil:
		e.Type = "lock-noop"
		b.logLimited(e)
	}
	return nil
}
