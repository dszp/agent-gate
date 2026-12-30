package daemon

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/ghapi"
	"github.com/dszp/agent-gate/broker/internal/ghmint"
	"github.com/dszp/agent-gate/broker/internal/ghscope"
	"github.com/dszp/agent-gate/broker/internal/manifest"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// initGH builds the GitHub token manager. It runs once, from newBroker.
func (b *broker) initGH(items *config.Items) {
	b.ghAPI = ghapi.NewHTTP(ghapi.DefaultBaseURL, nil)
	b.ghCfg.Store(items.GitHub)
	b.ghKick = make(chan struct{}, 1)
	b.gh = ghmint.New(ghmint.Deps{
		API:          ghClient{b},
		Store:        b.store,
		Sealed:       b.seal.Get,
		SealedAlways: b.seal.GetAlways,
		Config:       b.ghCfg.Load,
		Arm: func() ghmint.ArmState {
			until, epoch, all := b.grants.ArmState()
			return ghmint.ArmState{Until: until, Epoch: epoch, AllEpoch: all}
		},
		Log: b.log,
		Now: time.Now,
	})
}

// ghClient forwards each call to b.ghAPI, so replacing the field (a test
// hook) takes effect without rebuilding the manager.
type ghClient struct{ b *broker }

func (c ghClient) Installation(ctx context.Context, m ghapi.Minter) (ghapi.Installation, error) {
	return c.b.ghAPI.Installation(ctx, m)
}
func (c ghClient) CreateToken(ctx context.Context, m ghapi.Minter, s ghapi.TokenSpec) (ghapi.Token, error) {
	return c.b.ghAPI.CreateToken(ctx, m, s)
}
func (c ghClient) Revoke(ctx context.Context, token string) error {
	return c.b.ghAPI.Revoke(ctx, token)
}

// ghFailure maps a ghscope or ghmint refusal to the caller's failure word.
func ghFailure(err error) rpc.Resp {
	var se *ghscope.Error
	if errors.As(err, &se) {
		return failure(se.Word, se.Detail)
	}
	var me *ghmint.Error
	if errors.As(err, &me) {
		return failure(me.Word, me.Detail)
	}
	return internal()
}

// ghRepoRe is an "owner/repo" argument: a GitHub login and a repository
// name.
var ghRepoRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$`)

// ghTokenArgs reads gh-token's arguments: up to one "repo" and one
// "change" pair, in either order.
func ghTokenArgs(args []string) (repo, change string, res rpc.Resp) {
	bad := failure(rpc.WordBadRequest, "gh-token takes repo <owner>/<repo> and change <id>, each at most once")
	if len(args)%2 != 0 || len(args) > 4 {
		return "", "", bad
	}
	for i := 0; i < len(args); i += 2 {
		switch v := args[i+1]; args[i] {
		case "repo":
			if repo != "" || !ghRepoRe.MatchString(v) || strings.HasSuffix(v, "/.") || strings.HasSuffix(v, "/..") {
				return "", "", failure(rpc.WordBadRequest, "repo must be <owner>/<repo>, given once")
			}
			repo = v
		case "change":
			if change != "" || v == "" {
				return "", "", bad
			}
			change = v
		default:
			return "", "", bad
		}
	}
	return repo, change, rpc.Resp{}
}

// ghRequestEntry is a project's github entry, checked: the scope, its
// canonical bytes and their digest.
type ghRequestEntry struct {
	scope     ghscope.Scope
	canonical []byte
	digest    string
}

// checkGHRequest parses and checks a project's github entry. Every refusal
// here happens before anything is queued: a never-grant or per-change-only
// permission (scope_denied), a permission named in no class, a minter that
// is not configured. It makes no network call. Needs b.mu.
func (b *broker) checkGHRequest(p *manifest.Project) (ghRequestEntry, rpc.Resp) {
	if len(p.GitHub) == 0 {
		return ghRequestEntry{}, failure("not_found", "the manifest has no github entry")
	}
	s, err := ghscope.Parse(p.GitHub)
	if err != nil {
		return ghRequestEntry{}, ghFailure(err)
	}
	if s.Minter == "" {
		return ghRequestEntry{}, failure(rpc.WordBadRequest, "the manifest's github entry names no minter")
	}
	if _, ok := b.ghMinter(s.Minter); !ok {
		return ghRequestEntry{}, failure("not_found", fmt.Sprintf("no GitHub minter %q", s.Minter))
	}
	if err := s.ForProject(); err != nil {
		return ghRequestEntry{}, ghFailure(err)
	}
	return ghRequestEntry{scope: s, canonical: s.Canonical(), digest: s.Digest()}, rpc.Resp{}
}

// ghRequestedAudit is the GitHub part of a refusal of a requested scope:
// the minter, which the caller has already been checked to name as a
// configured one, the mode, and the scope's display summary (at most
// ghscope.SummaryMax bytes), never the full scope. The scope is the
// caller's own text, up to 16 KiB; a refused request grants nothing, and a
// caller sending many must not fill the audit log with it. The full scope
// is audited once approved, on every event about what it grants.
func ghRequestedAudit(s ghscope.Scope, mode string) *audit.GH {
	return &audit.GH{Minter: s.Minter, Mode: mode, Scope: ghscope.Summary(ghscope.Lines(s))}
}

// ghMinter returns a configured minter. It reads the published config, so
// it needs no lock.
func (b *broker) ghMinter(name string) (config.GHMinter, bool) {
	cfg := b.ghCfg.Load()
	if cfg == nil {
		return config.GHMinter{}, false
	}
	mc, ok := cfg.Minters[name]
	return mc, ok
}

// ghIdentityMatches reports whether minter is still configured as the
// installation id names.
func (b *broker) ghIdentityMatches(minter string, id store.GHIdentity) bool {
	mc, ok := b.ghMinter(minter)
	return ok && ghmint.IdentityOf(mc).Matches(id)
}

// ghApproval returns the project's approved scope, if any.
func (b *broker) ghApproval(project string) (store.GHScopeApproval, bool) {
	for _, a := range b.store.GH().Scopes {
		if a.Project == project {
			return a, true
		}
	}
	return store.GHScopeApproval{}, false
}

// ghRepoCheck refuses a repository a scope does not reach: its owner must
// be the minter's account and its name in the scope, both compared without
// regard to case, as GitHub does. An owner that is another minter's account
// is refused like any other.
func (b *broker) ghRepoCheck(minter string, s ghscope.Scope, repo string) rpc.Resp {
	owner, name, _ := strings.Cut(repo, "/")
	mc, ok := b.ghMinter(minter)
	switch {
	case !ok || !strings.EqualFold(owner, mc.Account):
		return failure("not_approved", fmt.Sprintf("%s is not the account of GitHub minter %s", owner, minter))
	case !s.Covers(name):
		return failure("not_approved", "the approved GitHub scope does not cover "+repo)
	}
	return rpc.Resp{}
}

// ghDailyCovers reports whether the project's approved scope, as the
// manifest still asks for it, reaches repo.
func (b *broker) ghDailyCovers(p *manifest.Project, repo string) bool {
	if p == nil || len(p.GitHub) == 0 {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	r, res := b.checkGHRequest(p)
	if res.Word != "" {
		return false
	}
	a, ok := b.ghApproval(p.Root)
	return ok && a.Digest == r.digest && b.ghRepoCheck(a.Minter, r.scope, repo).Word == ""
}

// ghTokenOp serves a GitHub token. With Args ["change", id] it serves that
// per-change token (ghChangeOp). With ["repo", "<owner>/<repo>"] (the
// credential helper) the token must reach that repository: the project's
// daily token if its approved scope does, otherwise the one live change of
// this project that does. Otherwise it is the project's daily token: a
// manifest whose github entry matches the approved scope goes on to the
// mint; anything else queues a gh-scope row for the owner, answered
// not_approved (no approval yet) or scope_changed (the entry differs from
// the approval). --wait waits on that row.
//
// ev is the refusal event Handle writes if this refuses; it is given the
// minter, change and complete scope as soon as they are known.
func (b *broker) ghTokenOp(ctx context.Context, caller audit.Caller, entry config.Remote, req rpc.Req, p *manifest.Project, ev *audit.Event) rpc.Resp {
	repo, change, res := ghTokenArgs(req.Args)
	if res.Word != "" {
		return res
	}
	if !b.ghCfg.Load().Active() {
		return failure("not_found", "GitHub is not configured")
	}
	key := ghNoProjectKey(caller)
	if p != nil {
		key = p.Root
	}
	if change != "" {
		return b.ghChangeOp(ctx, caller, entry, change, key, repo, ev)
	}
	if repo != "" && !b.ghDailyCovers(p, repo) {
		id, res := b.ghChangeFor(key, repo)
		if res.Word != "" {
			return res
		}
		if id != "" {
			return b.ghChangeOp(ctx, caller, entry, id, key, repo, ev)
		}
	}
	if p == nil {
		return failure("no_manifest", "gh-token needs a project, or a per-change request's ID")
	}
	b.mu.Lock()
	wait := min(req.Wait, b.cfg.WaitMax)
	b.mu.Unlock()
	end := time.Now().Add(wait)
	var held *waiter
	heldID := ""
	holding := false
	defer func() {
		if held != nil {
			b.releaseWaiter(heldID, held)
		}
		if holding {
			b.releaseWaitSlot(caller.Remote)
		}
	}()
	defer b.crashOnPanic()
	for {
		b.mu.Lock()
		if ctx.Err() != nil {
			b.mu.Unlock()
			return failure("unavailable", "connection closed")
		}
		r, res := b.checkGHRequest(p)
		if res.Word != "" {
			b.mu.Unlock()
			return res
		}
		ev.GH = ghRequestedAudit(r.scope, ghmint.ModeDaily)
		// The credential helper names a repository: a scope that cannot
		// reach it is not asked for, since approving it would not serve.
		if repo != "" {
			if res := b.ghRepoCheck(r.scope.Minter, r.scope, repo); res.Word != "" {
				b.mu.Unlock()
				return res
			}
		}
		approved, found := b.ghApproval(p.Root)
		// An approval granted to another machine configured under this
		// remote's name is none of this caller's: it asks as if new.
		found = found && approved.OriginBind == originBind(entry)
		// An approval granted against another installation than the minter
		// points at now is not this scope's approval: it is asked again.
		if found && approved.Digest == r.digest && b.ghIdentityMatches(approved.Minter, approved.Identity) {
			revoked := b.remoteRevoked(entry)
			var refused rpc.Resp
			if repo != "" {
				refused = b.ghRepoCheck(approved.Minter, r.scope, repo)
			}
			b.mu.Unlock()
			switch {
			case revoked:
				return errRemoteRevoked()
			case refused.Word != "":
				return refused
			}
			return b.ghServe(ctx, caller, entry, approved)
		}
		denyKey := remoteDenyKey(caller.Remote, "gh:"+p.Root)
		switch {
		case strings.TrimSpace(req.Reason) == "":
			b.mu.Unlock()
			return failure("no_reason", "a reason is required")
		case time.Now().Before(b.store.DeniedUntil(p.Root, denyKey)):
			b.mu.Unlock()
			return failure("not_approved", "recently denied")
		case wait > 0 && !holding && b.waitSlotsFull(caller.Remote):
			b.mu.Unlock()
			return failure("not_approved", "too many waiting clients")
		case wait > 0 && time.Until(end) <= 0:
			b.mu.Unlock()
			if found {
				return failure("scope_changed", "approval wait expired")
			}
			return failure("not_approved", "approval wait expired")
		case b.remoteRevoked(entry):
			b.mu.Unlock()
			return errRemoteRevoked()
		}
		// Sensitive: a token grant is shown and sorted like a sensitive request.
		pending := store.Pending{Kind: store.KindGHScope, Project: p.Root, GHMinter: r.scope.Minter, GHScope: r.canonical,
			Digest: r.digest, Origin: caller.Remote, OriginBind: originBind(entry), Reason: req.Reason, DenyKey: denyKey, Sensitive: true}
		if wait > 0 {
			pending.Waiting = 1
		}
		row, err := b.store.AddPending(pending)
		if err != nil {
			b.mu.Unlock()
			if errors.Is(err, store.ErrPendingFull) {
				return failure("unavailable", "approval queue is full")
			}
			return internal()
		}
		b.scheduleDisplay(false)
		b.notify(row, wait > 0)
		if wait <= 0 {
			b.mu.Unlock()
			resp := rpc.Resp{Word: "not_approved", Detail: "approval requested", RequestID: row.ID, PageURL: b.requestLink(row.ID)}
			if found {
				resp.Word, resp.Detail = "scope_changed", "the manifest's github entry differs from the approved scope; approval requested"
			}
			return resp
		}
		if !holding {
			b.takeWaitSlot(caller.Remote)
			holding = true
		}
		held, heldID = b.addWaiter(row), row.ID
		b.mu.Unlock()
		if res := b.waitFor(ctx, time.Until(end), row, held); res.Word != "" {
			if found && res.Word == "not_approved" {
				res.Word = "scope_changed"
			}
			return res
		}
		b.releaseWaiter(heldID, held)
		held = nil
	}
}

// ghServe answers with the project's daily token for an approved scope. The
// value goes into this response's Values and nowhere else; the audit event
// names the token by its record ID. The remote mapping and the token's
// standing are checked again after the mint, which may take seconds, so a
// removal or a lock that lands meanwhile is honoured.
func (b *broker) ghServe(ctx context.Context, caller audit.Caller, entry config.Remote, a store.GHScopeApproval) rpc.Resp {
	s, err := b.gh.Daily(ctx, a)
	if err != nil {
		return ghFailure(err)
	}
	return b.ghDeliver(ctx, caller, entry, a.Project, a.Minter, "", s)
}

// ghDeliver hands a served token to the caller once its audit record is
// written, like a secret or a signature. Its record stays, so a later
// request reuses it.
func (b *broker) ghDeliver(ctx context.Context, caller audit.Caller, entry config.Remote, project, minter, change string, s ghmint.Served) rpc.Resp {
	b.mu.Lock()
	revoked := b.remoteRevoked(entry)
	b.mu.Unlock()
	rec, current := b.ghCurrent(s.RecordID)
	switch {
	case revoked:
		return errRemoteRevoked()
	case ctx.Err() != nil:
		return failure("unavailable", "connection closed")
	case !current:
		return failure("locked", "the GitHub token was locked or its window ended")
	}
	mode := ghmint.ModeDaily
	if change != "" {
		mode = ghmint.ModeChange
	}
	g := &audit.GH{TokenID: s.RecordID, Minter: minter, Scope: rec.Scope, Change: change, Mode: mode, Expires: s.ExpiresAt}
	ghmint.ScopeAudit(g, rec.Canonical)
	if err := b.writeAudit(audit.Event{Type: "gh-serve", Result: "ok", Caller: &caller, Project: project, GH: g}); err != nil {
		log.Printf("opgate audit: %v", err)
		return internal()
	}
	mc, _ := b.ghMinter(minter)
	return rpc.Resp{OK: true, Values: map[string]string{
		"token": s.Token, "expires_at": s.ExpiresAt.UTC().Format(time.RFC3339), "account": mc.Account,
	}}
}

// ghCurrent returns a token's record while it may still be served: not
// being revoked or replaced, and still within its arm or change.
func (b *broker) ghCurrent(recordID string) (store.GHToken, bool) {
	toks := b.gh.Snapshot().Tokens
	if i := slices.IndexFunc(toks, func(t store.GHToken) bool { return t.ID == recordID && !t.Revoking }); i >= 0 {
		return toks[i], true
	}
	return store.GHToken{}, false
}

// ghStatus lists the live GitHub tokens minted for origin (a remote's name,
// "" for this host): a caller sees its own, never another's. Values are
// never in the records. configured is false when no minter is set up.
func (b *broker) ghStatus(origin, bind string) (configured bool, fallback string, out []rpc.GHStatus) {
	cfg := b.ghCfg.Load()
	if !cfg.Active() {
		return false, "", nil
	}
	for _, t := range b.gh.Snapshot().Tokens {
		if t.Origin != origin || t.OriginBind != bind {
			continue
		}
		out = append(out, rpc.GHStatus{Kind: t.Mode, Project: strings.TrimPrefix(t.Project, "remote:"+origin+":"), Change: t.Change,
			Minter: t.Minter, Expires: t.ExpiresAt, Until: t.WindowEnd})
	}
	slices.SortStableFunc(out, func(x, y rpc.GHStatus) int { return x.Until.Compare(y.Until) })
	return true, cfg.HelperFallback, out
}

// checkGHMinters refuses a config that removes a minter, or re-points it
// (another client ID, installation or account), while a token minted
// through it is live: its revoke needs only the token, but serving and
// re-minting under a moved minter would hand out another installation's
// tokens under the old approvals. Lock gh first.
func checkGHMinters(old, next *config.GitHub, st store.GHState) error {
	if old == nil {
		return nil
	}
	for _, name := range slices.Sorted(maps.Keys(old.Minters)) {
		o := old.Minters[name]
		var n config.GHMinter
		ok := false
		if next != nil {
			n, ok = next.Minters[name]
		}
		if ok && n.ClientID == o.ClientID && n.InstallationID == o.InstallationID && strings.EqualFold(n.Account, o.Account) {
			continue
		}
		live := 0
		for _, t := range st.Tokens {
			if t.Minter == name {
				live++
			}
		}
		if live == 0 {
			continue
		}
		verb := "removes"
		if ok {
			verb = "changes the client ID, installation or account of"
		}
		return fmt.Errorf("the config %s GitHub minter %q while %d of its tokens are live; run opgate lock gh first", verb, name, live)
	}
	return nil
}
