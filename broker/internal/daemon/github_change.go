package daemon

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/ghmint"
	"github.com/dszp/agent-gate/broker/internal/ghscope"
	"github.com/dszp/agent-gate/broker/internal/manifest"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// ghMaxScope bounds the scope a gh-request reads from stdin.
const ghMaxScope = 16 << 10

// ghRequestOp queues a GitHub per-change token request: Args are the minter
// ("" to take the one the scope names) and the window in whole hours (""
// for the configured default); the scope is in Stdin. Inside a project the
// change is bound to the project; outside any project it is bound to the
// caller (ghNoProjectKey), and the row says so. Permissions no change may
// hold are refused before anything is queued. It answers at once with the
// request ID: the agent learns the decision with opgate wait.
//
// ev is the refusal event Handle writes if this refuses; it is given the
// minter and the complete scope as soon as they are known.
func (b *broker) ghRequestOp(caller audit.Caller, entry config.Remote, req rpc.Req, p *manifest.Project, ev *audit.Event) rpc.Resp {
	if len(req.Args) != 2 {
		return failure(rpc.WordBadRequest, "gh-request takes a minter and a number of hours")
	}
	if len(req.Stdin) > ghMaxScope {
		return failure(rpc.WordBadRequest, "the scope exceeds 16 KiB")
	}
	minter, hoursArg := req.Args[0], req.Args[1]
	cfg := b.ghCfg.Load()
	if !cfg.Active() {
		return failure("not_found", "GitHub is not configured")
	}
	s, err := ghscope.Parse(req.Stdin)
	if err != nil {
		return ghFailure(err)
	}
	switch {
	case minter == "" && s.Minter == "":
		return failure(rpc.WordBadRequest, "name a minter with --minter or in the scope")
	case minter == "":
		minter = s.Minter
	case s.Minter != "" && s.Minter != minter:
		return failure(rpc.WordBadRequest, "scope minter differs from --minter")
	}
	if _, ok := cfg.Minters[minter]; !ok {
		return failure("not_found", fmt.Sprintf("no GitHub minter %q", minter))
	}
	s.Minter = minter
	ev.GH = ghRequestedAudit(s, ghmint.ModeChange)
	window, res := ghChangeHours(hoursArg, cfg)
	if res.Word != "" {
		return res
	}
	if err := s.ForChange(); err != nil {
		return ghFailure(err)
	}
	canonical := s.Canonical()
	digest := ghscope.ChangeDigest(canonical, minter, window)
	key, noProject := ghNoProjectKey(caller), true
	if p != nil {
		key, noProject = p.Root, false
	}
	denyKey := remoteDenyKey(caller.Remote, "gh-change:"+digest)
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case strings.TrimSpace(req.Reason) == "":
		return failure("no_reason", "a reason is required")
	case time.Now().Before(b.store.DeniedUntil(key, denyKey)):
		return failure("not_approved", "recently denied")
	case b.remoteRevoked(entry):
		return errRemoteRevoked()
	}
	// Sensitive: a token grant is shown and sorted like a sensitive request.
	row, err := b.store.AddPending(store.Pending{Kind: store.KindGHChange, Project: key, GHMinter: minter, GHScope: canonical,
		GHWindow: window, GHNoProject: noProject, Digest: digest, Origin: caller.Remote, OriginBind: originBind(entry), Reason: req.Reason, DenyKey: denyKey, Sensitive: true})
	if err != nil {
		if errors.Is(err, store.ErrPendingFull) {
			return failure("unavailable", "approval queue is full")
		}
		return internal()
	}
	b.scheduleDisplay(false)
	b.notify(row, false)
	return rpc.Resp{Word: "not_approved", Detail: "approval requested; learn the decision with opgate wait " + row.ID,
		RequestID: row.ID, PageURL: b.requestLink(row.ID)}
}

// ghChangeHours reads a change's window: whole hours from 1 to the
// configured maximum, or the configured default when none was given.
func ghChangeHours(arg string, cfg *config.GitHub) (time.Duration, rpc.Resp) {
	if arg == "" {
		return cfg.ChangeDefault, rpc.Resp{}
	}
	maxHours := int(cfg.ChangeMax / time.Hour)
	n, err := strconv.Atoi(arg)
	if err != nil || n < 1 || n > maxHours || strconv.Itoa(n) != arg {
		return 0, failure(rpc.WordBadRequest, fmt.Sprintf("--hours must be 1 to %d", maxHours))
	}
	return time.Duration(n) * time.Hour, rpc.Resp{}
}

// ghChangeFor finds the one live change of key that reaches repo, for the
// credential helper, which cannot name one. None gives ""; more than one is
// refused, and the caller names the change with OPGATE_GH_CHANGE.
func (b *broker) ghChangeFor(key, repo string) (string, rpc.Resp) {
	var found []string
	for _, c := range b.gh.Snapshot().Changes {
		if c.Project != key {
			continue
		}
		s, err := ghscope.Parse(c.Scope)
		if err != nil || b.ghRepoCheck(c.Minter, s, repo).Word != "" {
			continue
		}
		found = append(found, c.ID)
	}
	switch len(found) {
	case 0:
		return "", rpc.Resp{}
	case 1:
		return found[0], rpc.Resp{}
	}
	return "", failure("ambiguous", fmt.Sprintf("%d GitHub changes reach %s; set OPGATE_GH_CHANGE to one of %s",
		len(found), repo, strings.Join(found, ", ")))
}

// ghChangeOp serves change id's token to the caller it is bound to: the
// project that asked, or for a change asked outside any project, the same
// user on the same machine. Anyone else is told the change does not exist.
// With repo set (the credential helper) the change must reach it. The
// remote mapping and the token's standing are checked again after a mint,
// which may take seconds.
func (b *broker) ghChangeOp(ctx context.Context, caller audit.Caller, entry config.Remote, id, key, repo string, ev *audit.Event) rpc.Resp {
	notFound := failure("not_found", "no such GitHub change for this caller")
	if !changeIDRe.MatchString(id) {
		return notFound
	}
	b.mu.Lock()
	revoked := b.remoteRevoked(entry)
	b.mu.Unlock()
	if revoked {
		return errRemoteRevoked()
	}
	var c store.GHChange
	found := false
	for _, x := range b.store.GH().Changes {
		if x.ID == id && x.Project == key {
			c, found = x, true
		}
	}
	if !found {
		return notFound
	}
	// Only now, for the caller the change is bound to: another caller
	// learns nothing about it, not even from the audit log.
	ev.GH = &audit.GH{Minter: c.Minter, Change: id, Mode: ghmint.ModeChange}
	ghmint.ScopeAudit(ev.GH, c.Scope)
	if c.OriginBind != originBind(entry) {
		return failure("locked", "the GitHub change "+id+" was approved for another machine configured under this remote's name; request it again")
	}
	if repo != "" {
		s, err := ghscope.Parse(c.Scope)
		if err != nil {
			return internal()
		}
		if res := b.ghRepoCheck(c.Minter, s, repo); res.Word != "" {
			return res
		}
	}
	s, err := b.gh.Change(ctx, id, key)
	if err != nil {
		return ghFailure(err)
	}
	return b.ghDeliver(ctx, caller, entry, key, c.Minter, id, s)
}
