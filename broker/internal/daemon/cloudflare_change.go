package daemon

import (
	"context"
	"errors"
	"fmt"
	"log"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/cfapi"
	"github.com/dszp/agent-gate/broker/internal/cfmint"
	"github.com/dszp/agent-gate/broker/internal/cfscope"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/manifest"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// cfRequestOp queues a per-change token request: Args are the minter
// (--minter, which wins over any minter the scope names, ruling F4) and the
// lifetime in whole hours ("" for the configured default, ruling F19); the
// scope is in Stdin. The caller's project key is what the token is bound
// to, so a manifest is required. Every refusal a project scope gets before
// it is queued applies here too. It answers at once with the request ID,
// whatever --wait says: the agent learns the decision with opgate wait.
func (b *broker) cfRequestOp(caller audit.Caller, entry config.Remote, req rpc.Req, p *manifest.Project) rpc.Resp {
	if p == nil {
		return failure("no_manifest", "cf request needs a project")
	}
	if len(req.Args) != 2 {
		return failure(rpc.WordBadRequest, "cf-request takes a minter and a number of hours")
	}
	minter, hoursArg := req.Args[0], req.Args[1]
	b.mu.Lock()
	defer b.mu.Unlock()
	cfg := b.items.Cloudflare
	if !cfg.Active() {
		return failure("not_found", "Cloudflare is not configured")
	}
	mc, ok := cfg.Minters[minter]
	if !ok {
		return failure("not_found", fmt.Sprintf("no Cloudflare minter %q", minter))
	}
	lifetime, res := changeHours(hoursArg, cfg)
	if res.Word != "" {
		return res
	}
	s, err := cfscope.Parse(req.Stdin)
	if err != nil {
		return cfFailure(err)
	}
	if s.Minter != "" && s.Minter != minter {
		return failure(rpc.WordBadRequest, "scope minter differs from --minter")
	}
	s.Minter = minter
	if s, err = s.ForChange(cfapi.Kind(mc.Kind), mc.AccountID); err != nil {
		return cfFailure(err)
	}
	if res := b.checkCFScope(s); res.Word != "" {
		return res
	}
	canonical := s.Canonical()
	digest := cfscope.ChangeDigest(canonical, minter, lifetime)
	denyKey := remoteDenyKey(caller.Remote, "cf-change:"+digest)
	switch {
	case strings.TrimSpace(req.Reason) == "":
		return failure("no_reason", "a reason is required")
	case time.Now().Before(b.store.DeniedUntil(p.Root, denyKey)):
		return failure("not_approved", "recently denied")
	case b.remoteRevoked(entry):
		return errRemoteRevoked()
	}
	// Sensitive: a token grant is shown and sorted like a sensitive request.
	row, err := b.store.AddPending(store.Pending{Kind: store.KindCFChange, Project: p.Root, CFMinter: minter, CFScope: canonical,
		CFLifetime: lifetime, Digest: digest, Origin: caller.Remote, Reason: req.Reason, DenyKey: denyKey, Sensitive: true})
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

// changeHours reads the requested lifetime: whole hours from 1 to the
// configured maximum, or the configured default when none was given.
func changeHours(arg string, cfg *config.Cloudflare) (time.Duration, rpc.Resp) {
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

// changeIDRe is the shape of a pending row ID. Anything else names no
// change, and is not echoed back.
var changeIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// cfChangeOp serves a per-change token to the project that asked for it.
// Another project, or a remote machine at the same path, is told the change
// does not exist. The remote mapping and the token's state are checked
// again after a mint, which may take seconds.
func (b *broker) cfChangeOp(ctx context.Context, caller audit.Caller, entry config.Remote, id string, p *manifest.Project) rpc.Resp {
	if p == nil {
		return failure("no_manifest", "cf-token needs a project")
	}
	if !changeIDRe.MatchString(id) {
		return failure("not_found", "no such Cloudflare change for this project")
	}
	b.mu.Lock()
	revoked := b.remoteRevoked(entry)
	b.mu.Unlock()
	if revoked {
		return errRemoteRevoked()
	}
	s, err := b.cf.Change(ctx, id, p.Root)
	if err != nil {
		return cfFailure(err)
	}
	b.mu.Lock()
	revoked = b.remoteRevoked(entry)
	b.mu.Unlock()
	switch {
	case revoked:
		return errRemoteRevoked()
	case ctx.Err() != nil:
		return failure("unavailable", "connection closed")
	case !b.cf.ChangeCurrent(s.RecordID):
		if b.cf.StaleIP(s.RecordID) {
			return failure("mint_failed", "this host's public IP changed; request a new change")
		}
		return failure("locked", "the Cloudflare change token was locked")
	}
	st := b.store.CF()
	var c store.CFChange
	if i := slices.IndexFunc(st.Changes, func(x store.CFChange) bool { return x.ID == id }); i >= 0 {
		c = st.Changes[i]
	}
	// The token leaves only with its audit record written; its record stays.
	if err := b.writeAudit(audit.Event{Type: "cf-serve", Result: "ok", Caller: &caller, Project: p.Root,
		CF: &audit.CF{TokenID: s.RecordID, Minter: c.Minter, Scope: cfmint.ChangeSummary(c, st.Minters[c.Minter]),
			Change: id, Mode: "change", Expires: s.Expires}}); err != nil {
		log.Printf("opgate audit: %v", err)
		return internal()
	}
	values := map[string]string{"CLOUDFLARE_API_TOKEN": s.Token}
	if s.AccountID != "" {
		// Only a scope naming one account says which account to use.
		values["CLOUDFLARE_ACCOUNT_ID"] = s.AccountID
	}
	return rpc.Resp{OK: true, Values: values}
}
