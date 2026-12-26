package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/dszp/agent-gate/broker/internal/approve"
	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/cfapi"
	"github.com/dszp/agent-gate/broker/internal/cfmint"
	"github.com/dszp/agent-gate/broker/internal/cfscope"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/manifest"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// Hold reasons the daemon gives the minter manager.
const (
	cfEnrolReason = "enrol"
	cfArmReason   = "arm-verify"
)

// cfVerifyTimeout bounds one enrolment or arm-time verification: two
// Cloudflare calls, each with its own client timeout.
const cfVerifyTimeout = 25 * time.Second

// initCF builds the Cloudflare minter manager. It runs once, from newBroker.
func (b *broker) initCF(items *config.Items) {
	b.cfAPI = cfapi.NewHTTP(cfapi.DefaultBaseURL, nil)
	b.cfCfg.Store(items.Cloudflare)
	b.cfKick = make(chan struct{}, 1)
	b.cf = cfmint.New(cfmint.Deps{
		API:    cfClient{b},
		Store:  b.store,
		Sealed: b.seal.Get,
		Config: b.cfCfg.Load,
		Arm: func() cfmint.ArmState {
			until, epoch, all := b.grants.ArmState()
			return cfmint.ArmState{Until: until, Epoch: epoch, AllEpoch: all}
		},
		Log: b.log,
		Now: time.Now,
		// Only minters with minted_ip = "egress" ever call this.
		Egress: func(ctx context.Context) (netip.Addr, error) { return cfapi.Egress(ctx, nil, cfapi.TraceURL) },
		Vault:  b.cfStoredVault,
		// Only a reconcile pass calls this, and a pass never runs under b.mu.
		ProjectToken: func(vaultID string) ([]byte, error) {
			b.mu.Lock()
			defer b.mu.Unlock()
			tok, err := b.projectToken(vaultID)
			if errors.Is(err, errNotProjectVault) {
				err = cfmint.ErrNotProjectVault
			}
			return tok, err
		},
	})
}

// cfClient forwards each call to b.cfAPI, so replacing the field (a test
// hook) takes effect without rebuilding the manager.
type cfClient struct{ b *broker }

func (c cfClient) Verify(ctx context.Context, m cfapi.Minter) (cfapi.Verified, error) {
	return c.b.cfAPI.Verify(ctx, m)
}
func (c cfClient) PermissionGroups(ctx context.Context, m cfapi.Minter) ([]cfapi.PermissionGroup, error) {
	return c.b.cfAPI.PermissionGroups(ctx, m)
}
func (c cfClient) Create(ctx context.Context, m cfapi.Minter, s cfapi.TokenSpec) (cfapi.Token, error) {
	return c.b.cfAPI.Create(ctx, m, s)
}
func (c cfClient) Get(ctx context.Context, m cfapi.Minter, id string) (cfapi.Token, error) {
	return c.b.cfAPI.Get(ctx, m, id)
}
func (c cfClient) Update(ctx context.Context, m cfapi.Minter, id string, s cfapi.TokenSpec) error {
	return c.b.cfAPI.Update(ctx, m, id, s)
}
func (c cfClient) Delete(ctx context.Context, m cfapi.Minter, id string) error {
	return c.b.cfAPI.Delete(ctx, m, id)
}
func (c cfClient) List(ctx context.Context, m cfapi.Minter) ([]cfapi.Token, error) {
	return c.b.cfAPI.List(ctx, m)
}
func (c cfClient) ZoneID(ctx context.Context, m cfapi.Minter, accountID, zone string) (string, error) {
	return c.b.cfAPI.ZoneID(ctx, m, accountID, zone)
}

// enrollCFMinter seals the minting token read from the request's input and
// verifies it. A refusal before anything is written (an unknown minter, a bad
// token, a missing or wrong approval) comes back as the second result. The
// token is only ever passed to seal.Put and read back through the manager.
// Caller holds b.mu.
func (b *broker) enrollCFMinter(req AdminRequest, redeem func() AdminResponse) (string, *AdminResponse, error) {
	name := req.Args[0]
	refuse := func(r AdminResponse) (string, *AdminResponse, error) { return "", &r, nil }
	if cf := b.items.Cloudflare; cf == nil || !hasMinter(cf, name) {
		return refuse(adminError(64, "no Cloudflare minter is configured under that name"))
	}
	input := bytes.TrimSpace(req.Input)
	if len(input) == 0 || bytes.IndexAny(input, "\x00\r\n") >= 0 {
		return refuse(adminError(64, "invalid minting token"))
	}
	defer b.lockIdle()
	var refused enrollmentRefused
	if err := b.enrollmentKey(req); errors.As(err, &refused) {
		return refuse(refused.AdminResponse)
	} else if err != nil {
		return "", nil, err
	}
	if r := redeem(); r.Code != 0 {
		return refuse(r)
	}
	if err := b.seal.Put(cfmint.SealName(name), input); err != nil {
		return "", nil, err
	}
	// The token is saved whatever verification says, so a failure is
	// reported as the minter's status, never as a failed enrolment. Reload
	// replaces any copy a hold kept from an earlier token. The network call
	// is not made here: b.mu is held. verify runs once the caller releases it.
	if err := b.cf.Reload(name, cfEnrolReason); err != nil {
		return "minter saved\nstatus: not verified (" + cfErrText(err) + ")\n", nil, nil
	}
	*req.after = func() string {
		defer b.cf.Release(name, cfEnrolReason)
		ctx, cancel := context.WithTimeout(b.ctx, cfVerifyTimeout)
		defer cancel()
		st, err := b.cf.Verify(ctx, name)
		if err != nil {
			return "status: not verified (" + cfErrText(err) + ")\n"
		}
		return cfStatusLine(st)
	}
	return "minter saved\n", nil, nil
}

func hasMinter(cf *config.Cloudflare, name string) bool {
	_, ok := cf.Minters[name]
	return ok
}

// cfStatusLine is the owner-facing result of a verification.
func cfStatusLine(st store.CFMinterStatus) string {
	out := "status: " + st.Status + "\n"
	if st.LastError != "" && st.LastError != st.Status {
		out += st.LastError + "\n"
	}
	return out
}

func cfErrText(err error) string {
	var ce *cfmint.Error
	if errors.As(err, &ce) {
		return ce.Word + ": " + ce.Detail
	}
	return "verification did not run"
}

// cfVerifyAtArm re-verifies every configured, enrolled minter at a daily arm.
// The seal is open now, so each minter is read here, under b.mu; the network
// calls run in a goroutine that holds no lock. Verify drops the minter from
// memory when it finishes, unless something holds it.
func (b *broker) cfVerifyAtArm() {
	cf := b.items.Cloudflare
	if cf == nil {
		return
	}
	for _, name := range slices.Sorted(maps.Keys(cf.Minters)) {
		if !b.seal.Has(cfmint.SealName(name)) {
			continue
		}
		if err := b.cf.Load(name, cfArmReason); err != nil {
			b.log(audit.Event{Type: "cf-minter-verify", Result: "failed", Detail: "minter " + name + " not verified at arm: " + cfErrText(err), CF: &audit.CF{Minter: name}})
			continue
		}
		b.bg.Go(func() {
			defer b.cf.Release(name, cfArmReason)
			ctx, cancel := context.WithTimeout(b.ctx, cfVerifyTimeout)
			defer cancel()
			if _, err := b.cf.Verify(ctx, name); err != nil {
				b.log(audit.Event{Type: "cf-minter-verify", Result: "failed", Detail: "minter " + name + " not verified at arm: " + cfErrText(err), CF: &audit.CF{Minter: name}})
			}
		})
	}
}

// cfServe answers a cf-token request whose manifest matches the approved
// scope with the project's daily token. The value goes into this response's
// Values and nowhere else; the audit event names the token by its ID. The
// remote mapping and the token's epochs are checked again after the mint,
// which may take seconds, so a removal or a lock that lands meanwhile is
// honoured. The caller's context bounds only its wait for another caller's
// mint; the mint itself completes and is recorded either way.
func (b *broker) cfServe(ctx context.Context, caller audit.Caller, entry config.Remote, a store.CFScopeApproval) rpc.Resp {
	s, err := b.cf.Daily(ctx, a)
	if err != nil {
		return cfFailure(err)
	}
	b.mu.Lock()
	revoked := b.remoteRevoked(entry)
	b.mu.Unlock()
	switch {
	case revoked:
		return errRemoteRevoked()
	case ctx.Err() != nil:
		return failure("unavailable", "connection closed")
	case !b.cf.Current(s.RecordID):
		if b.cf.StaleIP(s.RecordID) {
			return failure("mint_failed", "this host's public IP changed; try again")
		}
		return failure("locked", "the daily arm ended")
	}
	// The token leaves only with its audit record written, like a secret or
	// a signature. Its record stays, so a later request reuses it.
	if err := b.writeAudit(audit.Event{Type: "cf-serve", Result: "ok", Caller: &caller, Project: a.Project,
		CF: &audit.CF{TokenID: s.RecordID, Minter: a.Minter, Scope: cfmint.ScopeSummary(a, b.store.CF().Minters[a.Minter]),
			Mode: "daily", Expires: s.Expires}}); err != nil {
		log.Printf("opgate audit: %v", err)
		return internal()
	}
	return rpc.Resp{OK: true, Values: map[string]string{"CLOUDFLARE_API_TOKEN": s.Token, "CLOUDFLARE_ACCOUNT_ID": s.AccountID}}
}

// cfRequest is a project's cloudflare entry, checked and in the form an
// approval records: the account filled in, canonical bytes and their digest.
type cfRequest struct {
	scope     cfscope.Scope
	canonical []byte
	digest    string
}

// cfFailure maps a cfscope or cfmint refusal to the caller's failure word.
func cfFailure(err error) rpc.Resp {
	var se *cfscope.Error
	if errors.As(err, &se) {
		return failure(se.Word, se.Detail)
	}
	var me *cfmint.Error
	if errors.As(err, &me) {
		return failure(me.Word, me.Detail)
	}
	return internal()
}

func groupText(ref string) string { return strings.Join(strings.Fields(ref), " ") }

// placeholderZones lets queue-time checks run Resolve's group checks without
// a network call: every zone gets the same well-formed ID.
type placeholderZones struct{}

func (placeholderZones) ZoneID(context.Context, string, string) (string, error) {
	return strings.Repeat("0", 32), nil
}

// checkCFRequest parses and checks a project's cloudflare entry. Every refusal
// here happens before anything is queued: a deny-list group however it is
// written (ruling F3), a group the minter does not have, a group on a
// resource it cannot apply to. It makes no network call. Needs b.mu.
func (b *broker) checkCFRequest(p *manifest.Project) (cfRequest, rpc.Resp) {
	if len(p.Cloudflare) == 0 {
		return cfRequest{}, failure("not_found", "the manifest has no cloudflare entry")
	}
	s, err := cfscope.Parse(p.Cloudflare)
	if err != nil {
		return cfRequest{}, cfFailure(err)
	}
	cfg := b.items.Cloudflare
	var mc config.CFMinter
	if cfg != nil {
		mc = cfg.Minters[s.Minter]
	}
	if mc.Name == "" {
		return cfRequest{}, failure("not_found", fmt.Sprintf("no Cloudflare minter %q", s.Minter))
	}
	account, err := s.ForProject(cfapi.Kind(mc.Kind), mc.AccountID)
	if err != nil {
		return cfRequest{}, cfFailure(err)
	}
	s.Accounts[0].AccountID = account
	if res := b.checkCFScope(s); res.Word != "" {
		return cfRequest{}, res
	}
	return cfRequest{scope: s, canonical: s.Canonical(), digest: s.Digest()}, rpc.Resp{}
}

// checkCFScope runs the checks every Cloudflare request gets before it is
// queued, on a scope whose minter is configured and whose accounts are
// filled in: no deny-list group however it is written (ruling F3), no group
// the minter does not have, no group on a resource it cannot apply to. It
// makes no network call. Needs b.mu.
func (b *broker) checkCFScope(s cfscope.Scope) rpc.Resp {
	cfg := b.items.Cloudflare
	refs := s.Refs()
	denied := func(ref string) rpc.Resp {
		return failure(cfscope.WordDenied, fmt.Sprintf("permission group %q is never granted", groupText(ref)))
	}
	for _, ref := range refs {
		if cfscope.DeniedByName(ref, cfg.Deny) {
			return denied(ref)
		}
	}
	st := b.store.CF().Minters[s.Minter]
	if len(st.Groups) == 0 {
		// No group list to look an ID up in: only names opgate knows can
		// be taken at face value.
		for _, ref := range refs {
			if !cfscope.KnownName(ref) {
				return failure(cfscope.WordUnsupported, fmt.Sprintf("permission group %q can't be checked: minter not verified yet", groupText(ref)))
			}
		}
		return rpc.Resp{}
	}
	groups := cfmint.GroupsOf(st)
	d, err := cfscope.NewDenier(groups, cfg.Deny, cfapi.Kind(cfg.Minters[s.Minter].Kind))
	if err != nil {
		return failure(cfscope.WordUnsupported, "minter "+s.Minter+" cannot be used: "+err.Error())
	}
	for _, ref := range refs {
		if d.DeniedRef(ref) {
			return denied(ref)
		}
	}
	for _, l := range cfscope.Lines(s, groups) {
		if !l.Unresolved && d.DeniedRef(l.Group) {
			return denied(l.Group)
		}
	}
	if _, err := cfscope.Resolve(context.Background(), s, groups, d, placeholderZones{}); err != nil {
		return cfFailure(err)
	}
	return rpc.Resp{}
}

// checkCFMinters refuses a config that removes a minter, or changes its
// kind or account, in a way that strands what opgate keeps: a token record,
// an approved scope, a per-change request neither locked nor ended, or a
// stored item still to delete. Those tokens are deleted
// through the minter as configured: without it they would never be, and
// through a minter moved to another account a delete would answer not
// found, which counts as done. A broker that starts with such a config is
// flagged instead (cfFlagMinters).
func checkCFMinters(old, next *config.Cloudflare, st store.CFState, now time.Time) error {
	if old == nil {
		return nil
	}
	for _, name := range slices.Sorted(maps.Keys(old.Minters)) {
		o := old.Minters[name]
		var n config.CFMinter
		ok := false
		if next != nil {
			n, ok = next.Minters[name]
		}
		if ok && n.Kind == o.Kind && n.AccountID == o.AccountID {
			continue
		}
		// Removed: everything that names it is stranded. Moved or of
		// another kind: what the new form would not reach, and what
		// cannot be placed (cfmint.MinterMismatch, strict). Moving it
		// back to the form its records were made with is allowed.
		u := cfmint.MinterUses(st, name, now)
		if ok {
			u = cfmint.MinterMismatch(st, name, n, now, true)
		}
		if !u.Any() {
			continue
		}
		verb := "removes"
		if ok {
			verb = "changes the kind or account of"
		}
		return fmt.Errorf("the config %s Cloudflare minter %q while %s uses it; revoke or lock what uses it first", verb, name, u.What())
	}
	return nil
}

// cfFlagMinters runs at startup, where a config that checkCFMinters would
// refuse cannot be: refusing to start would block every secret, not just
// Cloudflare. Each minter the records need but the config lacks, or that
// now names another account, gets one cf-minter-missing event with what
// uses it, by count; the page shows it while it lasts. Token records from
// before the minter's kind and account were recorded get them first. The records are
// kept: a missing minter's tokens wait for cleanup, and a moved one's
// deletes are not sent (cfmint deleteOne).
func (b *broker) cfFlagMinters() {
	b.cf.BackfillTokens()
	for _, p := range cfmint.MinterProblems(b.cfCfg.Load(), b.store.CF(), time.Now()) {
		detail := p.Use.String() + " use this minter, which the config no longer has"
		if !p.Missing {
			detail = p.Use.String() + " were made under another kind or account than this minter has now"
		}
		b.log(audit.Event{Type: "cf-minter-missing", Result: "flagged", Detail: detail, CF: &audit.CF{Minter: p.Minter}})
	}
}

// cfApproval returns the project's approved scope, if any. Needs b.mu.
func (b *broker) cfApproval(project string) (store.CFScopeApproval, bool) {
	for _, a := range b.store.CF().Scopes {
		if a.Project == project {
			return a, true
		}
	}
	return store.CFScopeApproval{}, false
}

// cfTokenOp serves a project's Cloudflare deploy token, or with Args
// ["change", id] a per-change token (cfChangeOp). A manifest whose
// cloudflare entry matches the approved scope goes on to the mint; anything
// else queues a cf-scope row for the owner, answered not_approved (no
// approval yet) or scope_changed (the entry differs from the approval, which
// keeps working until a new one replaces it). --wait waits on that row.
func (b *broker) cfTokenOp(ctx context.Context, caller audit.Caller, entry config.Remote, req rpc.Req, p *manifest.Project) rpc.Resp {
	if len(req.Args) == 2 && req.Args[0] == "change" {
		return b.cfChangeOp(ctx, caller, entry, req.Args[1], p)
	}
	if len(req.Args) != 0 {
		return failure("unsupported", "cf-token takes no arguments, or change and a request ID")
	}
	if p == nil {
		return failure("no_manifest", "cf-token needs a project")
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
		r, res := b.checkCFRequest(p)
		if res.Word != "" {
			b.mu.Unlock()
			return res
		}
		approved, found := b.cfApproval(p.Root)
		if found && approved.Digest == r.digest {
			revoked := b.remoteRevoked(entry)
			b.mu.Unlock()
			switch {
			case revoked:
				return errRemoteRevoked()
			case approved.Mode == "stored":
				// opgate holds no value to serve: the token is in the
				// project vault, served like any other secret ref.
				return failure("unsupported", "stored mode: list the token's ref in secrets and use opgate run")
			}
			return b.cfServe(ctx, caller, entry, approved)
		}
		denyKey := remoteDenyKey(caller.Remote, "cf:"+p.Root)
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
		pending := store.Pending{Kind: store.KindCFScope, Project: p.Root, CFMinter: r.scope.Minter, CFScope: r.canonical,
			Digest: r.digest, Origin: caller.Remote, Reason: req.Reason, DenyKey: denyKey, Sensitive: true}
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
				resp.Word, resp.Detail = "scope_changed", "the manifest's cloudflare entry differs from the approved scope; approval requested"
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

// cfApproved is one Cloudflare decision checked and resolved at approval
// time, ready to record.
type cfApproved struct {
	d        approve.CFDecision
	origin   string
	account  string
	scope    []byte
	policies json.RawMessage
	summary  string
}

// cfZones resolves zones through one held minter.
type cfZones struct {
	b      *broker
	minter string
}

func (z cfZones) ZoneID(ctx context.Context, accountID, zone string) (string, error) {
	return z.b.cf.ZoneID(ctx, z.minter, accountID, zone)
}

// cfRefusal is an approval refusal the page shows: the failure word and why.
func cfRefusal(err error) error {
	var se *cfscope.Error
	if errors.As(err, &se) {
		return errors.New(se.Word + ": " + se.Detail)
	}
	var me *cfmint.Error
	if errors.As(err, &me) {
		return errors.New(me.Word + ": " + me.Detail)
	}
	return errors.New("mint_failed: the scope could not be resolved")
}

var errCFChanged = errors.New("a Cloudflare request changed; reload")

// cfUpdate writes the Cloudflare state. A test replaces it to make the
// write fail.
var cfUpdate = func(s *store.Store, f func(*store.CFState) error) error { return s.UpdateCF(f) }

// prepareCF checks and resolves every Cloudflare decision in the plan. It
// runs under b.mu inside the approval's budget, with the seal open: this is
// the one place a Cloudflare call may run under b.mu (approval-time
// resolution). Each minter is held for the length of the call and released
// on return. Any refusal refuses the whole approval; nothing is recorded.
func (b *broker) prepareCF(ctx context.Context, plan *applyPlan) error {
	if len(plan.p.CF) == 0 {
		return nil
	}
	cfg := b.items.Cloudflare
	if cfg == nil {
		return errors.New("Cloudflare is not configured")
	}
	held := map[string]string{}
	defer func() {
		for minter, reason := range held {
			b.cf.Release(minter, reason)
		}
	}()
	// One scope decision per project: two would leave the stored scope to
	// whichever was recorded last. Change decisions are recorded apart, by
	// row, so any number of them may sit beside a project's scope decision.
	projects := map[string]bool{}
	for _, d := range plan.p.CF {
		if d.Kind != "scope" {
			continue
		}
		if projects[d.Project] {
			return errors.New("approve one Cloudflare scope per project at a time")
		}
		projects[d.Project] = true
	}
	for _, d := range plan.p.CF {
		row := plan.rows[d.ID]
		var (
			s       cfscope.Scope
			account string
			err     error
		)
		switch d.Kind {
		case "scope":
			s, account, err = checkScopeDecision(cfg, d, row)
			if err == nil && d.Mode == "stored" {
				_, err = b.projectVault(d.Vault)
			}
		case "change":
			s, account, err = checkChangeDecision(cfg, d, row)
		default:
			err = errCFChanged
		}
		if err != nil {
			return err
		}
		if _, ok := held[d.Minter]; !ok {
			// Hold reasons are a set: the row ID keeps this one ours.
			reason := "approve " + d.ID
			if err := b.cf.Load(d.Minter, reason); err != nil {
				return cfRefusal(err)
			}
			held[d.Minter] = reason
		}
		st := b.store.CF().Minters[d.Minter]
		if len(st.Groups) == 0 {
			if st, err = b.cf.Verify(ctx, d.Minter); err != nil {
				return cfRefusal(err)
			}
		}
		if st.Status != "active" {
			return fmt.Errorf("Cloudflare minter %s is not verified: %s", d.Minter, st.Status)
		}
		// One group snapshot for the deny list, the lines and the policies.
		groups := cfmint.GroupsOf(st)
		den, err := cfscope.NewDenier(groups, cfg.Deny, cfapi.Kind(cfg.Minters[d.Minter].Kind))
		if err != nil {
			return fmt.Errorf("Cloudflare minter %s cannot be used: %v", d.Minter, err)
		}
		lines := cfscope.Lines(s, groups)
		for _, l := range lines {
			if l.Unresolved {
				return fmt.Errorf("scope_unsupported: minter %s has no permission group %s", d.Minter, l.Group)
			}
		}
		policies, err := cfscope.Resolve(ctx, s, groups, den, cfZones{b, d.Minter})
		if err != nil {
			if ctx.Err() != nil {
				return errBudget
			}
			return cfRefusal(err)
		}
		pj, err := json.Marshal(policies)
		if err != nil {
			return err
		}
		plan.cf = append(plan.cf, cfApproved{d: d, origin: row.Origin, account: account, scope: s.Canonical(), policies: pj, summary: cfscope.Summary(lines)})
	}
	return nil
}

// checkScopeDecision checks a project scope decision against its row and
// returns the scope and its one account.
func checkScopeDecision(cfg *config.Cloudflare, d approve.CFDecision, row store.Pending) (cfscope.Scope, string, error) {
	if row.Kind != store.KindCFScope || row.Project != d.Project || row.CFMinter != d.Minter || row.Digest != d.Digest {
		return cfscope.Scope{}, "", errCFChanged
	}
	switch d.Mode {
	case "daily":
		if d.Vault != "" || d.Lifetime != 0 {
			return cfscope.Scope{}, "", errors.New("daily mode takes no vault and no lifetime")
		}
	case "stored":
		const day = 24 * time.Hour
		if d.Lifetime < day || d.Lifetime%day != 0 || d.Lifetime > cfg.StoredMax {
			return cfscope.Scope{}, "", fmt.Errorf("a stored token's lifetime must be whole days from 1d to %dd", cfg.StoredMax/day)
		}
	default:
		return cfscope.Scope{}, "", errors.New("choose daily or stored mode")
	}
	s, err := cfscope.Parse(row.CFScope)
	if err != nil || s.Digest() != d.Digest || s.Minter != d.Minter {
		return cfscope.Scope{}, "", errCFChanged
	}
	mc, ok := cfg.Minters[d.Minter]
	if !ok {
		return cfscope.Scope{}, "", fmt.Errorf("no Cloudflare minter %q is configured", d.Minter)
	}
	account, err := s.ForProject(cfapi.Kind(mc.Kind), mc.AccountID)
	if err != nil {
		return cfscope.Scope{}, "", cfRefusal(err)
	}
	if account != s.Accounts[0].AccountID {
		return cfscope.Scope{}, "", errors.New("scope_unsupported: the scope's account is not the minter's")
	}
	return s, account, nil
}

// checkChangeDecision checks a per-change decision against its row: the
// scope and minter shown, and a lifetime the owner may only shorten. It
// returns the scope and its account when it names exactly one.
func checkChangeDecision(cfg *config.Cloudflare, d approve.CFDecision, row store.Pending) (cfscope.Scope, string, error) {
	if row.Kind != store.KindCFChange || row.Project != d.Project || row.CFMinter != d.Minter || row.Digest != d.Digest {
		return cfscope.Scope{}, "", errCFChanged
	}
	if d.Mode != "" || d.Vault != "" {
		return cfscope.Scope{}, "", errors.New("a Cloudflare change takes no mode")
	}
	if d.Lifetime < time.Hour || d.Lifetime%time.Hour != 0 || d.Lifetime > row.CFLifetime || d.Lifetime > cfg.ChangeMax {
		return cfscope.Scope{}, "", fmt.Errorf("the change's lifetime must be whole hours from 1h to %dh", min(row.CFLifetime, cfg.ChangeMax)/time.Hour)
	}
	s, err := cfscope.Parse(row.CFScope)
	if err != nil || s.Minter != d.Minter || cfscope.ChangeDigest(s.Canonical(), d.Minter, row.CFLifetime) != d.Digest {
		return cfscope.Scope{}, "", errCFChanged
	}
	mc, ok := cfg.Minters[d.Minter]
	if !ok {
		return cfscope.Scope{}, "", fmt.Errorf("no Cloudflare minter %q is configured", d.Minter)
	}
	filled, err := s.ForChange(cfapi.Kind(mc.Kind), mc.AccountID)
	if err != nil {
		return cfscope.Scope{}, "", cfRefusal(err)
	}
	if !bytes.Equal(filled.Canonical(), s.Canonical()) {
		return cfscope.Scope{}, "", errors.New("scope_unsupported: the scope's accounts are not the minter's")
	}
	account := ""
	if len(s.Accounts) == 1 {
		account = s.Accounts[0].AccountID
	}
	return s, account, nil
}

// checkCFRevoke refuses a revoke naming a project with no approved scope. It
// changes nothing: commitCF removes the approvals (ruling F8). Needs b.mu.
func (b *broker) checkCFRevoke(projects []string) error {
	for _, project := range projects {
		if _, ok := b.cfApproval(project); !ok {
			return errors.New("a Cloudflare approval no longer exists; reload")
		}
	}
	return nil
}

// revokesStored reports whether a revoke names a stored-mode approval.
// Needs b.mu.
func (b *broker) revokesStored(projects []string) bool {
	for _, project := range projects {
		if a, ok := b.cfApproval(project); ok && a.Mode == "stored" {
			return true
		}
	}
	return false
}

// markDaily marks every daily token of project for deletion, so serving
// stops at once and the cf worker deletes them (ruling F9). It reports
// whether it marked any.
func markDaily(s *store.CFState, project string) bool {
	marked := false
	for i := range s.Tokens {
		t := &s.Tokens[i]
		if t.Project == project && t.Mode == "daily" && !t.Deleting {
			t.Deleting, marked = true, true
		}
	}
	return marked
}

// markStored marks every live stored token of project for deletion and
// returns them. It runs when the approval they were minted from is revoked or
// replaced by one that differs in scope, minter or vault, or leaves stored
// mode: in the same write, so the old, possibly wider token never outlives
// the decision, even if the new mint fails.
func markStored(s *store.CFState, project string) []store.CFToken {
	var out []store.CFToken
	for i := range s.Tokens {
		if t := &s.Tokens[i]; t.Project == project && t.Mode == "stored" && !t.Deleting {
			t.Deleting = true
			out = append(out, *t)
		}
	}
	return out
}

// cfItemGone is a stored item that no approval refers to any more; revoked
// when its approval was revoked rather than replaced.
type cfItemGone struct {
	project, minter, vault, item string
	revoked                      bool
}

// commitCF records the plan's Cloudflare decisions: each approved scope
// replaces the project's previous one, each approved change is recorded and
// its token minted in the background, and each revoke removes a scope. A scope
// that is replaced or revoked marks the project's daily tokens for deletion,
// so a narrower scope takes effect at once. It runs under b.mu after the
// final budget check and makes no network call.
func (b *broker) commitCF(plan *applyPlan) error {
	if len(plan.cf) == 0 && len(plan.p.CFRevoke) == 0 {
		return nil
	}
	now := time.Now().UTC()
	_, _, allEpoch := b.grants.ArmState()
	var events []audit.Event
	var changes []store.CFChange
	var stored []cfStoredStart
	var storedGone []store.CFToken
	var itemsGone []cfItemGone
	marked := false
	err := cfUpdate(b.store, func(s *store.CFState) error {
		events, changes, stored, storedGone, itemsGone, marked = nil, nil, nil, nil, nil, false
		// dropStored ends prev's stored token, and its item unless keepItem.
		dropStored := func(prev store.CFScopeApproval, keepItem, revoked bool) {
			if prev.Mode != "stored" {
				return
			}
			storedGone = append(storedGone, markStored(s, prev.Project)...)
			if !keepItem && prev.StoredItem != "" {
				itemsGone = append(itemsGone, cfItemGone{prev.Project, prev.Minter, prev.Vault, prev.StoredItem, revoked})
			}
		}
		for _, a := range plan.cf {
			if a.d.Kind == "change" {
				c := store.CFChange{ID: a.d.ID, Project: a.d.Project, Origin: a.origin, Minter: a.d.Minter, Digest: a.d.Digest,
					AccountID: a.account, Scope: a.scope, Policies: a.policies, Lifetime: a.d.Lifetime, ApprovedAt: now,
					Until: now.Add(a.d.Lifetime).Truncate(time.Second), Passkey: plan.pk.ID, AllEpoch: allEpoch}
				s.Changes = append(s.Changes, c)
				changes = append(changes, c)
				events = append(events, audit.Event{Type: "cf-scope-approve", Result: "ok", Passkey: plan.pk.ID, Project: a.d.Project,
					Detail: a.d.ID, CF: &audit.CF{Minter: a.d.Minter, Scope: a.summary, Change: a.d.ID, Mode: "change", Expires: c.Until}})
				continue
			}
			item, itemToken, rewrite := "", "", false
			if i := slices.IndexFunc(s.Scopes, func(x store.CFScopeApproval) bool { return x.Project == a.d.Project }); i >= 0 {
				prev := s.Scopes[i]
				// A daily token outlives neither a new scope nor a move to
				// stored mode.
				if (prev.Digest != a.d.Digest || a.d.Mode != "daily") && markDaily(s, a.d.Project) {
					marked = true
				}
				// The same vault keeps its item: the new token is written
				// over the old one. The old token goes now unless the new
				// approval is the same scope, minter and vault, with a
				// lifetime no shorter; then the new mint retires it once
				// its own token is written, and an unclear write still to
				// redo stays marked for the pass.
				sameVault := prev.Mode == "stored" && a.d.Mode == "stored" && prev.Vault == a.d.Vault
				if sameVault {
					item, itemToken = prev.StoredItem, prev.StoredToken
				}
				if !sameVault || prev.Digest != a.d.Digest || prev.Minter != a.d.Minter || a.d.Lifetime < prev.Lifetime {
					dropStored(prev, sameVault, false)
				} else {
					rewrite = prev.StoredRewrite
				}
				s.Scopes = slices.Delete(s.Scopes, i, i+1)
			}
			approved := store.CFScopeApproval{
				Project: a.d.Project, Origin: a.origin, Minter: a.d.Minter, Digest: a.d.Digest, AccountID: a.account,
				Mode: a.d.Mode, Scope: a.scope, Policies: a.policies, ApprovedAt: now, Passkey: plan.pk.ID,
			}
			event := &audit.CF{Minter: a.d.Minter, Scope: a.summary, Mode: a.d.Mode}
			if a.d.Mode == "stored" {
				approved.Vault, approved.Lifetime, approved.StoredItem, approved.StoredToken = a.d.Vault, a.d.Lifetime, item, itemToken
				approved.StoredRewrite = rewrite
				event.Vault, event.Item, event.Expires = a.d.Vault, item, now.Add(a.d.Lifetime)
				stored = append(stored, cfStoredStart{row: a.d.ID, approval: approved})
			}
			s.Scopes = append(s.Scopes, approved)
			events = append(events, audit.Event{Type: "cf-scope-approve", Result: "ok", Passkey: plan.pk.ID, Project: a.d.Project,
				Detail: a.d.ID, CF: event})
		}
		for _, project := range plan.p.CFRevoke {
			i := slices.IndexFunc(s.Scopes, func(x store.CFScopeApproval) bool { return x.Project == project })
			if i < 0 {
				return errors.New("a Cloudflare approval no longer exists; reload")
			}
			old := s.Scopes[i]
			s.Scopes = slices.Delete(s.Scopes, i, i+1)
			if markDaily(s, project) {
				marked = true
			}
			dropStored(old, false, true)
			events = append(events, audit.Event{Type: "cf-scope-revoke", Result: "ok", Passkey: plan.pk.ID, Project: project,
				CF: &audit.CF{Minter: old.Minter, Scope: cfmint.ScopeSummary(old, s.Minters[old.Minter]), Mode: old.Mode}})
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, e := range events {
		b.log(e)
	}
	// A marked stored token is deleted by the next pass, through a minter
	// in memory: held now, while the seal may be open, under the token's
	// own reason, which the delete releases. With the seal closed the
	// record waits for cleanup at the next opening.
	for _, t := range storedGone {
		_ = b.cf.Load(t.Minter, cfmint.TokenReason(t.ID))
	}
	if marked || len(storedGone) > 0 {
		b.kickCF()
	}
	for _, g := range itemsGone {
		b.startItemDelete(g)
	}
	for _, c := range changes {
		// Held only now that the change is recorded, while the seal is
		// still open: the minter stays in memory until the change ends,
		// so a failed mint can be retried with the seal closed (F17).
		if err := b.cf.Load(c.Minter, cfmint.ChangeReason(c.ID)); err != nil {
			b.log(audit.Event{Type: "cf-mint", Result: "failed", Project: c.Project, Detail: "the minter could not be held: " + cfErrText(err),
				CF: &audit.CF{Minter: c.Minter, Change: c.ID, Mode: "change", Expires: c.Until}})
		}
		// The mint makes network calls: it runs outside b.mu, and records
		// its own result (cf-mint, or MintError on the change).
		id := c.ID
		b.bg.Go(func() { b.mintChange(id) })
	}
	for _, st := range stored {
		b.startStored(st)
	}
	return nil
}

// startItemDelete deletes a stored item no approval refers to any more,
// after its token. As for startStored, the vault's project service-account
// token is read now, while the seal is open, and the goroutine only deletes
// the recorded item ID and zeroes the token. A seal that is closed, or a
// vault that is no longer a project vault, leaves the item in ItemsLeft,
// which a reconcile pass retries while the seal is open. Needs b.mu.
func (b *broker) startItemDelete(g cfItemGone) {
	job := cfmint.StoredItemJob{Project: g.project, Minter: g.minter, Vault: g.vault, Item: g.item, Revoked: g.revoked}
	sa, err := b.projectToken(g.vault)
	if err != nil {
		why := "the vault's service-account token could not be read"
		if errors.Is(err, errNotProjectVault) {
			why = "the vault is no longer a project vault"
		}
		b.cf.ItemLeft(job, why)
		return
	}
	job.SAToken = sa
	b.bg.Go(func() {
		ctx, cancel := context.WithTimeout(b.ctx, cfStoredTimeout)
		defer cancel()
		b.cf.DeleteStoredItem(ctx, job)
	})
}

// cfStoredStart is a stored-mode approval commitCF recorded, and the row it
// came from.
type cfStoredStart struct {
	row      string
	approval store.CFScopeApproval
}

// cfStoredTimeout bounds one stored mint: the Cloudflare create and the
// 1Password item write, each with its own timeout.
const cfStoredTimeout = 2 * cfmint.MintTimeout

// startStored takes, while the seal is still open, everything a stored mint
// needs from it: the minter, held under a reason of this approval's own,
// and the vault's project service-account token. The mint itself runs in a
// goroutine that never needs the seal (ruling F22), and releases both.
// Needs b.mu.
func (b *broker) startStored(st cfStoredStart) {
	a := st.approval
	fail := func(detail string) {
		b.log(audit.Event{Type: "cf-mint", Result: "failed", Project: a.Project, Detail: detail,
			CF: &audit.CF{Minter: a.Minter, Mode: "stored", Vault: a.Vault, Item: a.StoredItem, Expires: a.ApprovedAt.Add(a.Lifetime)}})
		_ = cfUpdate(b.store, func(s *store.CFState) error {
			if i := slices.IndexFunc(s.Scopes, func(x store.CFScopeApproval) bool { return x.Project == a.Project }); i >= 0 &&
				s.Scopes[i].ApprovedAt.Equal(a.ApprovedAt) {
				s.Scopes[i].StoredError = "mint_failed: " + detail
			}
			return nil
		})
	}
	key, err := b.projectVault(a.Vault)
	if err != nil {
		fail(err.Error())
		return
	}
	sa, err := b.seal.Get(tokenName(b.cfg, key))
	if err != nil {
		fail("the vault's project service-account token could not be read")
		return
	}
	hold := "stored " + st.row
	if err := b.cf.Load(a.Minter, hold); err != nil {
		clear(sa)
		fail("the minter could not be held: " + cfErrText(err))
		return
	}
	job := cfmint.StoredJob{Project: a.Project, Minter: a.Minter, Hold: hold, SAToken: sa, ApprovedAt: a.ApprovedAt, Vault: a.Vault}
	b.bg.Go(func() {
		ctx, cancel := context.WithTimeout(b.ctx, cfStoredTimeout)
		defer cancel()
		_ = b.cf.Stored(ctx, job)
	})
}

// mintChange mints an approved change's token in the background.
func (b *broker) mintChange(id string) {
	ctx, cancel := context.WithTimeout(b.ctx, cfmint.MintTimeout)
	defer cancel()
	_ = b.cf.MintChange(ctx, id)
}

// Bounds on the cf worker's network work.
const (
	cfPassTimeout     = 2 * time.Minute // one Reconcile or Cleanup
	cfLockTimeout     = 30 * time.Second
	cfShutdownTimeout = 5 * time.Second
)

// kickCF wakes the Cloudflare worker for a pass. It never blocks.
func (b *broker) kickCF() {
	select {
	case b.cfKick <- struct{}{}:
	default:
	}
}

// cfWorker runs a Reconcile pass on each kick and at least every
// cfmint.SweepEvery, outside b.mu, until the broker stops.
func (b *broker) cfWorker() {
	t := time.NewTicker(cfmint.SweepEvery)
	defer t.Stop()
	for {
		select {
		case <-b.ctx.Done():
			return
		case <-b.cfKick:
		case <-t.C:
		}
		ctx, cancel := context.WithTimeout(b.ctx, cfPassTimeout)
		b.cf.Reconcile(ctx)
		cancel()
	}
}

// cfSealOpened runs whenever an approval or an enrolment opens the seal:
// it holds every minter whose earlier-boot leftovers are still to be dealt
// with, while the seal can give them, and cleans up in a goroutine, since
// the caller holds b.mu. Needs b.mu.
func (b *broker) cfSealOpened() {
	if b.cfCfg.Load() == nil {
		return
	}
	b.cf.LoadForCleanup()
	b.bg.Go(func() {
		ctx, cancel := context.WithTimeout(b.ctx, cfPassTimeout)
		defer cancel()
		if n := b.cf.Cleanup(ctx); n > 0 {
			log.Printf("opgate: %d Cloudflare tokens await cleanup", n)
		}
	})
}

// cfStartupCleanup deals with the last run's tokens at startup. With the
// machine wrap the seal opens for it alone and closes again; in PRF-only
// mode it waits for the next approval that opens the seal.
func (b *broker) cfStartupCleanup() {
	cf := b.cfCfg.Load()
	if cf == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.seal.RequirePRFEnabled() {
		return
	}
	enrolled := slices.ContainsFunc(slices.Collect(maps.Keys(cf.Minters)), func(name string) bool {
		return b.seal.Has(cfmint.SealName(name))
	})
	if !enrolled {
		return
	}
	if !b.seal.Unlocked() {
		if err := b.seal.Unlock(nil, ""); err != nil {
			b.log(audit.Event{Type: "seal", Result: "failed", Detail: "open-for cloudflare cleanup: " + err.Error()})
			return
		}
		b.log(audit.Event{Type: "seal", Result: "ok", Detail: "open-for cloudflare cleanup"})
	}
	b.cfSealOpened()
	b.lockIdle()
}

// cfStatus lists the live Cloudflare tokens minted for origin (a remote's
// name, "" for this host): a caller sees its own, never another's. Values
// are never in the records. configured is false when no minter is set up.
func (b *broker) cfStatus(origin string) (configured bool, out []rpc.CFStatus) {
	if !b.cfCfg.Load().Active() {
		return false, nil
	}
	for _, t := range b.cf.Snapshot().Tokens {
		if t.Origin != origin {
			continue
		}
		out = append(out, rpc.CFStatus{Kind: t.Mode, Project: strings.TrimPrefix(t.Project, "remote:"+origin+":"), Change: t.Change, Minter: t.Minter, Expires: t.Expires})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Expires.Before(out[j].Expires) })
	return true, out
}

// cfPageLock is the page's Lock for one Cloudflare token, or every one with
// "". It never takes b.mu: the Cloudflare calls take their time (ruling F14).
func (b *broker) cfPageLock(recordID string) error {
	ctx, cancel := context.WithTimeout(b.ctx, cfLockTimeout)
	defer cancel()
	return b.cf.Lock(ctx, recordID)
}

// cfPageLockChange is the page's Lock for an approved per-change request
// with no live token, by its ID. Like cfPageLock it never takes b.mu.
func (b *broker) cfPageLockChange(changeID string) error {
	ctx, cancel := context.WithTimeout(b.ctx, cfLockTimeout)
	defer cancel()
	return b.cf.LockChange(ctx, changeID)
}

// cfLockOp is "lock cf": every daily and per-change token is deleted at
// Cloudflare before the answer. It runs without b.mu (ruling F14).
func (b *broker) cfLockOp(caller audit.Caller) rpc.Resp {
	if !b.cfCfg.Load().Active() {
		return failure("not_found", "unknown lock target")
	}
	ctx, cancel := context.WithTimeout(b.ctx, cfLockTimeout)
	defer cancel()
	changed, err := b.cf.LockAll(ctx)
	e := audit.Event{Type: "lock", Result: "ok", Tier: "cf", Caller: &caller}
	if err != nil {
		// Same Result word as the page's web-lock failure.
		e.Result, e.Detail = "failed", cfErrText(err)
	}
	b.mu.Lock()
	// A lock that ends a token or a change is a real lock. So is the first
	// lock in an arm epoch, which stops the next mint (until the next arm)
	// even when there was nothing to delete. A repeat changes nothing,
	// failed or not, and any agent can repeat it: it is rate-limited and
	// stays out of decisions.jsonl, while the caller still gets the error.
	if changed {
		b.log(e)
	} else {
		// Nothing to delete costs no approval: rate-limited, out of
		// decisions.jsonl, like any lock that changed nothing.
		e.Type = "lock-noop"
		b.logLimited(e)
	}
	b.mu.Unlock()
	if err != nil {
		var ce *cfmint.Error
		if errors.As(err, &ce) {
			return failure(ce.Word, ce.Detail)
		}
		return failure("unavailable", "the Cloudflare lock did not finish")
	}
	return rpc.Resp{OK: true}
}
