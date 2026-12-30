package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/dszp/agent-gate/broker/internal/approve"
	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/ghmint"
	"github.com/dszp/agent-gate/broker/internal/grants"
	"github.com/dszp/agent-gate/broker/internal/manifest"
	"github.com/dszp/agent-gate/broker/internal/opcli"
	"github.com/dszp/agent-gate/broker/internal/seal"
	"github.com/dszp/agent-gate/broker/internal/store"
	"github.com/dszp/agent-gate/broker/internal/web"
)

func (b *broker) makePage(cfg *config.Config, items *config.Items) (http.Handler, error) {
	pages := map[string]http.Handler{}
	for _, o := range cfg.Origins {
		v, err := approve.NewVerifier(o.RPID, o.Origin)
		if err != nil {
			return nil, err
		}
		if _, dup := pages[o.RPID]; dup {
			return nil, errors.New("duplicate approval origin")
		}
		pages[o.RPID] = web.New(web.Deps{
			Config: cfg, Items: items, Store: b.store, Grants: b.grants, Audit: b.audit,
			Challenges: approve.NewChallenges(clock{}), Verifier: v, PRFSalt: b.salt, Clock: clock{}, WhoIs: b.whoIs,
			Apply: b.apply, Deny: b.deny, AddPasskey: b.addPasskey, EnrollCode: b.takeEnrollCode, AdminPayload: b.adminPayload, WrapState: b.wrapState, DecisionMu: &b.decisionMu,
			Events:     b.events,
			Cloudflare: b.cf.Snapshot, CFLock: b.cfPageLock, CFLockChange: b.cfPageLockChange,
			// A closure: the first page is built before initGH sets b.gh.
			GitHub: func() ghmint.Snapshot { return b.gh.Snapshot() }, GHLock: b.ghPageLock, GHLockChange: b.ghPageLockChange,
			Lock: func(what grants.Target) error { b.mu.Lock(); defer b.mu.Unlock(); return b.lock(what, nil) },
		})
	}
	if len(pages) == 0 {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "approval origin unavailable", http.StatusForbidden)
		}), nil
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if h := pages[host]; h != nil {
			h.ServeHTTP(w, r)
			return
		}
		http.Error(w, "forbidden", http.StatusForbidden)
	}), nil
}

func (b *broker) takeEnrollCode(code string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	h := sha256.Sum256([]byte(code))
	if len(b.store.Passkeys()) != 0 || !time.Now().Before(b.codeExpiry) || subtle.ConstantTimeCompare(h[:], b.codeHash[:]) != 1 {
		return false
	}
	b.codeExpiry = time.Time{}
	clear(b.codeHash[:])
	return true
}

// signerRegistered reports whether the asserting credential is still
// registered with the same public key. It needs b.mu.
func (b *broker) signerRegistered(pk store.Passkey) bool {
	return slices.ContainsFunc(b.store.Passkeys(), func(x store.Passkey) bool {
		return x.ID == pk.ID && bytes.Equal(x.PublicKeySPKI, pk.PublicKeySPKI)
	})
}

// addPasskey stores a credential an existing passkey approved. It runs
// under b.mu like every other decision, so a revoke of the signer that
// committed first wins.
func (b *broker) addPasskey(signer, added store.Passkey) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ctx.Err() != nil {
		return errors.New("broker shutting down")
	}
	if !b.signerRegistered(signer) {
		return errors.New("the approving passkey was removed")
	}
	return b.store.AddPasskey(added)
}

func (b *broker) deny(ids []string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.expireAdmin()
	ids = b.withSiblingTags(ids)
	if err := b.store.ResolvePending(ids, nil, b.cfg.DenyCooldown); err != nil {
		return err
	}
	for _, id := range ids {
		if a := b.admin[id]; a != nil {
			a.status = store.AdminDenied
		}
		b.answer(id, "denied", false)
		b.log(audit.Event{Type: "deny", Result: "denied", Detail: id})
	}
	return nil
}

// withSiblingTags adds to a deny every other pending git tag for an item
// whose tag is denied. The deny starts a cooldown for the whole item; a
// sibling row left pending could still be approved during it. Needs b.mu.
func (b *broker) withSiblingTags(ids []string) []string {
	rows := b.store.Pending()
	keys := map[string]bool{}
	for _, r := range rows {
		if strings.HasPrefix(r.Action, "git-sign ") && slices.Contains(ids, r.ID) {
			keys[r.DenyKey] = true
		}
	}
	out := slices.Clone(ids)
	for _, r := range rows {
		if strings.HasPrefix(r.Action, "git-sign ") && keys[r.DenyKey] && !slices.Contains(out, r.ID) {
			out = append(out, r.ID)
		}
	}
	return out
}

// Deferred-reference verification budget. The whole approval, including
// commit and the response, must fit inside the page's 45 s write deadline.
var (
	applyBudget      = 35 * time.Second
	discoverBudget   = 15 * time.Second
	refLookupTimeout = 10 * time.Second
)

type refOutcome uint8

const (
	refUnchecked refOutcome = iota
	refVerified
	refAbsent
	refAmbiguous // absent too, but cached so it still answers ambiguous
	refNonCanonical
)

// refLookup is one op item get covering every selected unverified row that
// names the same account, vault and item. The token is a private copy.
type refLookup struct {
	account, tokenName string
	cfg                *config.Config
	token              []byte
	ids                []string
	refs               []manifest.Ref
}

// applyPlan carries a validated decision from the snapshot phase to the
// commit phase.
type applyPlan struct {
	p        approve.Payload
	pk       store.Passkey
	rows     map[string]store.Pending
	ids      []string
	needKey  bool
	lookups  []*refLookup
	outcomes map[string]refOutcome
	// requirePRF runs the configured switch to PRF-only at commit, after
	// the final budget check.
	requirePRF bool
	// committed is set once commitApply starts recording decisions.
	committed bool
	// cf holds the Cloudflare decisions prepareCF checked and resolved.
	cf []cfApproved
	// gh holds the GitHub decisions prepareGH checked.
	gh []ghApproved
}

type rowIdentity struct {
	ID, Kind, Project, Ref, Action, Account, Digest, Origin string
	Sensitive                                               bool
	// CFMinter pins a Cloudflare row's minter; its scope is pinned by
	// Digest (ruling F7).
	CFMinter string
	// GHMinter does the same for a GitHub row.
	GHMinter string
}

func pendingIdentity(p store.Pending) rowIdentity {
	return rowIdentity{ID: p.ID, Kind: p.Kind, Project: p.Project, Ref: p.Ref, Action: p.Action, Account: p.Account, Digest: p.Digest, Origin: p.Origin, Sensitive: p.Sensitive,
		CFMinter: p.CFMinter, GHMinter: p.GHMinter}
}

// apply holds b.mu for the whole decision (Ruling AS): lookups, routing,
// config, credentials and locks cannot change between check and commit.
// Clients wait behind it; owner-scale traffic makes that acceptable. start
// is when the HTTP request arrived; the budget runs from there so the
// response still fits the page's write deadline.
//
// Nothing destructive happens before the final budget check: the switch to
// PRF-only runs in commitApply. What can be saved before it (PRF results,
// a provisioned wrap, the refreshed inventory) are facts, not decisions; a
// refusal names each one that was saved (web.ApplyRefusal).
func (b *broker) apply(start time.Time, p approve.Payload, pk store.Passkey, prf []byte, platform string) (err error) {
	ctx, cancel := context.WithDeadline(b.ctx, start.Add(applyBudget))
	defer cancel()
	b.mu.Lock()
	defer b.mu.Unlock()
	defer b.lockIdle()
	if ctx.Err() != nil {
		return &web.ApplyRefusal{Reason: errBudget.Error()}
	}
	before := b.durableState(pk.ID)
	var plan *applyPlan
	defer func() {
		var verification *web.RefVerificationError
		if err == nil || errors.As(err, &verification) || (plan != nil && plan.committed) {
			return
		}
		reason := err.Error()
		if errors.Is(err, errBudget) || ctx.Err() != nil {
			reason = errBudget.Error()
		}
		err = &web.ApplyRefusal{Reason: reason, Changed: b.durableState(pk.ID).changesSince(before)}
	}()
	plan, err = b.prepareApply(ctx, p, pk, prf, platform)
	if err != nil || plan == nil {
		return err
	}
	b.runLookups(ctx, plan)
	if ctx.Err() != nil {
		return errBudget
	}
	return b.commitApply(plan)
}

var errBudget = errors.New("the approval took too long")

// durable is what an approval can save before its final budget check.
type durable struct {
	passkey     store.Passkey
	wrap        string
	names       store.NameCache
	requirePRF  bool
	machineWrap bool
}

func (b *broker) durableState(id string) durable {
	d := durable{wrap: b.seal.PRFWrapFingerprint(id), names: b.store.Names(), requirePRF: b.seal.RequirePRFEnabled()}
	d.names.Items = nil // display labels refresh on their own
	for _, pk := range b.store.Passkeys() {
		if pk.ID == id {
			d.passkey = pk
		}
	}
	return d
}

func (d durable) changesSince(before durable) []string {
	var out []string
	if !reflect.DeepEqual(d.passkey, before.passkey) {
		out = append(out, "PRF results for this passkey")
	}
	if d.wrap != before.wrap {
		out = append(out, "a new PRF wrap for this passkey")
	}
	if !reflect.DeepEqual(d.names, before.names) {
		out = append(out, "the refreshed vault inventory")
	}
	if d.requirePRF != before.requirePRF {
		out = append(out, "the switch to PRF-only (machine recovery removed)")
	}
	return out
}

// prepareApply runs with b.mu held. A nil plan with a nil error means the
// payload was fully handled.
func (b *broker) prepareApply(ctx context.Context, p approve.Payload, pk store.Passkey, prf []byte, platform string) (*applyPlan, error) {
	if b.ctx.Err() != nil {
		return nil, errors.New("broker shutting down")
	}
	if !b.signerRegistered(pk) {
		return nil, errors.New("passkey was removed")
	}
	b.expireAdmin()
	switch p.Action {
	case "revoke":
		// Cloudflare revokes are checked here and applied in commitCF
		// (ruling F8), so a stale one refuses before anything changes.
		if err := b.checkCFRevoke(p.CFRevoke); err != nil {
			return nil, err
		}
		if err := b.checkGHRevoke(p.GHRevoke); err != nil {
			return nil, err
		}
		if err := b.store.RevokeApprovals(p.Approvals); err != nil {
			return nil, err
		}
		for _, a := range p.Approvals {
			b.log(audit.Event{Type: "revoke", Passkey: pk.ID, Project: a.Project, Ref: a.Ref, Account: a.Account, Result: "ok"})
		}
		if len(p.CFRevoke) == 0 && len(p.GHRevoke) == 0 {
			return nil, nil
		}
		plan := &applyPlan{p: p, pk: pk, rows: map[string]store.Pending{}, outcomes: map[string]refOutcome{}}
		if b.revokesStored(p.CFRevoke) && !b.seal.Unlocked() {
			// Deleting a stored token's item needs its vault's service
			// account, and its token the minter. The revoke stands without
			// them: the token is marked at once, and an item that cannot
			// be deleted is shown for the owner to delete by hand.
			if _, err := b.unlockVerified(pk, prf, platform); err != nil {
				b.log(audit.Event{Type: "seal", Result: "failed", Passkey: pk.ID, Detail: "open-for stored Cloudflare revoke: " + err.Error()})
			}
		}
		return plan, nil
	case "admin":
		if id, ok := strings.CutPrefix(p.Admin, "remove-passkey "); ok {
			return nil, b.removePasskey(pk, id)
		}
		return nil, b.approveAdmin(p, pk.ID, prf)
	case "install", "config":
		return nil, b.approveAdmin(p, pk.ID, nil)
	case "approve", "once", "unlock":
	default:
		return nil, errors.New("unsupported approval action")
	}
	if err := b.store.RecordPRFOutput(pk.ID, platform, len(prf) > 0); err != nil {
		return nil, err
	}
	plan := &applyPlan{p: p, pk: pk, rows: map[string]store.Pending{}, ids: slices.Concat(p.Pending, p.Once), outcomes: map[string]refOutcome{}}
	for _, row := range b.store.Pending() {
		plan.rows[row.ID] = row
	}
	unverified := false
	decided, ghDecided := map[string]bool{}, map[string]bool{}
	for _, d := range p.CF {
		decided[d.ID] = true
	}
	for _, d := range p.GH {
		ghDecided[d.ID] = true
	}
	for _, id := range plan.ids {
		row := plan.rows[id]
		if row.ID == "" || b.admin[id] != nil {
			return nil, errors.New("a request is no longer pending")
		}
		// A Cloudflare row is approved only through its decision, which
		// carries the digest the owner saw.
		if (row.Kind == store.KindCFScope || row.Kind == store.KindCFChange) != decided[id] {
			return nil, errCFChanged
		}
		if (row.Kind == store.KindGHScope || row.Kind == store.KindGHChange) != ghDecided[id] {
			return nil, errGHChanged
		}
		if row.Ref != "" && row.VerifiedRef {
			ref, err := manifest.ParseRef(row.Ref)
			if row.Account == "" || err != nil || !ref.IsCanonical() {
				return nil, errors.New("request predates resolved identities; submit it again")
			}
		}
		unverified = unverified || (row.Ref != "" && !row.VerifiedRef)
	}
	plan.p.Approvals = slices.Clone(p.Approvals)
	for i := range plan.p.Approvals {
		plan.p.Approvals[i].Passkey = pk.ID
	}
	// Verifying a deferred row needs its token, so the assertion loads the
	// key when the seal is closed. lockIdle re-seals afterwards.
	// A Cloudflare or GitHub decision reads the sealed minter.
	needKey := p.Unlock != nil || (unverified && !b.seal.Unlocked()) || len(p.CF) > 0 || len(p.GH) > 0
	for _, id := range p.Once {
		row := plan.rows[id]
		if row.Account != "" && p.OnceTargets[id] != (store.Approval{Project: row.Project, Ref: row.Ref, Account: row.Account}) {
			return nil, errors.New("one-time target changed")
		}
		if b.signItemGone(row.Action) {
			return nil, errors.New("signing item was removed")
		}
		if b.waitOwners[id] != nil {
			needKey = true
		}
	}
	plan.needKey = needKey
	if p.Unlock != nil {
		// Check the complete unlock before committing any pending rows. b.mu
		// is held to the commit, so the same config publishes the grants.
		if err := grants.New(clock{}, nil).Apply(*p.Unlock, b.cfg.Tiers, b.items.Items); err != nil {
			return nil, err
		}
		if err := b.checkRemoteOpen(p.Unlock); err != nil {
			return nil, err
		}
	}
	if p.PRFRequested && !needKey && len(prf) > 0 {
		if err := b.provePRFWithoutUnlock(pk, prf, platform); err != nil {
			return nil, err
		}
	}
	if needKey {
		transition, err := b.unlockVerified(pk, prf, platform)
		if err != nil {
			return nil, err
		}
		plan.requirePRF = transition
	}
	if p.Unlock != nil && unlockNeedsDiscovery(p.Unlock, b.items) {
		// An unlock that reads 1Password refreshes the inventory before
		// activating grants. A token whose listing fails keeps its previous
		// inventory (pendingSetup says so), so one outage or revoked token
		// does not block the unlock. Verifying selected rows uses the
		// persisted routes, so an approve-only selection never depends on
		// every vault listing.
		dctx, cancel := context.WithTimeout(ctx, discoverBudget)
		defer cancel()
		if err := b.discover(dctx, b.cfg, b.items); err != nil {
			if ctx.Err() != nil {
				return nil, errBudget
			}
			return nil, err
		}
		if (p.Unlock.Arm > 0 || p.Unlock.Open > 0 || len(p.Unlock.RemoteOpen) > 0) && len(b.names.SensitiveUnknown) > 0 {
			return nil, fmt.Errorf("cannot classify the sensitive vaults of account %s: its vault listing failed and no earlier inventory exists; daily arm and open access stay locked until it succeeds. To re-enrol the sensitive token, run opgate-admin enroll-token; its approval opens the seal for the enrolment", strings.Join(b.names.SensitiveUnknown, ", "))
		}
	}
	if err := b.prepareCF(ctx, plan); err != nil {
		return nil, err
	}
	if err := b.prepareGH(ctx, plan); err != nil {
		return nil, err
	}
	b.planLookups(plan)
	return plan, nil
}

// provePRFWithoutUnlock records PRF evidence for an approval that does not
// open the seal. Evidence needs this credential's own durable wrap to open
// with the output; a wrapless credential gains a wrap only while a PRF
// unlock is active.
func (b *broker) provePRFWithoutUnlock(pk store.Passkey, prf []byte, platform string) error {
	if b.seal.PRFWrapFingerprint(pk.ID) == "" {
		if b.seal.PRFUnlocked() {
			return b.verifyPRFWrap(pk, prf, platform, false)
		}
		return nil
	}
	if err := b.seal.CheckPRFWrap(pk.ID, prf); err != nil {
		return b.store.RecordPRF(pk.ID, platform, false)
	}
	fingerprint, err := b.seal.SyncPRFWrap(pk.ID)
	if err != nil {
		return errors.Join(err, b.store.RecordPRF(pk.ID, platform, false))
	}
	return b.recordWrapProof(pk.ID, platform, fingerprint)
}

func (b *broker) planLookups(plan *applyPlan) {
	byItem := map[string]*refLookup{}
	for _, id := range plan.ids {
		row := plan.rows[id]
		if row.Ref == "" || row.VerifiedRef {
			continue
		}
		ref, err := manifest.ParseRef(row.Ref)
		if err != nil || !ref.IsIDOnly() || row.Account == "" {
			plan.outcomes[id] = refAbsent
			continue
		}
		v := accountVaults{vaults{b.names}, row.Account, b.writeRoutes}
		key, ok := v.ByID(ref.Vault)
		if !ok || (b.names.SensitiveVaults[ref.Vault] && key.Set != "sensitive") {
			plan.outcomes[id] = refUnchecked
			continue
		}
		name := tokenName(b.cfg, key)
		group := row.Account + "\x00" + ref.Vault + "\x00" + ref.Item
		l := byItem[group]
		if l == nil {
			token, err := b.seal.Get(name)
			if err != nil {
				plan.outcomes[id] = refUnchecked
				continue
			}
			l = &refLookup{account: row.Account, tokenName: name, cfg: b.cfg, token: token}
			byItem[group] = l
			plan.lookups = append(plan.lookups, l)
		}
		l.ids = append(l.ids, id)
		l.refs = append(l.refs, ref)
	}
}

// runLookups runs with b.mu held. Each item gets its own timeout inside the
// request budget.
func (b *broker) runLookups(ctx context.Context, plan *applyPlan) {
	outcomes := make([][]refOutcome, len(plan.lookups))
	for i, l := range plan.lookups {
		outcomes[i] = make([]refOutcome, len(l.ids))
		if ctx.Err() != nil {
			clear(l.token)
			continue
		}
		lctx, cancel := context.WithTimeout(ctx, refLookupTimeout)
		resolved, errs := b.runner(l.cfg).ResolveItem(lctx, l.token, l.refs)
		expired := lctx.Err() != nil
		cancel()
		clear(l.token)
		for j, err := range errs {
			switch {
			case err == nil && resolved[j] == l.refs[j]:
				outcomes[i][j] = refVerified
			case expired:
				outcomes[i][j] = refUnchecked
			case err == nil:
				// The item and field exist, but the signed ref is not the
				// canonical identity (a sectioned field named without its
				// section). Not a miss: never cached.
				outcomes[i][j] = refNonCanonical
			case errors.Is(err, opcli.ErrAmbiguous):
				outcomes[i][j] = refAmbiguous
			case errors.Is(err, opcli.ErrNotFound):
				outcomes[i][j] = refAbsent
			}
		}
	}
	for i, l := range plan.lookups {
		for j, id := range l.ids {
			plan.outcomes[id] = outcomes[i][j]
		}
	}
}

// commitApply runs with b.mu held, after any backend lookups.
func (b *broker) commitApply(plan *applyPlan) error {
	p, pk := plan.p, plan.pk
	current := map[string]store.Pending{}
	for _, row := range b.store.Pending() {
		current[row.ID] = row
	}
	for _, id := range plan.ids {
		if pendingIdentity(current[id]) != pendingIdentity(plan.rows[id]) || b.admin[id] != nil {
			return errors.New("a request changed while it was being verified; start again")
		}
	}
	if !b.signerRegistered(pk) {
		return errors.New("passkey was removed")
	}
	if b.ctx.Err() != nil {
		return errors.New("broker shutting down")
	}
	if plan.p.Action == "revoke" {
		plan.committed = true
		return errors.Join(b.commitCF(plan), b.commitGH(plan))
	}
	if plan.requirePRF {
		// Ruling AR: the transition is resumable; a failure here leaves the
		// marker for startup or reload to complete.
		if err := b.seal.RequirePRF(b.prfEvidence()); err != nil {
			return err
		}
		b.log(audit.Event{Type: "require-prf", Passkey: pk.ID, Result: "ok", Detail: "switched to PRF-only on approval"})
	}
	plan.committed = true
	if plan.needKey && b.seal.Unlocked() {
		// The seal is open: a chance to clean up what an earlier run left
		// at Cloudflare or GitHub (deferred under require_prf until now).
		b.cfSealOpened()
		b.ghSealOpened()
	}
	var verified, absent, unchecked, noncanonical []string
	for _, id := range plan.ids {
		row := plan.rows[id]
		if row.Ref == "" || row.VerifiedRef {
			continue
		}
		switch plan.outcomes[id] {
		case refVerified:
			verified = append(verified, id)
			b.forgetMissing(row.Account, row.Ref)
		case refAbsent, refAmbiguous:
			absent = append(absent, id)
			err := opcli.ErrNotFound
			if plan.outcomes[id] == refAmbiguous {
				err = opcli.ErrAmbiguous
			}
			b.rememberMissing(row.Account, row.Ref, b.routeGen, err)
		case refNonCanonical:
			noncanonical = append(noncanonical, id)
		default:
			unchecked = append(unchecked, id)
		}
	}
	// A verified ref is a fact about the row, not an approval.
	if err := b.store.MarkRefsVerified(verified); err != nil {
		return err
	}
	failed := len(absent)+len(unchecked)+len(noncanonical) > 0
	// cfErr is a Cloudflare record that could not be written after the rows
	// were resolved. The rest of the commit still runs (unlock, ref
	// approvals, waiters), so only the Cloudflare decisions fail.
	var cfErr, ghErr error
	if !failed {
		if err := b.store.ResolvePending(plan.ids, p.Approvals, 0); err != nil {
			return err
		}
		// Before the waiters are answered, so a woken agent finds the scope.
		cfErr = b.commitCF(plan)
		ghErr = b.commitGH(plan)
	}
	if p.Unlock != nil {
		if err := b.grants.Apply(*p.Unlock, b.cfg.Tiers, b.items.Items); err != nil {
			return err
		}
		b.cancelOpenIfChanged()
		b.logUnlock(*p.Unlock, pk.ID)
		answered := slices.Collect(maps.Keys(p.Unlock.Items))
		if p.Unlock.Arm > 0 {
			answered = append(answered, "arm")
		}
		b.clearUnlockRequests(answered, pk.ID)
		if p.Unlock.Arm > 0 {
			b.cfVerifyAtArm()
			b.ghVerifyAtArm()
		}
	}
	if failed {
		if p.Unlock != nil {
			b.scheduleDisplay(true)
			b.wake()
		}
		return &web.RefVerificationError{IDs: absent, Unchecked: unchecked, NonCanonical: noncanonical, Unlocked: p.Unlock != nil}
	}
	cfFailed := map[string]bool{}
	if cfErr != nil {
		for _, d := range p.CF {
			cfFailed[d.ID] = true
			b.log(audit.Event{Type: "cf-scope-approve", Result: "failed", Passkey: pk.ID, Project: d.Project,
				Detail: d.ID + ": the approval could not be recorded", CF: &audit.CF{Minter: d.Minter, Mode: d.Mode}})
		}
	}
	if ghErr != nil {
		for _, d := range p.GH {
			cfFailed[d.ID] = true
			g := &audit.GH{Minter: d.Minter, Mode: ghmint.ModeDaily}
			if d.Kind == "change" {
				g.Change, g.Mode = d.ID, ghmint.ModeChange
			}
			b.log(audit.Event{Type: "gh-scope-approve", Result: "failed", Passkey: pk.ID, Project: d.Project,
				Detail: d.ID + ": the approval could not be recorded", GH: g})
		}
	}
	for _, id := range p.Pending {
		if cfFailed[id] {
			b.answer(id, "internal", false)
			continue
		}
		b.answer(id, "", false)
	}
	for _, id := range p.Once {
		b.answer(id, "", true)
	}
	for _, a := range p.Approvals {
		b.log(audit.Event{Type: "approve", Passkey: pk.ID, Project: a.Project, Ref: a.Ref, Account: a.Account, Result: "ok"})
	}
	for _, id := range p.Once {
		row := plan.rows[id]
		e := audit.Event{Type: "approve", Passkey: pk.ID, Project: row.Project, Ref: row.Ref, Account: row.Account, Result: "ok", Detail: "once " + id}
		if row.Ref == "" {
			e.Item = row.Action
		}
		b.log(e)
	}
	if plan.needKey {
		b.scheduleDisplay(true)
	}
	b.wake()
	return errors.Join(cfErr, ghErr)
}

// checkRemoteOpen refuses an open window for a machine the current config
// does not map. The page checks too, but against the config it was built
// with; this runs under b.mu with the config the grants will apply under.
func (b *broker) checkRemoteOpen(u *grants.Unlock) error {
	for name := range u.RemoteOpen {
		if !slices.ContainsFunc(b.cfg.Remotes, func(r config.Remote) bool { return r.Name == name }) {
			return fmt.Errorf("open access: unknown remote machine %q", name)
		}
	}
	return nil
}

// logUnlock writes one event per unlocked tier or item, with its duration.
func (b *broker) logUnlock(u grants.Unlock, passkey string) {
	if u.Arm > 0 {
		b.log(audit.Event{Type: "unlock", Passkey: passkey, Tier: "arm", Duration: u.Arm, Result: "ok"})
	}
	if u.Open > 0 {
		sets := slices.Sorted(slices.Values(u.OpenSets))
		b.log(audit.Event{Type: "unlock", Passkey: passkey, Tier: "open", Duration: u.Open, Detail: "sets " + strings.Join(sets, ","), Result: "ok"})
	}
	for _, name := range slices.Sorted(maps.Keys(u.RemoteOpen)) {
		o := u.RemoteOpen[name]
		sets := slices.Sorted(slices.Values(o.Sets))
		b.log(audit.Event{Type: "unlock", Passkey: passkey, Tier: "open", Duration: o.Duration, Detail: "origin " + name + " sets " + strings.Join(sets, ","), Result: "ok"})
	}
	for _, name := range slices.Sorted(maps.Keys(u.Items)) {
		b.log(audit.Event{Type: "unlock", Passkey: passkey, Item: name, Duration: u.Items[name], Result: "ok"})
	}
}

func (b *broker) removePasskey(pk store.Passkey, id string) error {
	if len(b.store.Passkeys()) < 2 || !b.hasPasskey(id) {
		return errors.New("cannot remove this passkey")
	}
	if b.seal.RequirePRFEnabled() || b.cfg.RequirePRF {
		remaining := slices.ContainsFunc(b.store.Passkeys(), func(pk store.Passkey) bool {
			return pk.ID != id && b.wrapProven(pk)
		})
		if !remaining {
			return errors.New("removing this passkey would leave no usable PRF wrap")
		}
	}
	if err := b.store.RemovePasskey(id); err != nil {
		return err
	}
	if err := b.seal.RemovePRFWrap(id); err != nil {
		// Registration is already revoked. Startup will remove the orphan.
		b.log(audit.Event{Type: "prf-wrap-remove", Result: "failed", Detail: id})
	}
	b.log(audit.Event{Type: "passkey-remove", Passkey: pk.ID, Detail: id, Result: "ok"})
	return nil
}

// wrapProven reports whether pk's current wrap is the one a successful
// unwrap proved and fsynced.
func (b *broker) wrapProven(pk store.Passkey) bool {
	return pk.WrapDurable && pk.VerifiedWrap != "" && pk.VerifiedWrap == b.seal.PRFWrapFingerprint(pk.ID)
}

// wrapState is the page's per-passkey view of the same state the gate
// reads: the wrap ("proven", "not yet", "none") and the platform flags that
// count, which are only those proven against the current durable wrap.
func (b *broker) wrapState(id string) web.WrapView {
	for _, pk := range b.store.Passkeys() {
		if pk.ID != id {
			continue
		}
		switch {
		case b.wrapProven(pk):
			v := web.WrapView{State: "proven", PRF: map[string]bool{}}
			if pk.PRFWrap == pk.VerifiedWrap {
				v.PRF = pk.PRF
			}
			return v
		case b.seal.PRFWrapFingerprint(pk.ID) != "":
			return web.WrapView{State: "not yet"}
		}
	}
	return web.WrapView{State: "none"}
}

// prfEvidence counts a platform only for a passkey whose current wrap file
// is the durable wrap its flags were proven against.
func (b *broker) prfEvidence() seal.PRFEvidence {
	var ev seal.PRFEvidence
	for _, pk := range b.store.Passkeys() {
		v := b.wrapState(pk.ID)
		ev.IOS = ev.IOS || v.PRF["ios"]
		ev.MacOS = ev.MacOS || v.PRF["macos"]
	}
	return ev
}

// prfTransitionReady is the single gate for switching to PRF-only: an
// unwrap proved a durable wrap for every registered passkey, and unwraps
// succeeded on both iOS and macOS.
func (b *broker) prfTransitionReady() error {
	pks := b.store.Passkeys()
	if len(pks) == 0 {
		return errors.New("require_prf needs a registered passkey")
	}
	for _, pk := range pks {
		if !b.wrapProven(pk) {
			name := pk.Label
			if name == "" {
				name = pk.ID
			}
			return fmt.Errorf("require_prf needs a proven PRF wrap for passkey %q; unlock once with it", name)
		}
	}
	if ev := b.prfEvidence(); !ev.IOS || !ev.MacOS {
		return errors.New("require_prf needs successful PRF unlocks on iOS and macOS")
	}
	return nil
}

// unlockVerified opens the seal for an approval. It reports whether the
// configured switch to PRF-only is ready to run; commitApply runs it.
// Until the switch has run, the machine wrap still exists and unlocks work
// as in machine mode: a deferred require_prf never locks the owner out.
func (b *broker) unlockVerified(pk store.Passkey, prf []byte, platform string) (bool, error) {
	required := b.seal.RequirePRFEnabled()
	if len(prf) == 0 {
		if err := b.store.RecordPRF(pk.ID, platform, false); err != nil {
			return false, err
		}
		if required {
			return false, errors.New("a PRF-capable passkey is necessary")
		}
		return false, b.seal.Unlock(nil, "")
	}
	if err := b.verifyPRFWrap(pk, prf, platform, !required); err != nil {
		return false, err
	}
	if b.cfg.RequirePRF && !required && !b.seal.PRFUnlocked() {
		// The machine-wrap fallback ran: this unlock proves no PRF wrap, so
		// it cannot start the switch.
		return false, nil
	}
	if b.cfg.RequirePRF && !required {
		// The configured switch waits until every passkey is ready. The
		// successful PRF unlock stands, so a wrapless passkey can gain and
		// prove its wrap on a later approval.
		if err := b.prfTransitionReady(); err != nil {
			b.log(audit.Event{Type: "require-prf", Result: "deferred", Detail: err.Error()})
			return false, nil
		}
		return true, nil
	}
	return false, nil
}

func (b *broker) verifyPRFWrap(pk store.Passkey, prf []byte, platform string, provisionFromMachine bool) error {
	hadWrap := b.seal.PRFWrapFingerprint(pk.ID) != ""
	if !hadWrap && b.seal.PRFUnlocked() {
		if err := b.seal.AddPRFWrap(pk.ID, prf); err != nil {
			return errors.Join(err, b.store.RecordPRF(pk.ID, platform, false))
		}
	}
	err := b.seal.UnlockWithPRF(prf, pk.ID, provisionFromMachine)
	if err != nil && provisionFromMachine && hadWrap {
		// Machine mode: a PRF wrap that exists but does not open (wrong
		// salt, restored from elsewhere) must not lock the owner out while
		// the machine wrap still opens the store. The failure is recorded
		// and audited; recovery of the wrap is root deleting the file.
		b.log(audit.Event{Type: "prf-wrap-unwrap", Passkey: pk.ID, Result: "failed", Detail: "fell back to the machine wrap"})
		if merr := b.seal.Unlock(nil, ""); merr == nil {
			return b.store.RecordPRF(pk.ID, platform, false)
		}
	}
	if err != nil {
		return errors.Join(err, b.store.RecordPRF(pk.ID, platform, false))
	}
	fingerprint, err := b.seal.SyncPRFWrap(pk.ID)
	if err != nil {
		return errors.Join(err, b.store.RecordPRF(pk.ID, platform, false))
	}
	return b.recordWrapProof(pk.ID, platform, fingerprint)
}

// recordWrapProof stores a successful unwrap. Whenever the credential's
// recorded durable fingerprint changes (first proof, a retry that published
// the file, a new wrap after a sealed/ reset) it is audited as prf-wrap-add.
func (b *broker) recordWrapProof(id, platform, fingerprint string) error {
	changed := true
	for _, pk := range b.store.Passkeys() {
		if pk.ID == id {
			changed = !pk.WrapDurable || pk.VerifiedWrap != fingerprint
		}
	}
	if err := b.store.RecordPRFWrap(id, platform, true, fingerprint); err != nil {
		return err
	}
	if changed {
		b.log(audit.Event{Type: "prf-wrap-add", Passkey: id, Result: "ok"})
	}
	return nil
}
