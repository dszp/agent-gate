package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"slices"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/ghapi"
	"github.com/dszp/agent-gate/broker/internal/ghbox"
	"github.com/dszp/agent-gate/broker/internal/ghmint"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/seal"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// Hold reasons the daemon takes on a GitHub minter, besides each change's.
const (
	ghEnrolReason = "enrol"
	ghArmReason   = "arm-verify"
)

// Bounds on the GitHub worker's network work.
const (
	ghVerifyTimeout   = 25 * time.Second // one enrolment or arm-time verification
	ghPassTimeout     = 2 * time.Minute  // one Reconcile or SealOpened
	ghLockTimeout     = 30 * time.Second
	ghShutdownTimeout = 5 * time.Second
)

// ghMaxKey bounds the PEM key enroll-gh-minter reads.
const ghMaxKey = 64 << 10

// kickGH wakes the GitHub worker for a pass. It never blocks.
func (b *broker) kickGH() {
	select {
	case b.ghKick <- struct{}{}:
	default:
	}
}

// ghWorker runs a Reconcile pass on each kick and at least every
// ghmint.RetryEvery, outside b.mu, until the broker stops: it revokes
// tokens whose arm, change, approval or GitHub expiry ended, and retries
// failed revokes.
func (b *broker) ghWorker() {
	t := time.NewTicker(ghmint.RetryEvery)
	defer t.Stop()
	for {
		select {
		case <-b.ctx.Done():
			return
		case <-b.ghKick:
		case <-t.C:
		}
		ctx, cancel := context.WithTimeout(b.ctx, ghPassTimeout)
		b.gh.Reconcile(ctx)
		cancel()
	}
}

// ghLockOp is "lock gh", and GitHub's part of "lock all": every daily and
// per-change token is revoked at GitHub before the answer, every change
// ends, and daily mints stop until the next arm. It runs without b.mu.
func (b *broker) ghLockOp(caller audit.Caller) rpc.Resp {
	if !b.ghPresent() {
		return failure("not_found", "unknown lock target")
	}
	ctx, cancel := context.WithTimeout(b.ctx, ghLockTimeout)
	defer cancel()
	changed, err := b.gh.LockAll(ctx)
	e := audit.Event{Type: "lock", Result: "ok", Tier: "gh", Caller: &caller}
	if err != nil {
		e.Result, e.Detail = "failed", ghErrText(err)
	}
	b.mu.Lock()
	// As for lock cf: a lock that ends something is a real lock; a repeat
	// that changes nothing is rate-limited and stays out of decisions.jsonl.
	if changed {
		b.log(e)
	} else {
		e.Type = "lock-noop"
		b.logLimited(e)
	}
	b.mu.Unlock()
	if err != nil {
		var me *ghmint.Error
		if errors.As(err, &me) {
			return failure(me.Word, me.Detail)
		}
		return failure("unavailable", "the GitHub lock did not finish")
	}
	return rpc.Resp{OK: true}
}

// ghPageLock is the page's Lock for one GitHub token, or every one with "".
// Like ghLockOp it never takes b.mu.
func (b *broker) ghPageLock(recordID string) error {
	ctx, cancel := context.WithTimeout(b.ctx, ghLockTimeout)
	defer cancel()
	if recordID == "" {
		_, err := b.gh.LockAll(ctx)
		return err
	}
	return b.gh.Lock(ctx, recordID)
}

// ghPageLockChange is the page's Lock for an approved per-change request, by
// its ID. It never takes b.mu.
func (b *broker) ghPageLockChange(changeID string) error {
	ctx, cancel := context.WithTimeout(b.ctx, ghLockTimeout)
	defer cancel()
	return b.gh.LockChange(ctx, changeID)
}

// ghShutdown revokes every GitHub token in memory before a clean stop. It
// runs without b.mu, bounded by ghShutdownTimeout. A token it could not
// revoke has a revocation record, which the next run opens.
func (b *broker) ghShutdown() {
	if b.gh == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), ghShutdownTimeout)
	defer cancel()
	if n := b.gh.Shutdown(ctx); n > 0 {
		log.Printf("opgate: %d GitHub tokens may still be live; the next start revokes them", n)
	}
}

// ghPresent reports whether GitHub has anything to lock or revoke: minters
// configured, or records left over, which outlive a config that no longer
// names any minter. Revoking needs only the recorded token.
func (b *broker) ghPresent() bool {
	if b.ghCfg.Load().Active() {
		return true
	}
	st := b.store.GH()
	return len(st.Tokens) > 0 || len(st.Changes) > 0
}

// ghSealOpened runs whenever an approval or an enrolment opens the seal.
// When records are left from an earlier run it reads the revocation key
// now, while the seal gives it, and revokes in a goroutine, since the
// caller holds b.mu and the seal may close before the revokes finish. The
// goroutine owns the key copy and zeroes it. Needs b.mu.
//
// It depends on the records alone, not on the [github] config: a token
// recorded before the config was removed is still revoked.
func (b *broker) ghSealOpened() {
	if len(b.store.GH().Tokens) == 0 {
		return
	}
	priv, err := b.seal.Get(ghmint.RevokeKeyName)
	if err != nil {
		if !errors.Is(err, seal.ErrNotFound) {
			b.log(audit.Event{Type: "gh-revoke", Result: "failed", Detail: "the GitHub revocation key could not be read: " + err.Error()})
		}
		return
	}
	b.bg.Go(func() {
		ctx, cancel := context.WithTimeout(b.ctx, ghPassTimeout)
		defer cancel()
		b.gh.SealOpenedWith(ctx, priv)
	})
}

// ghStartupCleanup revokes the last run's tokens at startup. With the
// machine wrap the seal opens for it alone and closes again; in PRF-only
// mode it waits for the next approval that opens the seal.
// Like ghSealOpened it runs whether or not GitHub is still configured.
func (b *broker) ghStartupCleanup() {
	if len(b.store.GH().Tokens) == 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.seal.RequirePRFEnabled() || !b.seal.Has(ghmint.RevokeKeyName) {
		return
	}
	if !b.seal.Unlocked() {
		if err := b.seal.Unlock(nil, ""); err != nil {
			b.log(audit.Event{Type: "seal", Result: "failed", Detail: "open-for github cleanup: " + err.Error()})
			return
		}
		b.log(audit.Event{Type: "seal", Result: "ok", Detail: "open-for github cleanup"})
	}
	b.ghSealOpened()
	b.lockIdle()
}

// ghVerifyAtArm re-verifies every configured, enrolled minter at a daily
// arm. The seal is open now, so each key is read here, under b.mu; the
// network calls run in a goroutine that holds no lock. Needs b.mu.
func (b *broker) ghVerifyAtArm() {
	cfg := b.ghCfg.Load()
	if !cfg.Active() {
		return
	}
	for _, name := range slices.Sorted(maps.Keys(cfg.Minters)) {
		if !b.seal.Has(ghmint.SealName(name)) {
			continue
		}
		if err := b.gh.Load(name, ghArmReason); err != nil {
			b.log(audit.Event{Type: "gh-minter-verify", Result: "failed", Detail: "minter " + name + " not verified at arm: " + ghErrText(err), GH: &audit.GH{Minter: name}})
			continue
		}
		b.bg.Go(func() {
			defer b.gh.Release(name, ghArmReason)
			ctx, cancel := context.WithTimeout(b.ctx, ghVerifyTimeout)
			defer cancel()
			// Verify records and logs its own result.
			_, _ = b.gh.Verify(ctx, name)
		})
	}
}

// ensureGHRevokeKey creates the key pair GitHub token records are sealed
// to, once: the public half where a mint can read it with the seal closed,
// the private half sealed, written first so a public key never exists
// without its private half. Needs b.mu and an open seal.
func (b *broker) ensureGHRevokeKey() error {
	if pub, err := b.seal.GetAlways(ghmint.RevokePubName); err == nil && len(pub) > 0 {
		return nil
	} else if err != nil && !errors.Is(err, seal.ErrNotFound) {
		return err
	}
	priv, pub, err := ghbox.NewKey()
	if err != nil {
		return err
	}
	defer clear(priv)
	if err := b.seal.Put(ghmint.RevokeKeyName, priv); err != nil {
		return err
	}
	return b.seal.PutAlways(ghmint.RevokePubName, pub)
}

// enrollGHMinter seals a GitHub App private key (PEM, PKCS#1 or PKCS#8
// RSA) under a configured minter and verifies it. A refusal before anything
// is written comes back as the second result; no refusal or result ever
// echoes the input. The first enrolment also creates the revocation key
// pair. Caller holds b.mu.
func (b *broker) enrollGHMinter(req AdminRequest, redeem func() AdminResponse) (string, *AdminResponse, error) {
	name := req.Args[0]
	refuse := func(r AdminResponse) (string, *AdminResponse, error) { return "", &r, nil }
	if _, ok := b.ghMinter(name); !ok {
		return refuse(adminError(64, "no GitHub minter is configured under that name"))
	}
	if len(req.Input) > ghMaxKey {
		return refuse(adminError(64, "invalid GitHub App private key: larger than 64 KiB"))
	}
	input := bytes.TrimSpace(req.Input)
	if len(input) == 0 || bytes.IndexByte(input, 0) >= 0 {
		return refuse(adminError(64, "invalid GitHub App private key"))
	}
	if _, err := ghapi.ParseKey(input); err != nil {
		return refuse(adminError(64, "invalid GitHub App private key: use the .pem file GitHub generated (an RSA key, one PEM block)"))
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
	if err := b.ensureGHRevokeKey(); err != nil {
		return "", nil, err
	}
	if err := b.seal.Put(ghmint.SealName(name), input); err != nil {
		return "", nil, err
	}
	// The key is saved whatever verification says, so a failure is
	// reported as the minter's status, never as a failed enrolment. Reload
	// replaces any copy a hold kept from an earlier key. The network call
	// is not made here: b.mu is held. It runs once the caller releases it.
	if err := b.gh.Reload(name, ghEnrolReason); err != nil {
		return "minter saved\nstatus: not verified (" + ghErrText(err) + ")\n", nil, nil
	}
	*req.after = func() string {
		defer b.gh.Release(name, ghEnrolReason)
		ctx, cancel := context.WithTimeout(b.ctx, ghVerifyTimeout)
		defer cancel()
		st, err := b.gh.Verify(ctx, name)
		if err != nil {
			return "status: not verified (" + ghErrText(err) + ")\n"
		}
		return ghStatusLine(st)
	}
	return "minter saved\n", nil, nil
}

// ghStatusLine is the owner-facing result of a passed verification.
func ghStatusLine(st store.GHMinterStatus) string {
	return "status: verified (" + st.AccountType + " " + st.Account + ", " + st.Selection + " repositories)\n"
}

// ghStaleOrigin reports whether a GitHub record granted to origin under
// bind belongs to no remote configured in remotes as that machine: the
// name is gone, or its entry differs from the one bound at approval. A
// local record (origin "") is never stale.
func ghStaleOrigin(remotes []config.Remote) func(origin, bind string) bool {
	current := map[string]string{}
	for _, r := range remotes {
		current[r.Name] = originBind(r)
	}
	return func(origin, bind string) bool {
		if origin == "" {
			return false
		}
		cur, ok := current[origin]
		return !ok || cur != bind
	}
}

// withdrawRemoteGH ends everything GitHub granted to a remote machine that
// remotes (the config about to apply) no longer has as that machine: its
// scope approvals, tokens and changes (ghStaleOrigin). That covers a remote
// the reload removes or re-defines, and one removed or re-defined while
// the broker was stopped, at startup or at any later reload. changed names
// the remotes whose entry this reload removes or changes; their mints in
// flight are refused. A remote removed and restored identically while the
// broker is stopped leaves no difference to see and keeps its grants.
//
// The reload calls it before any other effect and the startup before it
// serves; the caller holds b.mu, or is newBroker. One store write removes
// the approvals, marks the tokens Revoking and locks the changes. If it
// fails, nothing has changed and the error rejects the reload or the
// startup. Only then does Withdraw end the same in memory (no I/O, cannot
// fail). In between, a mint is refused by the write itself: a daily one
// finds no approval, a change one finds its change locked, and current()
// serves no Revoking record. The revokes run in the worker's pass, outside
// b.mu. If a later step of the reload fails, the withdrawal stands: it only
// removes access the rejected config also removed.
func (b *broker) withdrawRemoteGH(remotes []config.Remote, changed map[string]bool) error {
	stale := ghStaleOrigin(remotes)
	st := b.store.GH()
	found := slices.ContainsFunc(st.Scopes, func(a store.GHScopeApproval) bool { return stale(a.Origin, a.OriginBind) }) ||
		slices.ContainsFunc(st.Tokens, func(t store.GHToken) bool { return stale(t.Origin, t.OriginBind) }) ||
		slices.ContainsFunc(st.Changes, func(c store.GHChange) bool { return stale(c.Origin, c.OriginBind) })
	if !found && len(changed) == 0 {
		return nil
	}
	var events []audit.Event
	err := ghUpdate(b.store, func(s *store.GHState) error {
		events = nil
		s.Scopes = slices.DeleteFunc(s.Scopes, func(a store.GHScopeApproval) bool {
			if !stale(a.Origin, a.OriginBind) {
				return false
			}
			g := &audit.GH{Minter: a.Minter, Mode: ghmint.ModeDaily}
			ghmint.ScopeAudit(g, a.Scope)
			events = append(events, audit.Event{Type: "gh-scope-revoke", Result: "ok", Project: a.Project, GH: g,
				Detail: "remote " + a.Origin + " is no longer configured as the machine it was approved for"})
			return true
		})
		for i, t := range s.Tokens {
			if stale(t.Origin, t.OriginBind) {
				s.Tokens[i].Revoking = true
			}
		}
		for i, c := range s.Changes {
			if stale(c.Origin, c.OriginBind) {
				s.Changes[i].Locked = true
			}
		}
		return nil
	})
	if err != nil {
		b.log(audit.Event{Type: "gh-revoke", Result: "failed", Detail: "a withdrawn remote's GitHub access could not be recorded: " + err.Error()})
		return fmt.Errorf("a withdrawn remote's GitHub approvals could not be removed, so the config was not applied: %w", err)
	}
	b.gh.Withdraw(slices.Sorted(maps.Keys(changed)), stale)
	for _, e := range events {
		b.log(e)
	}
	b.kickGH()
	return nil
}
