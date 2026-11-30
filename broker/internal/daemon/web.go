package daemon

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/dszp/agent-gate/broker/internal/approve"
	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/grants"
	"github.com/dszp/agent-gate/broker/internal/manifest"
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
			Apply: b.apply, Deny: b.deny, EnrollCode: b.takeEnrollCode, AdminPayload: b.adminPayload,
			Lock: func(what grants.Target) error { b.mu.Lock(); defer b.mu.Unlock(); return b.lock(what) },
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

func (b *broker) deny(ids []string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.expireAdmin()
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

func (b *broker) apply(p approve.Payload, pk store.Passkey, prf []byte, platform string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ctx.Err() != nil {
		return errors.New("broker shutting down")
	}
	if !b.hasPasskey(pk.ID) {
		return errors.New("passkey was removed")
	}
	b.expireAdmin()
	switch p.Action {
	case "revoke":
		if err := b.store.RevokeApprovals(p.Approvals); err != nil {
			return err
		}
		b.log(audit.Event{Type: "revoke", Passkey: pk.ID, Result: "ok"})
		return nil
	case "admin":
		if id, ok := strings.CutPrefix(p.Admin, "remove-passkey "); ok {
			if len(b.store.Passkeys()) < 2 || !b.hasPasskey(id) {
				return errors.New("cannot remove this passkey")
			}
			if b.seal.RequirePRFEnabled() || b.cfg.RequirePRF {
				remaining := slices.ContainsFunc(b.store.Passkeys(), func(pk store.Passkey) bool {
					return pk.ID != id && pk.WrapDurable && pk.VerifiedWrap != "" && pk.VerifiedWrap == b.seal.PRFWrapFingerprint(pk.ID)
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
		return b.approveAdmin(p, pk.ID)
	case "install", "config":
		return b.approveAdmin(p, pk.ID)
	case "approve", "once", "unlock":
	default:
		return errors.New("unsupported approval action")
	}
	rows := map[string]store.Pending{}
	for _, row := range b.store.Pending() {
		rows[row.ID] = row
	}
	ids := slices.Concat(p.Pending, p.Once)
	for _, id := range ids {
		row := rows[id]
		if row.ID == "" || b.admin[id] != nil {
			return errors.New("a request is no longer pending")
		}
		if row.Ref != "" && row.VerifiedRef {
			ref, err := manifest.ParseRef(row.Ref)
			if row.Account == "" || err != nil || !ref.IsIDOnly() {
				return errors.New("request predates resolved identities; submit it again")
			}
		}
	}
	p.Approvals = slices.Clone(p.Approvals)
	for i := range p.Approvals {
		p.Approvals[i].Passkey = pk.ID
	}
	needKey := p.Unlock != nil
	for _, id := range p.Once {
		row := rows[id]
		if row.Account != "" && p.OnceTargets[id] != (store.Approval{Project: row.Project, Ref: row.Ref, Account: row.Account}) {
			return errors.New("one-time target changed")
		}
		if strings.HasPrefix(row.Action, "ssh-sign ") && b.items.Items[strings.TrimPrefix(row.Action, "ssh-sign ")].Kind != "ssh-group" {
			return errors.New("SSH group was removed")
		}
		if b.waitOwners[id] != nil {
			needKey = true
		}
	}
	if p.Unlock != nil {
		// Check the complete unlock before committing any pending rows. The
		// same immutable config is still held when we publish the grants.
		if err := grants.New(clock{}, nil).Apply(*p.Unlock, b.cfg.Tiers, b.items.Items); err != nil {
			return err
		}
	}
	defer b.lockIdle()
	if p.PRFRequested && !needKey {
		if len(prf) > 0 && b.seal.PRFUnlocked() && b.seal.PRFWrapFingerprint(pk.ID) == "" {
			if err := b.verifyPRFWrap(pk, prf, platform, false); err != nil {
				return err
			}
		} else if err := b.store.RecordPRF(pk.ID, platform, len(prf) > 0); err != nil {
			return err
		}
	}
	if needKey {
		if err := b.unlockVerified(pk, prf, platform); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(b.ctx, 25*time.Second)
		defer cancel()
		if err := b.discover(ctx, b.cfg, b.items); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(b.ctx, 25*time.Second)
	defer cancel()
	var failed []string
	for _, id := range ids {
		row := rows[id]
		if row.Ref != "" && !row.VerifiedRef && !b.verifyPendingRef(ctx, row) {
			failed = append(failed, id)
		}
	}
	if len(failed) == 0 {
		if err := b.store.ResolvePending(ids, p.Approvals, 0); err != nil {
			return err
		}
	}
	if p.Unlock != nil {
		if err := b.grants.Apply(*p.Unlock, b.cfg.Tiers, b.items.Items); err != nil {
			return err
		}
		b.cancelOpenIfChanged()
		b.log(audit.Event{Type: "unlock", Passkey: pk.ID, Result: "ok"})
	}
	if len(failed) > 0 {
		if p.Unlock != nil {
			b.scheduleDisplay(true)
			b.wake()
		}
		return &web.RefVerificationError{IDs: failed, Unlocked: p.Unlock != nil}
	}
	for _, id := range p.Pending {
		b.answer(id, "", false)
	}
	for _, id := range p.Once {
		b.answer(id, "", true)
	}
	if len(ids) > 0 {
		b.log(audit.Event{Type: "approve", Passkey: pk.ID, Result: "ok"})
	}
	if needKey {
		b.scheduleDisplay(true)
	}
	b.wake()
	return nil
}

func (b *broker) unlockVerified(pk store.Passkey, prf []byte, platform string) error {
	required := b.cfg.RequirePRF || b.seal.RequirePRFEnabled()
	if len(prf) == 0 {
		if err := b.store.RecordPRF(pk.ID, platform, false); err != nil {
			return err
		}
		if required {
			return errors.New("a PRF-capable passkey is necessary")
		}
		return b.seal.Unlock(nil, "")
	}
	if err := b.verifyPRFWrap(pk, prf, platform, !required); err != nil {
		return err
	}
	if b.cfg.RequirePRF && !b.seal.RequirePRFEnabled() {
		return b.seal.RequirePRF(b.store.PRFEvidence())
	}
	return nil
}

func (b *broker) verifyPRFWrap(pk store.Passkey, prf []byte, platform string, provisionFromMachine bool) error {
	hadWrap := b.seal.PRFWrapFingerprint(pk.ID) != ""
	if !hadWrap && b.seal.PRFUnlocked() {
		if err := b.seal.AddPRFWrap(pk.ID, prf); err != nil {
			return errors.Join(err, b.store.RecordPRF(pk.ID, platform, false))
		}
	}
	err := b.seal.UnlockWithPRF(prf, pk.ID, provisionFromMachine)
	fingerprint := ""
	if err == nil {
		fingerprint, err = b.seal.SyncPRFWrap(pk.ID)
	}
	if err == nil && !hadWrap {
		b.log(audit.Event{Type: "prf-wrap-add", Passkey: pk.ID, Result: "ok"})
	}
	return errors.Join(err, b.store.RecordPRFWrap(pk.ID, platform, err == nil, fingerprint))
}
