package daemon

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/dszp/agent-gate/broker/internal/approve"
	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/ghmint"
	"github.com/dszp/agent-gate/broker/internal/ghscope"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// ghApproved is one GitHub decision prepareGH checked: what commitGH
// records.
type ghApproved struct {
	d       approve.GHDecision
	row     store.Pending
	scope   []byte // canonical
	summary string
	// identity is the installation the minter points at now: the approval
	// is bound to it.
	identity store.GHIdentity
}

// audit fills g with the complete approved scope.
func (a ghApproved) audit(g *audit.GH) *audit.GH {
	ghmint.ScopeAudit(g, a.scope)
	return g
}

var errGHChanged = errors.New("a GitHub request changed; reload")

// ghUpdate writes the GitHub state. A test replaces it to make the write
// fail.
var ghUpdate = func(s *store.Store, f func(*store.GHState) error) error { return s.UpdateGH(f) }

// ghRefusal turns a ghscope or ghmint refusal into an approval error that
// leads with its failure word.
func ghRefusal(err error) error {
	var se *ghscope.Error
	if errors.As(err, &se) {
		return errors.New(se.Word + ": " + se.Detail)
	}
	var me *ghmint.Error
	if errors.As(err, &me) {
		return errors.New(me.Word + ": " + me.Detail)
	}
	return errors.New("mint_failed: the GitHub minter could not be checked")
}

// prepareGH checks every GitHub decision in the plan against its row. It
// runs under b.mu with the seal open. A minter not yet verified, or whose
// last check failed, is verified here: the one GitHub call allowed under
// b.mu (approval-time verification). Each minter is held for the length of
// the call and released on return. Any refusal refuses the whole approval;
// nothing is recorded.
func (b *broker) prepareGH(ctx context.Context, plan *applyPlan) error {
	if len(plan.p.GH) == 0 {
		return nil
	}
	cfg := b.ghCfg.Load()
	if !cfg.Active() {
		return errors.New("GitHub is not configured")
	}
	held := map[string]string{}
	defer func() {
		for minter, reason := range held {
			b.gh.Release(minter, reason)
		}
	}()
	// One scope decision per project: two would leave the stored scope to
	// whichever was recorded last.
	projects := map[string]bool{}
	for _, d := range plan.p.GH {
		if d.Kind != "scope" {
			continue
		}
		if projects[d.Project] {
			return errors.New("approve one GitHub scope per project at a time")
		}
		projects[d.Project] = true
	}
	for _, d := range plan.p.GH {
		row := plan.rows[d.ID]
		s, err := checkGHDecision(cfg, d, row)
		if err != nil {
			return err
		}
		// The machine that asked must still be the one configured under
		// its remote name.
		if row.Origin != "" {
			if e, ok := b.remoteEntry(row.Origin); !ok || originBind(e) != row.OriginBind {
				return fmt.Errorf("remote %s is no longer configured as the machine that asked; it must ask again", row.Origin)
			}
		} else if row.OriginBind != "" {
			return errGHChanged
		}
		if _, ok := held[d.Minter]; !ok {
			// Hold reasons are a set: the row ID keeps this one ours.
			reason := "approve " + d.ID
			if err := b.gh.Load(d.Minter, reason); err != nil {
				return ghRefusal(err)
			}
			held[d.Minter] = reason
		}
		// A status from before a re-point of the minter is no verification.
		if st := b.store.GH().Minters[d.Minter]; !st.OK || !ghmint.VerifiedAs(st, cfg.Minters[d.Minter]) {
			if _, err := b.gh.Verify(ctx, d.Minter); err != nil {
				if ctx.Err() != nil {
					return errBudget
				}
				return ghRefusal(err)
			}
		}
		plan.gh = append(plan.gh, ghApproved{d: d, row: row, scope: s.Canonical(), summary: ghscope.Summary(ghscope.Lines(s)),
			identity: ghmint.IdentityOf(cfg.Minters[d.Minter])})
	}
	return nil
}

// checkGHDecision checks a decision against its row: the kind, project,
// minter and digest the owner saw, a scope that still parses to that digest
// and passes its class rules, and for a change a window the owner may only
// shorten.
func checkGHDecision(cfg *config.GitHub, d approve.GHDecision, row store.Pending) (ghscope.Scope, error) {
	wantKind := map[string]string{"scope": store.KindGHScope, "change": store.KindGHChange}[d.Kind]
	if wantKind == "" || row.Kind != wantKind || row.Project != d.Project || row.GHMinter != d.Minter || row.Digest != d.Digest {
		return ghscope.Scope{}, errGHChanged
	}
	if _, ok := cfg.Minters[d.Minter]; !ok {
		return ghscope.Scope{}, fmt.Errorf("no GitHub minter %q is configured", d.Minter)
	}
	s, err := ghscope.Parse(row.GHScope)
	if err != nil || s.Minter != d.Minter {
		return ghscope.Scope{}, errGHChanged
	}
	if d.Kind == "scope" {
		if d.Window != 0 {
			return ghscope.Scope{}, errors.New("a GitHub project scope takes no window")
		}
		if s.Digest() != d.Digest {
			return ghscope.Scope{}, errGHChanged
		}
		if err := s.ForProject(); err != nil {
			return ghscope.Scope{}, ghRefusal(err)
		}
		return s, nil
	}
	if d.Window < time.Hour || d.Window%time.Hour != 0 || d.Window > row.GHWindow || d.Window > cfg.ChangeMax {
		return ghscope.Scope{}, fmt.Errorf("the change's window must be whole hours from 1h to %dh", min(row.GHWindow, cfg.ChangeMax)/time.Hour)
	}
	if ghscope.ChangeDigest(s.Canonical(), d.Minter, row.GHWindow) != d.Digest {
		return ghscope.Scope{}, errGHChanged
	}
	if err := s.ForChange(); err != nil {
		return ghscope.Scope{}, ghRefusal(err)
	}
	return s, nil
}

// checkGHRevoke refuses a revoke naming a project with no approved GitHub
// scope. It changes nothing: commitGH removes the approvals. Needs b.mu.
func (b *broker) checkGHRevoke(projects []string) error {
	for _, project := range projects {
		if _, ok := b.ghApproval(project); !ok {
			return errors.New("a GitHub approval no longer exists; reload")
		}
	}
	return nil
}

// commitGH records the plan's GitHub decisions: each change is stored with
// its window starting now, each scope replaces the project's earlier one,
// and each revoke removes one. A daily token minted for a scope that is
// replaced or revoked no longer matches its approval: the next pass revokes
// it, and the kick below starts that pass now. It runs under b.mu after the
// final budget check and makes no network call.
func (b *broker) commitGH(plan *applyPlan) error {
	if len(plan.gh) == 0 && len(plan.p.GHRevoke) == 0 {
		return nil
	}
	now := time.Now().UTC()
	_, _, allEpoch := b.grants.ArmState()
	var events []audit.Event
	var changes []store.GHChange
	err := ghUpdate(b.store, func(s *store.GHState) error {
		events, changes = nil, nil
		for _, a := range plan.gh {
			if a.d.Kind == "change" {
				c := store.GHChange{ID: a.d.ID, Project: a.d.Project, Origin: a.row.Origin, Minter: a.d.Minter, Digest: a.d.Digest,
					Scope: a.scope, Window: a.d.Window, ApprovedAt: now, Until: now.Add(a.d.Window).Truncate(time.Second),
					Passkey: plan.pk.ID, NoProject: a.row.GHNoProject, AllEpoch: allEpoch, Identity: a.identity,
					OriginBind: a.row.OriginBind}
				s.Changes = append(s.Changes, c)
				changes = append(changes, c)
				events = append(events, audit.Event{Type: "gh-scope-approve", Result: "ok", Passkey: plan.pk.ID, Project: a.d.Project,
					Detail: a.d.ID, GH: a.audit(&audit.GH{Minter: a.d.Minter, Scope: a.summary, Change: a.d.ID, Mode: ghmint.ModeChange, Expires: c.Until})})
				continue
			}
			s.Scopes = slices.DeleteFunc(s.Scopes, func(x store.GHScopeApproval) bool { return x.Project == a.d.Project })
			s.Scopes = append(s.Scopes, store.GHScopeApproval{Project: a.d.Project, Origin: a.row.Origin, Minter: a.d.Minter,
				Digest: a.d.Digest, Scope: a.scope, ApprovedAt: now, Passkey: plan.pk.ID, Identity: a.identity,
				OriginBind: a.row.OriginBind})
			events = append(events, audit.Event{Type: "gh-scope-approve", Result: "ok", Passkey: plan.pk.ID, Project: a.d.Project,
				Detail: a.d.ID, GH: a.audit(&audit.GH{Minter: a.d.Minter, Scope: a.summary, Mode: ghmint.ModeDaily})})
		}
		for _, project := range plan.p.GHRevoke {
			i := slices.IndexFunc(s.Scopes, func(x store.GHScopeApproval) bool { return x.Project == project })
			if i < 0 {
				return errors.New("a GitHub approval no longer exists; reload")
			}
			old := s.Scopes[i]
			s.Scopes = slices.Delete(s.Scopes, i, i+1)
			g := &audit.GH{Minter: old.Minter, Mode: ghmint.ModeDaily}
			ghmint.ScopeAudit(g, old.Scope)
			events = append(events, audit.Event{Type: "gh-scope-revoke", Result: "ok", Passkey: plan.pk.ID, Project: project, GH: g})
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, e := range events {
		b.log(e)
	}
	for _, c := range changes {
		// Held only now that the change is recorded, while the seal is
		// still open: the key stays in memory until the change ends, so
		// its tokens can be minted with the seal closed.
		if err := b.gh.Load(c.Minter, ghmint.ChangeReason(c.ID)); err != nil {
			b.log(audit.Event{Type: "gh-mint", Result: "failed", Project: c.Project, Detail: "the minter could not be held: " + ghErrText(err),
				GH: &audit.GH{Minter: c.Minter, Change: c.ID, Mode: ghmint.ModeChange, Expires: c.Until}})
		}
	}
	b.kickGH()
	return nil
}

// ghErrText is a ghmint or ghscope refusal as "<word>: <detail>".
func ghErrText(err error) string {
	var me *ghmint.Error
	if errors.As(err, &me) {
		return me.Word + ": " + me.Detail
	}
	var se *ghscope.Error
	if errors.As(err, &se) {
		return se.Word + ": " + se.Detail
	}
	return "verification did not run"
}
