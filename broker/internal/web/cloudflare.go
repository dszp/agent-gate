package web

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/dszp/agent-gate/broker/internal/approve"
	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/cfmint"
	"github.com/dszp/agent-gate/broker/internal/cfscope"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// cfModes are the modes the owner can pick for a project scope. Stored mode
// arrives later; until then a selection naming it is refused.
var cfModes = []string{"daily"}

// cfLine is one permission group of a scope as the owner sees it: the
// group's real name, every resource it applies to, and its broad marks.
type cfLine struct {
	Group      string   `json:"group"`
	Resources  []string `json:"resources"`
	Broad      []string `json:"broad,omitempty"`
	Unresolved bool     `json:"unresolved,omitempty"`
}

// CFView describes a Cloudflare scope on a pending row and in the
// confirmation: the minter, the account and one line per group. Lifetime is
// a per-change token's: the one asked for on a pending row, the one chosen
// in the confirmation.
type CFView struct {
	Minter      string   `json:"minter"`
	MinterLabel string   `json:"minterLabel,omitempty"`
	Account     string   `json:"account,omitempty"`
	Mode        string   `json:"mode,omitempty"`
	Lifetime    string   `json:"lifetime,omitempty"`
	Lines       []cfLine `json:"lines"`
}

// cfPendingView is a pending Cloudflare row: its scope, the digest the page
// sends back with a selection, and how it is approved. A project scope is
// approved in one of Modes; a per-change request (Change) for one of Hours,
// whole hours up to the lifetime asked. Problem says why it cannot be
// approved as shown.
type cfPendingView struct {
	CFView
	Digest  string     `json:"digest"`
	Modes   []string   `json:"modes,omitempty"`
	Change  bool       `json:"change,omitempty"`
	Hours   []hourChip `json:"hours,omitempty"`
	Problem string     `json:"problem,omitempty"`
}

// hourChip is one lifetime a per-change request can be approved for.
type hourChip struct {
	Label   string `json:"label"`
	Hours   int    `json:"hours"`
	Default bool   `json:"default,omitempty"`
}

// cfSel is the owner's choice for one Cloudflare row: a mode for a project
// scope, hours for a per-change request. Digest is the one the page showed;
// a row whose digest differs is refused.
type cfSel struct {
	Mode   string `json:"mode"`
	Digest string `json:"digest"`
	Hours  int    `json:"hours"`
}

var errCFNotVerified = errors.New("the Cloudflare minter has not been verified, so its permission groups can't be shown by name")

// cfScopeOf parses a row's stored scope and checks it still digests to the
// row's digest: the scope's own for a project scope, the scope's with the
// minter and lifetime for a per-change request.
func cfScopeOf(p store.Pending) (cfscope.Scope, error) {
	sc, err := cfscope.Parse(p.CFScope)
	digest := sc.Digest()
	if p.Kind == store.KindCFChange {
		digest = cfscope.ChangeDigest(sc.Canonical(), p.CFMinter, p.CFLifetime)
	}
	if err != nil || digest != p.Digest || sc.Minter != p.CFMinter {
		return cfscope.Scope{}, errors.New("the stored Cloudflare scope does not match its request")
	}
	return sc, nil
}

// cfLines describes sc with the minter's cached permission groups, the same
// snapshot the broker checks the request against. The error names the first
// group the minter does not report, or says the minter has none cached; the
// lines are returned either way, for display.
func (s *server) cfLines(minter string, sc cfscope.Scope) ([]cfLine, error) {
	st := s.d.Store.CF().Minters[minter]
	raw := cfscope.Lines(sc, cfmint.GroupsOf(st))
	out := make([]cfLine, 0, len(raw))
	var err error
	if len(st.Groups) == 0 {
		err = errCFNotVerified
	}
	for _, l := range raw {
		line := cfLine{Group: visible(l.Group), Unresolved: l.Unresolved}
		for _, r := range l.Resources {
			line.Resources = append(line.Resources, visible(r))
		}
		for _, b := range l.Broad {
			line.Broad = append(line.Broad, visible(b))
		}
		if l.Unresolved && err == nil {
			err = fmt.Errorf("permission group %s is not one the minter reports", line.Group)
		}
		out = append(out, line)
	}
	return out, err
}

// cfView builds the view of sc. A project scope names one account.
func (s *server) cfView(minter string, sc cfscope.Scope, mode string) (*CFView, error) {
	lines, err := s.cfLines(minter, sc)
	v := &CFView{Minter: visible(minter), Mode: mode, Lines: lines}
	if cf := s.d.Items.Cloudflare; cf != nil {
		v.MinterLabel = visible(cf.Minters[minter].Label)
	}
	if len(sc.Accounts) == 1 {
		v.Account = sc.Accounts[0].AccountID
	}
	return v, err
}

// cfPending is the view of a pending Cloudflare row.
func (s *server) cfPending(p store.Pending) *cfPendingView {
	pv := &cfPendingView{Digest: p.Digest, Modes: cfModes}
	if p.Kind == store.KindCFChange {
		pv.Modes, pv.Change, pv.Hours = nil, true, hourChips(p.CFLifetime)
	}
	sc, err := cfScopeOf(p)
	if err != nil {
		pv.Minter, pv.Problem = visible(p.CFMinter), err.Error()
		return pv
	}
	v, err := s.cfView(p.CFMinter, sc, "")
	pv.CFView = *v
	if pv.Change {
		pv.Lifetime = fmtDur(p.CFLifetime)
	}
	if err != nil {
		pv.Problem = err.Error()
	}
	return pv
}

// hourChips are the lifetimes a per-change request can be approved for:
// the whole-hour chips up to the lifetime asked, which is the default. The
// owner can shorten a request, never lengthen it.
func hourChips(asked time.Duration) []hourChip {
	var out []hourChip
	for _, c := range changeChips(asked, asked) {
		d, _ := config.ParseDuration(c.Value)
		out = append(out, hourChip{Label: c.Label, Hours: int(d / time.Hour), Default: d == asked})
	}
	return out
}

// buildCF adds the selected Cloudflare rows to p: one decision each, its ID
// also in Pending (ruling F6). Every row's digest must be the one the page
// showed and every group must be shown by name. A scope request is approved
// in a mode on offer, at most one per project; a change request for hours
// (buildCFChange).
func (s *server) buildCF(sel map[string]cfSel, p *approve.Payload, x *buildExtra) error {
	ids := make([]string, 0, len(sel))
	for id := range sel {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	projects := map[string]bool{}
	for _, id := range ids {
		choice := sel[id]
		pe, ok := x.pending[id]
		if !ok {
			return bad("a request is no longer pending; reload")
		}
		if choice.Digest != pe.Digest {
			return bad("the Cloudflare request changed since the page showed it; reload")
		}
		if pe.Kind == store.KindCFChange {
			if err := s.buildCFChange(id, pe, choice, p, x); err != nil {
				return err
			}
			continue
		}
		// Two scopes for one project: whichever recorded last would win. A
		// change beside them is recorded apart and replaces nothing.
		if projects[pe.Project] {
			return bad("approve one Cloudflare scope per project at a time; untick the other")
		}
		projects[pe.Project] = true
		if pe.Kind != store.KindCFScope {
			return bad("only Cloudflare scope requests take a mode")
		}
		if choice.Hours != 0 {
			return bad("a Cloudflare scope request takes a mode, not hours")
		}
		if choice.Mode != "daily" {
			return bad("choose daily mode for the Cloudflare request")
		}
		sc, err := cfScopeOf(pe)
		if err != nil {
			return bad("%s", err.Error())
		}
		v, err := s.cfView(pe.CFMinter, sc, choice.Mode)
		if err != nil {
			return bad("cannot approve the Cloudflare request: %s", err.Error())
		}
		p.CF = append(p.CF, approve.CFDecision{ID: id, Kind: "scope", Project: pe.Project, Minter: pe.CFMinter, Digest: pe.Digest, Mode: choice.Mode})
		p.Pending = append(p.Pending, id)
		x.cf[id] = v
	}
	return nil
}

// buildCFChange adds a per-change request to p, for the hours the owner
// chose: whole hours from one up to the lifetime asked. The scope comes
// from the row, so nothing on the page can widen it.
func (s *server) buildCFChange(id string, pe store.Pending, choice cfSel, p *approve.Payload, x *buildExtra) error {
	if choice.Mode != "" {
		return bad("a Cloudflare change request takes hours, not a mode")
	}
	asked := int(pe.CFLifetime / time.Hour)
	if choice.Hours < 1 || choice.Hours > asked {
		return bad("approve the Cloudflare change for 1 to %d hours", asked)
	}
	sc, err := cfScopeOf(pe)
	if err != nil {
		return bad("%s", err.Error())
	}
	v, err := s.cfView(pe.CFMinter, sc, "")
	if err != nil {
		return bad("cannot approve the Cloudflare request: %s", err.Error())
	}
	lifetime := time.Duration(choice.Hours) * time.Hour
	v.Lifetime = fmtDur(lifetime)
	p.CF = append(p.CF, approve.CFDecision{ID: id, Kind: "change", Project: pe.Project, Minter: pe.CFMinter, Digest: pe.Digest, Lifetime: lifetime})
	p.Pending = append(p.Pending, id)
	x.cf[id] = v
	return nil
}

// buildCFRevoke adds the selected projects' approved scopes to a revoke.
func (s *server) buildCFRevoke(projects []string, p *approve.Payload, x *buildExtra) error {
	if err := uniq(projects, "a Cloudflare scope"); err != nil {
		return err
	}
	byProject := map[string]store.CFScopeApproval{}
	for _, a := range s.d.Store.CF().Scopes {
		byProject[a.Project] = a
	}
	for _, project := range projects {
		a, ok := byProject[project]
		if !ok {
			return bad("a Cloudflare approval no longer exists; reload")
		}
		p.CFRevoke = append(p.CFRevoke, project)
		v := &CFView{Minter: visible(a.Minter), Mode: a.Mode, Account: a.AccountID, Lines: []cfLine{}}
		if sc, err := cfscope.Parse(a.Scope); err == nil {
			v, _ = s.cfView(a.Minter, sc, a.Mode)
		}
		x.cfRevoke[project] = v
	}
	return nil
}

// CFStateView is the Cloudflare part of /api/state: live tokens, the
// configured minters and the approved scopes. No token value and no minter
// secret is held anywhere it could be read from.
type CFStateView struct {
	Tokens  []cfTokenView  `json:"tokens"`
	Minters []cfMinterView `json:"minters"`
	Scopes  []cfScopeView  `json:"scopes"`
	// AwaitingCleanup counts tokens opgate stopped serving but could not yet
	// delete at Cloudflare.
	AwaitingCleanup int `json:"awaitingCleanup"`
}

// cfTokenView is one live token: Title is the project path or the change ID.
type cfTokenView struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"` // daily or change
	Title       string `json:"title"`
	Origin      string `json:"origin,omitempty"`
	Minter      string `json:"minter"`
	MinterLabel string `json:"minterLabel,omitempty"`
	Expires     string `json:"expires"`
}

type cfMinterView struct {
	Name      string `json:"name"`
	Label     string `json:"label,omitempty"`
	Kind      string `json:"kind"`
	Status    string `json:"status"`
	Expires   string `json:"expires,omitempty"`
	LastError string `json:"lastError,omitempty"`
}

// cfScopeView is an approved scope as the pending row showed it. Project is
// the exact key a revoke names; the page sends it back and never renders it.
type cfScopeView struct {
	Project string `json:"project"`
	Title   string `json:"title"`
	Origin  string `json:"origin,omitempty"`
	CFView
}

// cfState builds the Cloudflare view, or nil when no minter is configured or
// the daemon wired nothing.
func (s *server) cfState() *CFStateView {
	cfg := s.d.Items.Cloudflare
	if !cfg.Active() || s.d.Cloudflare == nil {
		return nil
	}
	snap := s.d.Cloudflare()
	label := func(minter string) string { return visible(cfg.Minters[minter].Label) }
	out := &CFStateView{Tokens: []cfTokenView{}, Minters: []cfMinterView{}, Scopes: []cfScopeView{}, AwaitingCleanup: snap.AwaitingCleanup}
	for _, t := range snap.Tokens {
		title := t.Change
		if t.Mode == "daily" {
			title = t.Project
			if p := remotePath(t.Project); p != "" {
				title = p
			}
		}
		out.Tokens = append(out.Tokens, cfTokenView{ID: t.ID, Kind: t.Mode, Title: visible(title), Origin: t.Origin,
			Minter: visible(t.Minter), MinterLabel: label(t.Minter), Expires: stamp(t.Expires)})
	}
	for _, name := range sortedKeys(cfg.Minters) {
		m, st := cfg.Minters[name], snap.Minters[name]
		status := st.Status
		if status == "" {
			status = "not verified"
		}
		out.Minters = append(out.Minters, cfMinterView{Name: visible(name), Label: visible(m.Label), Kind: m.Kind, Status: visible(status),
			Expires: stamp(st.Expires), LastError: visible(st.LastError)})
	}
	scopes := slices.Clone(s.d.Store.CF().Scopes)
	sort.Slice(scopes, func(i, j int) bool { return scopes[i].Project < scopes[j].Project })
	for _, a := range scopes {
		v := &CFView{Minter: visible(a.Minter), MinterLabel: label(a.Minter), Mode: a.Mode, Account: a.AccountID, Lines: []cfLine{}}
		if sc, err := cfscope.Parse(a.Scope); err == nil {
			// The same minter group snapshot the pending row and the server
			// check use; a group it no longer reports comes back Unresolved.
			v, _ = s.cfView(a.Minter, sc, a.Mode)
		}
		title := a.Project
		if p := remotePath(a.Project); p != "" {
			title = p
		}
		out.Scopes = append(out.Scopes, cfScopeView{Project: a.Project, Title: visible(title), Origin: a.Origin, CFView: *v})
	}
	return out
}

// lockCF is the page's Lock for one Cloudflare token, or for all with an
// empty record ID. The record must be one the page shows as live. The
// Cloudflare calls run outside every broker lock.
func (s *server) lockCF(w http.ResponseWriter, recordID string) {
	if s.d.CFLock == nil || s.d.Cloudflare == nil || !s.d.Items.Cloudflare.Active() {
		apiError(w, http.StatusBadRequest, "unknown lock target")
		return
	}
	if recordID != "" && !slices.ContainsFunc(s.d.Cloudflare().Tokens, func(t store.CFToken) bool { return t.ID == recordID }) {
		apiError(w, http.StatusBadRequest, "unknown Cloudflare token")
		return
	}
	err := s.d.CFLock(recordID)
	ev := audit.Event{Type: "web-lock", Result: "ok", Tier: "cf", Detail: recordID}
	if err != nil {
		var ce *cfmint.Error
		switch {
		case errors.As(err, &ce) && ce.Word == "not_found":
			apiError(w, http.StatusBadRequest, "unknown Cloudflare token")
		case errors.As(err, &ce):
			// Serving has stopped; the delete is retried by the broker.
			ev.Result, ev.Detail = "failed", strings.TrimSpace(recordID+" "+ce.Detail)
			s.audit(ev)
			apiError(w, http.StatusBadGateway, ce.Detail)
		default:
			ev.Result = "failed"
			s.audit(ev)
			apiError(w, http.StatusBadGateway, "the Cloudflare lock did not finish")
		}
		return
	}
	s.audit(ev)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// changeChips are the lifetimes a per-change request offers: whole hours
// from one hour (the request's unit is whole hours, so a 30-minute chip
// would send Hours: 0 and be refused; ruling F20).
func changeChips(def, max time.Duration) []chip {
	return slices.DeleteFunc(chips(def, max), func(c chip) bool {
		d, err := config.ParseDuration(c.Value)
		return err != nil || d < time.Hour || d%time.Hour != 0
	})
}
