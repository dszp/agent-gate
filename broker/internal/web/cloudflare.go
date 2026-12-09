package web

import (
	"errors"
	"fmt"
	"sort"

	"github.com/dszp/agent-gate/broker/internal/approve"
	"github.com/dszp/agent-gate/broker/internal/cfmint"
	"github.com/dszp/agent-gate/broker/internal/cfscope"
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
// confirmation: the minter, the account and one line per group.
type CFView struct {
	Minter      string   `json:"minter"`
	MinterLabel string   `json:"minterLabel,omitempty"`
	Account     string   `json:"account,omitempty"`
	Mode        string   `json:"mode,omitempty"`
	Lines       []cfLine `json:"lines"`
}

// cfPendingView is a pending Cloudflare row: its scope, the digest the page
// sends back with a selection, and the modes it can be approved in. Problem
// says why it cannot be approved as shown.
type cfPendingView struct {
	CFView
	Digest  string   `json:"digest"`
	Modes   []string `json:"modes"`
	Problem string   `json:"problem,omitempty"`
}

// cfSel is the owner's choice for one Cloudflare row. Digest is the one the
// page showed; a row whose digest differs is refused.
type cfSel struct {
	Mode   string `json:"mode"`
	Digest string `json:"digest"`
}

var errCFNotVerified = errors.New("the Cloudflare minter has not been verified, so its permission groups can't be shown by name")

// cfScopeOf parses a row's stored scope and checks it still digests to the
// row's digest.
func cfScopeOf(p store.Pending) (cfscope.Scope, error) {
	sc, err := cfscope.Parse(p.CFScope)
	if err != nil || sc.Digest() != p.Digest || sc.Minter != p.CFMinter {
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
	sc, err := cfScopeOf(p)
	if err != nil {
		pv.Minter, pv.Problem = visible(p.CFMinter), err.Error()
		return pv
	}
	v, err := s.cfView(p.CFMinter, sc, "")
	pv.CFView = *v
	if err != nil {
		pv.Problem = err.Error()
	}
	return pv
}

// buildCF adds the selected Cloudflare rows to p: one decision each, its ID
// also in Pending (ruling F6). Every row must be a scope request whose
// digest is the one the page showed, in a mode on offer, and every group
// must be shown by name.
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
		// Two scopes for one project: whichever recorded last would win.
		if projects[pe.Project] {
			return bad("approve one Cloudflare scope per project at a time; untick the other")
		}
		projects[pe.Project] = true
		if pe.Kind != store.KindCFScope {
			return bad("only Cloudflare scope requests take a mode")
		}
		if choice.Digest != pe.Digest {
			return bad("the Cloudflare request changed since the page showed it; reload")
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
