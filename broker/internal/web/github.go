package web

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/dszp/agent-gate/broker/internal/approve"
	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/ghmint"
	"github.com/dszp/agent-gate/broker/internal/ghscope"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// ghLine is one line of a GitHub scope (ghscope.Lines): a permission, a
// repository or the repository count, with its mark.
type ghLine struct {
	Text string `json:"text"`
	Mark string `json:"mark,omitempty"`
}

// GHView describes a GitHub scope on a pending row, in the confirmation and
// among the approved scopes: the minter, its account, and every permission
// and repository. Window is a per-change request's: the one asked for on a
// pending row, the one chosen in the confirmation. NoProject marks a change
// asked outside any project.
type GHView struct {
	Minter      string   `json:"minter"`
	MinterLabel string   `json:"minterLabel,omitempty"`
	Account     string   `json:"account,omitempty"`
	Window      string   `json:"window,omitempty"`
	NoProject   bool     `json:"noProject,omitempty"`
	Lines       []ghLine `json:"lines"`
}

// ghPendingView is a pending GitHub row: its scope and the digest the page
// sends back. A per-change request (Change) is approved for one of Hours,
// whole hours up to the window asked. Problem says why it cannot be approved
// as shown.
type ghPendingView struct {
	GHView
	Digest  string     `json:"digest"`
	Change  bool       `json:"change,omitempty"`
	Hours   []hourChip `json:"hours,omitempty"`
	Problem string     `json:"problem,omitempty"`
}

// ghSel is the owner's choice for one GitHub row: hours for a per-change
// request, nothing for a project scope. Digest is the one the page showed; a
// row whose digest differs is refused.
type ghSel struct {
	Hours  int    `json:"hours"`
	Digest string `json:"digest"`
}

// ghView builds the view of sc under minter. The account is the configured
// one, which verification requires the installation to report.
func (s *server) ghView(minter string, sc ghscope.Scope) *GHView {
	v := &GHView{Minter: visible(minter), Lines: []ghLine{}}
	if cfg := s.d.Items.GitHub; cfg != nil {
		m := cfg.Minters[minter]
		v.MinterLabel, v.Account = visible(m.Label), visible(m.Account)
	}
	for _, l := range ghscope.Lines(sc) {
		v.Lines = append(v.Lines, ghLine{Text: visible(l.Text), Mark: l.Mark})
	}
	return v
}

// ghMaxHours is the longest window a change row can be approved for: the one
// asked, cut to change_max. The owner can shorten a request, never lengthen
// it.
func (s *server) ghMaxHours(p store.Pending) int {
	cfg := s.d.Items.GitHub
	if cfg == nil {
		return 0
	}
	return int(min(p.GHWindow, cfg.ChangeMax) / time.Hour)
}

// ghScopeOf parses a row's stored scope and checks it still digests to the
// row's digest (the scope's own, or the change's with the minter and window)
// and that its kind of request may hold it.
func ghScopeOf(p store.Pending) (ghscope.Scope, error) {
	change := p.Kind == store.KindGHChange
	sc, err := ghscope.Parse(p.GHScope)
	digest := sc.Digest()
	if change {
		digest = ghscope.ChangeDigest(sc.Canonical(), p.GHMinter, p.GHWindow)
	}
	if err != nil || digest != p.Digest || sc.Minter != p.GHMinter {
		return ghscope.Scope{}, errors.New("the stored GitHub scope does not match its request")
	}
	if change {
		err = sc.ForChange()
	} else {
		err = sc.ForProject()
	}
	return sc, err
}

// ghPending is the view of a pending GitHub row.
func (s *server) ghPending(p store.Pending) *ghPendingView {
	pv := &ghPendingView{Digest: p.Digest, Change: p.Kind == store.KindGHChange}
	sc, err := ghScopeOf(p)
	pv.GHView = *s.ghView(p.GHMinter, sc)
	pv.NoProject = p.GHNoProject
	if pv.Change {
		pv.Window = fmtDur(p.GHWindow)
		if n := s.ghMaxHours(p); n > 0 {
			pv.Hours = hourChips(time.Duration(n) * time.Hour)
		}
	}
	configured := false
	if cfg := s.d.Items.GitHub; cfg != nil {
		_, configured = cfg.Minters[p.GHMinter]
	}
	switch {
	case !configured:
		pv.Problem = fmt.Sprintf("no GitHub minter %q is configured", pv.Minter)
	case err != nil:
		pv.Problem = visible(err.Error())
	}
	return pv
}

// buildGH adds the selected GitHub rows to p: one decision each, its ID also
// in Pending. Every row's digest must be the one the page showed. A project
// scope is approved at most once per project; a change for whole hours up to
// the window asked. The scope comes from the row, so nothing on the page can
// widen it.
func (s *server) buildGH(sel map[string]ghSel, p *approve.Payload, x *buildExtra) error {
	projects := map[string]bool{}
	for _, id := range slices.Sorted(maps.Keys(sel)) {
		choice := sel[id]
		pe, ok := x.pending[id]
		if !ok {
			return bad("a request is no longer pending; reload")
		}
		if pe.Kind != store.KindGHScope && pe.Kind != store.KindGHChange {
			return bad("only GitHub requests are approved this way")
		}
		if choice.Digest != pe.Digest {
			return bad("the GitHub request changed since the page showed it; reload")
		}
		pv := s.ghPending(pe)
		if pv.Problem != "" {
			return bad("cannot approve the GitHub request: %s", pv.Problem)
		}
		d := approve.GHDecision{ID: id, Project: pe.Project, Minter: pe.GHMinter, Digest: pe.Digest}
		if pv.Change {
			maxHours := s.ghMaxHours(pe)
			if choice.Hours < 1 || choice.Hours > maxHours {
				return bad("approve the GitHub change for 1 to %d hours", maxHours)
			}
			d.Kind, d.Window = "change", time.Duration(choice.Hours)*time.Hour
			pv.Window = fmtDur(d.Window)
		} else {
			if choice.Hours != 0 {
				return bad("a GitHub scope request takes no hours")
			}
			// Two scopes for one project: whichever recorded last would win.
			if projects[pe.Project] {
				return bad("approve one GitHub scope per project at a time; untick the other")
			}
			projects[pe.Project] = true
			d.Kind = "scope"
		}
		p.GH = append(p.GH, d)
		p.Pending = append(p.Pending, id)
		x.gh[id] = &pv.GHView
	}
	return nil
}

// buildGHRevoke adds the selected projects' approved GitHub scopes to a
// revoke.
func (s *server) buildGHRevoke(projects []string, p *approve.Payload, x *buildExtra) error {
	if err := uniq(projects, "a GitHub scope"); err != nil {
		return err
	}
	byProject := map[string]store.GHScopeApproval{}
	for _, a := range s.d.Store.GH().Scopes {
		byProject[a.Project] = a
	}
	for _, project := range projects {
		a, ok := byProject[project]
		if !ok {
			return bad("a GitHub approval no longer exists; reload")
		}
		p.GHRevoke = append(p.GHRevoke, project)
		x.ghRevoke[project] = s.approvedGHView(a)
	}
	return nil
}

// approvedGHView is the view of an approved scope. One that no longer parses
// shows no lines and can still be revoked.
func (s *server) approvedGHView(a store.GHScopeApproval) *GHView {
	sc, err := ghscope.Parse(a.Scope)
	if err != nil {
		return &GHView{Minter: visible(a.Minter), Lines: []ghLine{}}
	}
	return s.ghView(a.Minter, sc)
}

// GHStateView is the GitHub part of /api/state: live tokens, the configured
// minters and the approved scopes. No token value and no app key is held
// anywhere it could be read from.
type GHStateView struct {
	Tokens []ghTokenView `json:"tokens"`
	// Changes are approved per-change requests with no live token: none
	// asked for yet, the last one expired, or the mint failed.
	Changes []ghChangeView `json:"changes,omitempty"`
	Minters []ghMinterView `json:"minters"`
	Scopes  []ghScopeView  `json:"scopes"`
	// AwaitingRevoke counts tokens opgate stopped serving but has not yet
	// revoked at GitHub.
	AwaitingRevoke int `json:"awaitingRevoke"`
	// Askpass is set while helper_fallback = "askpass": a refusal then hands
	// git on to a credential opgate did not mint.
	Askpass bool `json:"askpass,omitempty"`
}

// ghTokenView is one live token: Title is the project path or the change ID,
// Until the end of its window (the arm's, or the change's).
type ghTokenView struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"` // daily or change
	Title       string `json:"title"`
	Origin      string `json:"origin,omitempty"`
	Minter      string `json:"minter"`
	MinterLabel string `json:"minterLabel,omitempty"`
	Until       string `json:"until"`
}

// ghChangeView is an approved per-change request with no live token. ID is
// what the page's Lock names.
type ghChangeView struct {
	ID          string `json:"id"`
	Origin      string `json:"origin,omitempty"`
	Minter      string `json:"minter"`
	MinterLabel string `json:"minterLabel,omitempty"`
	Until       string `json:"until"`
	Error       string `json:"error,omitempty"`
}

// ghMinterView is a configured minter and what its last verification found.
type ghMinterView struct {
	Name          string   `json:"name"`
	Label         string   `json:"label,omitempty"`
	Account       string   `json:"account"`
	AccountType   string   `json:"accountType"`
	Status        string   `json:"status"` // verified, failed or not verified
	Error         string   `json:"error,omitempty"`
	Permissions   []string `json:"permissions,omitempty"`
	Selection     string   `json:"selection,omitempty"`
	Suspended     bool     `json:"suspended,omitempty"`
	LastMintError string   `json:"lastMintError,omitempty"`
}

// ghScopeView is an approved scope. Project is the exact key a revoke names;
// the page sends it back and never renders it.
type ghScopeView struct {
	Project string `json:"project"`
	Title   string `json:"title"`
	Origin  string `json:"origin,omitempty"`
	GHView
}

// ghState builds the GitHub view. It is nil when the daemon wired nothing, or
// when no minter is configured and no record is left: records outlive the
// config that made them, and must stay lockable and revocable.
func (s *server) ghState() *GHStateView {
	if s.d.GitHub == nil {
		return nil
	}
	cfg, snap, st := s.d.Items.GitHub, s.d.GitHub(), s.d.Store.GH()
	if !cfg.Active() && len(snap.Tokens)+len(snap.Changes)+len(st.Scopes)+snap.AwaitingRevoke == 0 {
		return nil
	}
	out := &GHStateView{Tokens: []ghTokenView{}, Minters: []ghMinterView{}, Scopes: []ghScopeView{}, AwaitingRevoke: snap.AwaitingRevoke}
	label := func(minter string) string {
		if cfg == nil {
			return ""
		}
		return visible(cfg.Minters[minter].Label)
	}
	title := func(project string) string {
		if p := remotePath(project); p != "" {
			return visible(p)
		}
		return visible(project)
	}
	live := map[string]bool{}
	for _, t := range snap.Tokens {
		name := title(t.Project)
		if t.Mode == ghmint.ModeChange {
			name, live[t.Change] = visible(t.Change), true
		}
		out.Tokens = append(out.Tokens, ghTokenView{ID: t.ID, Kind: t.Mode, Title: name, Origin: t.Origin,
			Minter: visible(t.Minter), MinterLabel: label(t.Minter), Until: stamp(t.WindowEnd)})
	}
	for _, c := range snap.Changes {
		if !live[c.ID] {
			out.Changes = append(out.Changes, ghChangeView{ID: visible(c.ID), Origin: c.Origin, Minter: visible(c.Minter),
				MinterLabel: label(c.Minter), Until: stamp(c.Until), Error: visible(c.MintError)})
		}
	}
	if cfg != nil {
		out.Askpass = cfg.HelperFallback == "askpass"
		for _, name := range sortedKeys(cfg.Minters) {
			m, got := cfg.Minters[name], snap.Minters[name]
			v := ghMinterView{Name: visible(name), Label: visible(m.Label), Account: visible(m.Account), AccountType: m.AccountType,
				Status: "not verified", Error: visible(got.Error), Selection: visible(got.Selection), Suspended: got.Suspended,
				LastMintError: visible(got.LastMintError)}
			// A status made before the minter was re-pointed is none.
			if ghmint.VerifiedAs(got, m) {
				v.Status = "failed"
				if got.OK {
					v.Status = "verified"
				}
			}
			for _, perm := range sortedKeys(got.Permissions) {
				v.Permissions = append(v.Permissions, visible(perm+": "+got.Permissions[perm]))
			}
			out.Minters = append(out.Minters, v)
		}
	}
	scopes := slices.Clone(st.Scopes)
	sort.Slice(scopes, func(i, j int) bool { return scopes[i].Project < scopes[j].Project })
	for _, a := range scopes {
		out.Scopes = append(out.Scopes, ghScopeView{Project: a.Project, Title: title(a.Project), Origin: a.Origin, GHView: *s.approvedGHView(a)})
	}
	return out
}

// lockGH is the page's Lock for one GitHub token, or for all with an empty
// record ID. The record must be one the page shows as live. The GitHub calls
// run outside every broker lock.
func (s *server) lockGH(w http.ResponseWriter, recordID string) {
	if s.d.GHLock == nil || s.d.GitHub == nil ||
		(recordID != "" && !slices.ContainsFunc(s.d.GitHub().Tokens, func(t store.GHToken) bool { return t.ID == recordID })) {
		apiError(w, http.StatusBadRequest, "unknown GitHub token")
		return
	}
	s.finishGHLock(w, s.d.GHLock(recordID), recordID, "unknown GitHub token")
}

// lockGHChange is the page's Lock for an approved per-change request, by its
// ID. The change must be one the page lists.
func (s *server) lockGHChange(w http.ResponseWriter, changeID string) {
	if s.d.GHLockChange == nil || s.d.GitHub == nil ||
		!slices.ContainsFunc(s.d.GitHub().Changes, func(c store.GHChange) bool { return c.ID == changeID }) {
		apiError(w, http.StatusBadRequest, "unknown GitHub change")
		return
	}
	s.finishGHLock(w, s.d.GHLockChange(changeID), "change "+changeID, "unknown GitHub change")
}

// finishGHLock audits a lock and answers it.
func (s *server) finishGHLock(w http.ResponseWriter, err error, detail, unknown string) {
	ev := audit.Event{Type: "web-lock", Result: "ok", Tier: "gh", Detail: detail}
	if err == nil {
		s.audit(ev)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	var ge *ghmint.Error
	switch {
	case errors.As(err, &ge) && ge.Word == "not_found":
		apiError(w, http.StatusBadRequest, unknown)
		return
	case errors.As(err, &ge):
		// Serving has stopped; the revoke is retried by the broker.
		ev.Result, ev.Detail = "failed", strings.TrimSpace(detail+" "+ge.Detail)
		s.audit(ev)
		apiError(w, http.StatusBadGateway, ge.Detail)
		return
	}
	ev.Result = "failed"
	s.audit(ev)
	apiError(w, http.StatusBadGateway, "the GitHub lock did not finish")
}
