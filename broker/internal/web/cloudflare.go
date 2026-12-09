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
// is offered only when some vault can take a stored token.
var cfModes = []string{"daily", "stored"}

// storedDayChips are the stored-mode lifetimes the page offers, in days, up
// to the configured stored_max.
var storedDayChips = []int{30, 90, 180, 365}

const day = 24 * time.Hour

// VaultOption is a vault a stored-mode token can be written to.
type VaultOption struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// dayChip is one lifetime a stored-mode token can be approved for.
type dayChip struct {
	Label   string `json:"label"`
	Days    int    `json:"days"`
	Default bool   `json:"default,omitempty"`
}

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
//
// A stored-mode scope also names its vault (the label) and, once written,
// Item, the ref a project lists in secrets. ProjectVaults, on a pending scope
// row, are the vaults the owner can pick for stored mode.
type CFView struct {
	Minter        string        `json:"minter"`
	MinterLabel   string        `json:"minterLabel,omitempty"`
	Account       string        `json:"account,omitempty"`
	Mode          string        `json:"mode,omitempty"`
	Lifetime      string        `json:"lifetime,omitempty"`
	Vault         string        `json:"vault,omitempty"`
	Item          string        `json:"item,omitempty"`
	ProjectVaults []VaultOption `json:"projectVaults,omitempty"`
	Lines         []cfLine      `json:"lines"`
}

// cfPendingView is a pending Cloudflare row: its scope, the digest the page
// sends back with a selection, and how it is approved. A project scope is
// approved in one of Modes; a per-change request (Change) for one of Hours,
// whole hours up to the lifetime asked. Problem says why it cannot be
// approved as shown.
//
// Days are the stored-mode lifetimes on offer, when stored is one of Modes.
type cfPendingView struct {
	CFView
	Digest  string     `json:"digest"`
	Modes   []string   `json:"modes,omitempty"`
	Change  bool       `json:"change,omitempty"`
	Hours   []hourChip `json:"hours,omitempty"`
	Days    []dayChip  `json:"days,omitempty"`
	Problem string     `json:"problem,omitempty"`
}

// hourChip is one lifetime a per-change request can be approved for.
type hourChip struct {
	Label   string `json:"label"`
	Hours   int    `json:"hours"`
	Default bool   `json:"default,omitempty"`
}

// cfSel is the owner's choice for one Cloudflare row: a mode for a project
// scope (with a vault and days for stored mode), hours for a per-change
// request. Digest is the one the page showed; a row whose digest differs is
// refused.
type cfSel struct {
	Mode   string `json:"mode"`
	Digest string `json:"digest"`
	Hours  int    `json:"hours"`
	Vault  string `json:"vault"`
	Days   int    `json:"days"`
}

// projectVaults are the vaults a stored token can be written to: those
// store.ProjectRoute admits, whose account's sensitive vaults are known.
// The broker checks the chosen one again at approval.
func (s *server) projectVaults() []VaultOption {
	names := s.d.Store.Names()
	out := []VaultOption{}
	for id := range names.Routes {
		r, ok := store.ProjectRoute(names.Routes, names.SensitiveVaults, id)
		if !ok || slices.Contains(names.SensitiveUnknown, r.Account) {
			continue
		}
		label := names.AccountVaults[r.Account][id]
		if label == "" {
			label = names.Vaults[id]
		}
		if label == "" {
			label = id
		}
		out = append(out, VaultOption{ID: id, Label: visible(label)})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Label != out[j].Label {
			return out[i].Label < out[j].Label
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// vaultLabel names a vault for the confirmation and the approved scope.
func (s *server) vaultLabel(id string) string {
	for _, v := range s.projectVaults() {
		if v.ID == id {
			return v.Label
		}
	}
	return visible(id)
}

// dayChips are the stored lifetimes on offer: the standard chips up to
// stored_max, and stored_max itself; the configured default is marked.
func dayChips(cf *config.Cloudflare) []dayChip {
	maxDays, defDays := int(cf.StoredMax/day), int(cf.StoredDefault/day)
	days := []int{}
	for _, d := range storedDayChips {
		if d <= maxDays {
			days = append(days, d)
		}
	}
	for _, d := range []int{defDays, maxDays} {
		if !slices.Contains(days, d) {
			days = append(days, d)
		}
	}
	slices.Sort(days)
	out := make([]dayChip, 0, len(days))
	for _, d := range days {
		out = append(out, dayChip{Label: fmt.Sprintf("%dd", d), Days: d, Default: d == defDays})
	}
	return out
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
	pv := &cfPendingView{Digest: p.Digest, Modes: cfModes[:1]}
	var vaults []VaultOption
	if p.Kind == store.KindCFChange {
		pv.Modes, pv.Change, pv.Hours = nil, true, hourChips(p.CFLifetime)
	} else if vaults = s.projectVaults(); len(vaults) > 0 && s.d.Items.Cloudflare != nil {
		pv.Modes, pv.Days = cfModes, dayChips(s.d.Items.Cloudflare)
	}
	sc, err := cfScopeOf(p)
	if err != nil {
		pv.Minter, pv.Problem = visible(p.CFMinter), err.Error()
		return pv
	}
	v, err := s.cfView(p.CFMinter, sc, "")
	pv.CFView = *v
	pv.ProjectVaults = vaults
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
		var lifetime time.Duration
		switch choice.Mode {
		case "daily":
			if choice.Vault != "" || choice.Days != 0 {
				return bad("daily mode takes no vault and no lifetime")
			}
		case "stored":
			cf := s.d.Items.Cloudflare
			if cf == nil || !slices.ContainsFunc(s.projectVaults(), func(v VaultOption) bool { return v.ID == choice.Vault }) {
				return bad("choose a project vault for the stored token")
			}
			if maxDays := int(cf.StoredMax / day); choice.Days < 1 || choice.Days > maxDays {
				return bad("approve the stored token for 1 to %d days", maxDays)
			}
			lifetime = time.Duration(choice.Days) * day
		default:
			return bad("choose daily or stored mode for the Cloudflare request")
		}
		sc, err := cfScopeOf(pe)
		if err != nil {
			return bad("%s", err.Error())
		}
		v, err := s.cfView(pe.CFMinter, sc, choice.Mode)
		if err != nil {
			return bad("cannot approve the Cloudflare request: %s", err.Error())
		}
		if choice.Mode == "stored" {
			v.Vault, v.Lifetime = s.vaultLabel(choice.Vault), fmt.Sprintf("%dd", choice.Days)
		}
		p.CF = append(p.CF, approve.CFDecision{ID: id, Kind: "scope", Project: pe.Project, Minter: pe.CFMinter, Digest: pe.Digest,
			Mode: choice.Mode, Vault: choice.Vault, Lifetime: lifetime})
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
	// ItemsLeft are stored-mode 1Password items opgate has not deleted yet.
	ItemsLeft []cfItemLeftView `json:"itemsLeft,omitempty"`
	// Changes are approved per-change requests with no live token: the mint
	// failed (Error says why) or is still running.
	Changes []cfChangeView `json:"changes,omitempty"`
}

// cfChangeView is an approved per-change request with no live token. ID is
// what the page's Lock names.
type cfChangeView struct {
	ID          string `json:"id"`
	Origin      string `json:"origin,omitempty"`
	Minter      string `json:"minter"`
	MinterLabel string `json:"minterLabel,omitempty"`
	Until       string `json:"until"`
	Error       string `json:"error,omitempty"`
}

// cfItemLeftView is a stored token's item the owner must delete by hand:
// Ref names it, Error is opgate's fixed classification of the failure.
type cfItemLeftView struct {
	Title string `json:"title"`
	Ref   string `json:"ref"`
	Error string `json:"error"`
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
//
// A stored-mode scope also carries its token's end time, the last failure
// to write it, and FilterMismatch when the minter's IP filter no longer
// matches the one the token was minted with.
type cfScopeView struct {
	Project        string `json:"project"`
	Title          string `json:"title"`
	Origin         string `json:"origin,omitempty"`
	Expires        string `json:"expires,omitempty"`
	StoredError    string `json:"storedError,omitempty"`
	FilterMismatch bool   `json:"filterMismatch,omitempty"`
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
	for _, c := range snap.Unminted {
		out.Changes = append(out.Changes, cfChangeView{ID: visible(c.ID), Origin: c.Origin, Minter: visible(c.Minter),
			MinterLabel: label(c.Minter), Until: stamp(c.Until), Error: visible(c.MintError)})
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
	cfState := s.d.Store.CF()
	scopes := slices.Clone(cfState.Scopes)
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
		sv := cfScopeView{Project: a.Project, Title: visible(title), Origin: a.Origin, CFView: *v}
		if a.Mode == "stored" {
			sv.Vault, sv.Lifetime, sv.StoredError = s.vaultLabel(a.Vault), fmt.Sprintf("%dd", a.Lifetime/day), visible(a.StoredError)
			if a.StoredItem != "" {
				sv.Item = cfmint.StoredRef(a.Vault, a.StoredItem)
			}
			for _, t := range cfState.Tokens {
				// The item's own token, once recorded; before that, any
				// live one (an approval from before StoredToken).
				if t.Mode == "stored" && t.Project == a.Project && !t.Deleting && (a.StoredToken == "" || t.ID == a.StoredToken) {
					sv.Expires = stamp(t.Expires)
					sv.FilterMismatch = !cfmint.StoredFilterMatches(cfg.Minters[t.Minter], t)
				}
			}
		}
		out.Scopes = append(out.Scopes, sv)
	}
	for _, l := range cfState.ItemsLeft {
		title := l.Project
		if p := remotePath(l.Project); p != "" {
			title = p
		}
		out.ItemsLeft = append(out.ItemsLeft, cfItemLeftView{Title: visible(title), Ref: cfmint.StoredRef(l.Vault, l.Item), Error: visible(l.Error)})
	}
	return out
}

// cfMissingMinterView is a minter that records still name but the config
// no longer gives as they were made: Problem is "missing" (not configured)
// or "changed" (another kind or account). Uses counts the records; Tokens
// is the token records among them, which only restoring the minter clears
// before they expire.
type cfMissingMinterView struct {
	Minter  string `json:"minter"`
	Problem string `json:"problem"`
	Uses    string `json:"uses"`
	Tokens  int    `json:"tokens"`
}

// cfMissingMinters checks the records against the config on every read, so
// the entry goes once the minter is restored or what uses it is revoked.
func (s *server) cfMissingMinters() []cfMissingMinterView {
	var out []cfMissingMinterView
	for _, p := range cfmint.MinterProblems(s.d.Items.Cloudflare, s.d.Store.CF(), s.d.Clock.Now()) {
		problem := "changed"
		if p.Missing {
			problem = "missing"
		}
		out = append(out, cfMissingMinterView{Minter: visible(p.Minter), Problem: problem, Uses: p.Use.String(), Tokens: p.Use.Tokens})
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

// lockCFChange is the page's Lock for an approved per-change request with
// no live token, by its ID. The change must be one the page lists. The
// Cloudflare calls run outside every broker lock.
func (s *server) lockCFChange(w http.ResponseWriter, changeID string) {
	if s.d.CFLockChange == nil || s.d.Cloudflare == nil || !s.d.Items.Cloudflare.Active() ||
		changeID == "" || !slices.ContainsFunc(s.d.Cloudflare().Unminted, func(c store.CFChange) bool { return c.ID == changeID }) {
		apiError(w, http.StatusBadRequest, "unknown Cloudflare change")
		return
	}
	ev := audit.Event{Type: "web-lock", Result: "ok", Tier: "cf", Detail: "change " + changeID}
	if err := s.d.CFLockChange(changeID); err != nil {
		var ce *cfmint.Error
		switch {
		case errors.As(err, &ce) && ce.Word == "not_found":
			apiError(w, http.StatusBadRequest, "unknown Cloudflare change")
		case errors.As(err, &ce):
			ev.Result, ev.Detail = "failed", ev.Detail+" "+ce.Detail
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
