// Package policy decides whether a request is served. Decide is a pure
// function of the request and the state handed to it: it reads no clock,
// performs no I/O and consumes no grants. The daemon applies the decision
// (including Decision.UseBudget) after serving.
package policy

import (
	"errors"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/manifest"
	"github.com/dszp/agent-gate/broker/internal/opcli"
)

// Machine words returned in Decision.Word.
const (
	WordNoReason     = "no_reason"
	WordNotApproved  = "not_approved"
	WordLocked       = "locked"
	WordNameRef      = "name_ref"
	WordNotFound     = "not_found"
	WordAmbiguous    = "ambiguous"
	WordUnsupported  = "unsupported"
	ModeProject      = "project"
	ModeOpen         = "open"
	ModeSensitive    = "sensitive"
	ModeOnce         = "once"
	PendRef          = "ref"
	PendAction       = "action"
	setShared        = "shared"
	setProject       = "project"
	setSensitive     = "sensitive"
	wildcardProjects = "*"
)

type verbClass int

const (
	classUnknown verbClass = iota
	classRead
	classWrite
	classList
)

var verbClasses = map[string]verbClass{
	"read": classRead, "inject": classRead, "run": classRead,
	"item.create": classWrite, "item.edit": classWrite, "item.delete": classWrite,
	"document.create": classWrite, "document.edit": classWrite, "document.delete": classWrite,
	"item.list": classList, "item.get": classList, "document.get": classList, "whoami": classList,
}

type Approvals interface {
	IsApproved(project, ref string) bool
}

type Denies interface {
	DeniedUntil(project, ref string) time.Time
}

type Vaults interface {
	ByID(string) (opcli.TokenKey, bool)
	ByName(string) (opcli.TokenKey, error)
}

type Grants interface {
	Armed() bool
	OpenFor(string) bool
	ItemUnlocked(string) bool
	BudgetLeft(string) int
}

type Deps struct {
	Grants    Grants
	Approvals Approvals
	Denies    Denies
	Vaults    Vaults
}

type Request struct {
	Verb      string
	Project   *manifest.Project // nil: no project
	Ref       *manifest.Ref     // nil for verbs that take no ref
	RefString string            // canonical op:// text; the approval key
	Reason    string
	OnceOK    bool // daemon already redeemed a one-time grant bound to this request
	Account   string
}

type Decision struct {
	Allow     bool
	Mode      string
	Token     opcli.TokenKey
	Word      string
	Detail    string
	Pend      bool
	PendKind  string
	Sensitive bool
	UseBudget string // item whose budget the daemon decrements after serving
}

func refuse(word, detail string) Decision { return Decision{Word: word, Detail: detail} }

func pend(kind, detail string, sensitive bool) Decision {
	return Decision{Word: WordNotApproved, Detail: detail, Pend: true, PendKind: kind, Sensitive: sensitive}
}

// Decide applies the rules in order; the first refusal wins.
func Decide(req Request, d Deps, items config.Items, cfg *config.Config, now time.Time) Decision {
	// 1. Reason length.
	if cfg.ReasonMax > 0 && utf8.RuneCountInString(req.Reason) > cfg.ReasonMax {
		return refuse(WordNoReason, "reason too long")
	}

	class := verbClasses[req.Verb]
	if class == classUnknown {
		return refuse(WordUnsupported, "unknown verb "+req.Verb)
	}
	if req.Ref == nil {
		return refuse(WordUnsupported, req.Verb+" needs a reference")
	}

	// 2. Deny cooldown.
	root := ""
	if req.Project != nil {
		root = req.Project.Root
	}
	if now.Before(d.Denies.DeniedUntil(root, req.RefString)) {
		return refuse(WordNotApproved, "recently denied")
	}

	// 3. Reason required once a project or sensitive item is involved.
	item := matchItem(items, *req.Ref)
	if (req.Project != nil || item != nil) && strings.TrimSpace(req.Reason) == "" {
		return refuse(WordNoReason, "a reason is required")
	}

	// 4. Resolve the vault to a token.
	tok, rerr := resolve(d.Vaults, *req.Ref, req.Account)

	// 5. Sensitive tier.
	if item != nil {
		return decideSensitive(req, d, *item, class, tok, rerr, cfg)
	}
	if rerr == nil && tok.Set == setSensitive {
		return refuse(WordLocked, "sensitive vault item is not configured")
	}

	// 6. Project tier.
	if req.Project != nil {
		return decideProject(req, d, class, tok, rerr, cfg)
	}

	// 7. Open access.
	if rerr != nil {
		return rerr.decision()
	}
	if tok.Set != setShared && tok.Set != setProject {
		return refuse(WordLocked, "vault set is not open-accessible")
	}
	if !d.Grants.OpenFor(tok.Set) {
		return refuse(WordLocked, "open access is not unlocked for set "+tok.Set)
	}
	return Decision{Allow: true, Mode: ModeOpen, Token: tok}
}

func decideProject(req Request, d Deps, class verbClass, tok opcli.TokenKey, rerr *resolveErr, cfg *config.Config) Decision {
	if !inManifest(req.Project, *req.Ref) {
		return refuse(WordNotApproved, "reference is not in the project manifest")
	}
	if cfg.RequireIDRefs && !req.Ref.IsIDOnly() {
		return refuse(WordNameRef, "use the vault, item and section IDs, not names")
	}
	if !d.Approvals.IsApproved(req.Project.Root, req.RefString) {
		return pend(PendRef, "reference awaits approval", false)
	}
	if !d.Grants.Armed() {
		return refuse(WordLocked, "broker is not armed")
	}
	if rerr != nil {
		return rerr.decision()
	}
	if tok.Set != setShared && tok.Set != setProject {
		return refuse(WordNotFound, "vault is not in a project-accessible set")
	}
	if class != classRead {
		return refuse(WordUnsupported, "projects may only read, inject or run")
	}
	return Decision{Allow: true, Mode: ModeProject, Token: tok}
}

func decideSensitive(req Request, d Deps, item config.Item, class verbClass, tok opcli.TokenKey, rerr *resolveErr, cfg *config.Config) Decision {
	if rerr != nil {
		return rerr.decision()
	}
	if class != classRead {
		return refuse(WordUnsupported, "sensitive items may only be read, injected or run")
	}
	if req.OnceOK {
		return Decision{Allow: true, Mode: ModeOnce, Token: tok, Sensitive: true}
	}
	// Without a one-time grant a sensitive item is reachable only from a
	// project the item names; open access never reaches it.
	if req.Project == nil {
		return refuse(WordLocked, "sensitive item needs a project or a one-time grant")
	}
	if !projectListed(item, req.Project.Root) {
		return refuse(WordNotApproved, "project is not listed for this item")
	}
	if !inManifest(req.Project, *req.Ref) {
		return refuse(WordNotApproved, "reference is not in the project manifest")
	}
	if cfg.RequireIDRefs && !req.Ref.IsIDOnly() {
		return refuse(WordNameRef, "use the vault, item and section IDs, not names")
	}
	if item.Mode == "per-use" {
		return pend(PendAction, "per-use item needs approval for this action", true)
	}
	if !d.Grants.ItemUnlocked(item.Name) {
		return refuse(WordLocked, "item is locked")
	}
	if !d.Approvals.IsApproved(req.Project.Root, req.RefString) {
		return pend(PendRef, "reference awaits approval", true)
	}
	if !d.Grants.Armed() {
		return refuse(WordLocked, "broker is not armed")
	}
	out := Decision{Allow: true, Mode: ModeSensitive, Token: tok, Sensitive: true}
	switch item.Mode {
	case "window":
	case "budget":
		if d.Grants.BudgetLeft(item.Name) <= 0 {
			return refuse(WordLocked, "item budget is spent")
		}
		out.UseBudget = item.Name
	default:
		return refuse(WordLocked, "item has an unknown mode")
	}
	return out
}

// matchItem returns the op-ref item whose configured ref equals or covers
// ref. Items are visited in name order so a tie resolves the same way every
// time.
func matchItem(items config.Items, ref manifest.Ref) *config.Item {
	names := make([]string, 0, len(items.Items))
	for n := range items.Items {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		it := items.Items[n]
		if it.Kind != "op-ref" {
			continue
		}
		cfgRef, err := manifest.ParseRef(it.Ref)
		if err != nil {
			continue
		}
		if cfgRef == ref || cfgRef.Covers(ref) {
			if it.Name == "" {
				it.Name = n
			}
			return &it
		}
	}
	return nil
}

func projectListed(item config.Item, root string) bool {
	for _, p := range item.Projects {
		if p == wildcardProjects || p == root {
			return true
		}
	}
	return false
}

func inManifest(p *manifest.Project, ref manifest.Ref) bool {
	for _, r := range p.Refs {
		if r == ref || r.Covers(ref) {
			return true
		}
	}
	return false
}

type resolveErr struct{ word, detail string }

func (e *resolveErr) decision() Decision { return refuse(e.word, e.detail) }

func resolve(v Vaults, ref manifest.Ref, account string) (opcli.TokenKey, *resolveErr) {
	if ref.IsIDOnly() {
		tok, ok := v.ByID(ref.Vault)
		if !ok {
			return opcli.TokenKey{}, &resolveErr{WordNotFound, "vault not found"}
		}
		return tok, nil
	}
	tok, err := v.ByName(ref.Vault)
	switch {
	case errors.Is(err, opcli.ErrAmbiguous):
		return opcli.TokenKey{}, &resolveErr{WordAmbiguous, "vault name matches more than one account"}
	case err != nil:
		return opcli.TokenKey{}, &resolveErr{WordNotFound, "vault not found"}
	}
	if account != "" && tok.Account != account {
		return opcli.TokenKey{}, &resolveErr{WordAmbiguous, "vault name does not resolve to the requested account"}
	}
	return tok, nil
}
