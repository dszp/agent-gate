// Package policy decides whether a request is served. Decide is a pure
// function of the request and the state handed to it: it reads no clock,
// performs no I/O and consumes no grants. The daemon applies the decision
// (redeeming a one-time grant when NeedsOnce, decrementing UseBudget) around
// serving.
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
	"github.com/dszp/agent-gate/broker/internal/rpc"
)

// Machine words returned in Decision.Word.
const (
	WordNoReason    = "no_reason"
	WordNotApproved = "not_approved"
	WordLocked      = "locked"
	WordNameRef     = "name_ref"
	WordNotFound    = "not_found"
	WordAmbiguous   = "ambiguous"
	WordUnsupported = "unsupported"

	ModeProject   = "project"
	ModeOpen      = "open"
	ModeSensitive = "sensitive"
	ModeOnce      = "once"

	PendRef    = "ref"
	PendAction = "action"

	setShared    = "shared"
	setProject   = "project"
	setSensitive = "sensitive"
	wildcard     = "*"

	detailLocked = "not unlocked"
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

// Approvals is keyed by the project root and the canonical ref text
// (Decision.Key, i.e. manifest.Ref.String()).
type Approvals interface {
	IsApproved(project, ref string) bool
}

// Denies is keyed by the project root and Decision.DenyKey
// ("<vaultID>/<item segment>"). The daemon records a denial under the DenyKey
// of the pending decision it denied, so both sides always agree.
type Denies interface {
	DeniedUntil(project, key string) time.Time
}

// Vaults resolves a ref's vault segment. ByName returns the vault ID so item
// identity can be compared; a non-empty account restricts candidates to that
// account's vaults. It returns opcli.ErrNotFound or opcli.ErrAmbiguous.
type Vaults interface {
	ByID(id string) (opcli.TokenKey, bool)
	ByName(name, account string) (vaultID string, tok opcli.TokenKey, err error)
}

type Grants interface {
	Armed() bool
	// OpenFor reports whether origin's own open window covers set; origin
	// is "" for this host or a remote machine's name.
	OpenFor(origin, set string) bool
	ItemUnlocked(item string) bool
	BudgetLeft(item string) int
}

type Deps struct {
	Grants    Grants
	Approvals Approvals
	Denies    Denies
	Vaults    Vaults
}

type Request struct {
	Verb    string
	Project *manifest.Project // nil: no project
	Ref     *manifest.Ref     // nil for verbs that take no ref
	Reason  string
	// OnceAvailable: the daemon holds an unredeemed one-time grant bound to
	// this request. Decide never consumes it; see Decision.NeedsOnce.
	OnceAvailable bool
	Resolved      *manifest.Ref // canonical target resolved by the daemon for this request
	Account       string        // optional: restrict vault resolution to this account
	Origin        string        // "" for this host, else the remote machine's name; picks the open window
}

type Decision struct {
	Allow     bool
	Mode      string // project | open | sensitive | once
	Token     opcli.TokenKey
	Word      string
	Detail    string
	Pend      bool
	PendKind  string // ref | action
	Sensitive bool
	UseBudget string // item to decrement after serving
	// NeedsOnce: the only path to Allow is the one-time grant. The daemon
	// must redeem it and refuse if redemption fails.
	NeedsOnce bool
	// Key is the canonical ref text approvals are recorded under; DenyKey is
	// the deny-cooldown key. Both are set once the vault has resolved.
	Key, DenyKey string
}

func refuse(word, detail string) Decision { return Decision{Word: word, Detail: detail} }

type resolved struct {
	vaultID string
	tok     opcli.TokenKey
	key     string
	denyKey string
}

func (r resolved) refuse(word, detail string) Decision {
	return Decision{Word: word, Detail: detail, Token: r.tok, Key: r.key, DenyKey: r.denyKey}
}

func (r resolved) pend(kind, detail string, sensitive bool) Decision {
	d := r.refuse(WordNotApproved, detail)
	d.Pend, d.PendKind, d.Sensitive = true, kind, sensitive
	return d
}

func (r resolved) allow(mode string, sensitive bool) Decision {
	return Decision{Allow: true, Mode: mode, Token: r.tok, Sensitive: sensitive, Key: r.key, DenyKey: r.denyKey}
}

// Decide applies the rules in order; the first refusal wins.
func Decide(req Request, d Deps, items config.Items, cfg *config.Config, now time.Time) Decision {
	if req.Ref != nil && len(req.Ref.String()) > 256 {
		return refuse(rpc.WordBadRequest, "reference exceeds 256 bytes")
	}
	if utf8.RuneCountInString(req.Reason) > cfg.ReasonMax {
		return refuse(WordNoReason, "reason too long")
	}
	class := verbClasses[req.Verb]
	if class == classUnknown {
		return refuse(WordUnsupported, "unknown verb")
	}
	if req.Ref == nil {
		return refuse(WordUnsupported, "verb needs a reference")
	}

	// A ref the manifest does not list is decided as if outside the project,
	// so open access still serves it there. The manifest scopes what the
	// project's approvals and the daily arm cover; it is not a fence around
	// open access, which the same user could use from outside the tree. With
	// open access off, say why nothing was served rather than "locked".
	if req.Project != nil && !inManifest(req.Project, *req.Ref) {
		if !d.Grants.OpenFor(req.Origin, setShared) && !d.Grants.OpenFor(req.Origin, setProject) {
			return refuse(WordNotApproved, "reference is not in the project manifest")
		}
		req.Project = nil
	}

	// Without a project, only open access or a one-time grant can serve
	// anything. Say so before resolving, so a locked broker answers every
	// ref identically.
	if req.Project == nil && !req.OnceAvailable && !d.Grants.OpenFor(req.Origin, setShared) && !d.Grants.OpenFor(req.Origin, setProject) {
		return refuse(WordLocked, detailLocked)
	}

	idx, err := indexItems(items)
	if err != nil {
		return refuse(WordLocked, "item configuration is invalid")
	}

	if req.Project != nil {
		if class != classRead {
			return refuse(WordUnsupported, "projects may only read, inject or run")
		}
		if cfg.RequireIDRefs && !req.Ref.HasIDPath() {
			return refuse(WordNameRef, req.Ref.NameRefDetail())
		}
	}

	target := *req.Ref
	if req.Resolved != nil {
		target = *req.Resolved
	}
	res, rerr := resolve(d.Vaults, target, req.Account)
	if rerr != nil {
		return *rerr
	}

	// Vault or item segments given by name cannot be compared with
	// configured IDs, so where an item could be sensitive they are not
	// accepted at all. A field name is fine: items are matched by vault and
	// item ID, and approvals bind to the resolved field ID.
	if !req.Ref.HasIDPath() && (res.tok.Set == setSensitive || idx.hasVault(res.vaultID)) {
		return res.refuse(WordNameRef, req.Ref.NameRefDetail())
	}

	item := idx.lookup(res.vaultID, target.Item)
	if item == nil && res.tok.Set == setSensitive {
		return res.refuse(WordLocked, detailLocked)
	}

	root := ""
	if req.Project != nil {
		root = req.Project.Root
	}
	cooling := func() bool { return now.Before(d.Denies.DeniedUntil(root, res.denyKey)) }
	needReason := strings.TrimSpace(req.Reason) == ""

	if item != nil {
		return decideSensitive(req, d, res, *item, class, cfg, cooling, needReason)
	}

	if req.Project != nil {
		if cooling() {
			return res.refuse(WordNotApproved, "recently denied")
		}
		if needReason {
			return res.refuse(WordNoReason, "a reason is required")
		}
		if res.tok.Set != setShared && res.tok.Set != setProject {
			return res.refuse(WordNotFound, "vault not available to projects")
		}
		if !d.Approvals.IsApproved(req.Project.Root, res.key) {
			return res.pend(PendRef, "reference awaits approval", false)
		}
		if !d.Grants.Armed() {
			return res.refuse(WordLocked, detailLocked)
		}
		return res.allow(ModeProject, false)
	}

	// Open access.
	if res.tok.Set != setShared && res.tok.Set != setProject {
		return res.refuse(WordLocked, detailLocked)
	}
	if !d.Grants.OpenFor(req.Origin, res.tok.Set) {
		return res.refuse(WordLocked, detailLocked)
	}
	return res.allow(ModeOpen, false)
}

func decideSensitive(req Request, d Deps, res resolved, item config.Item, class verbClass, cfg *config.Config, cooling func() bool, noReason bool) Decision {
	listed := req.Project != nil && projectListed(item, req.Project.Root)
	if !listed && !req.OnceAvailable {
		if req.Project == nil {
			return res.refuse(WordLocked, detailLocked)
		}
		return res.refuse(WordNotApproved, "project is not listed for this item")
	}
	// The item is reachable for this request; the remaining checks may now
	// say why it is refused.
	if cooling() {
		return res.refuse(WordNotApproved, "recently denied")
	}
	if noReason {
		return res.refuse(WordNoReason, "a reason is required")
	}
	if class != classRead {
		return res.refuse(WordUnsupported, "sensitive items may only be read, injected or run")
	}

	out := sensitiveChain(req, d, res, item, listed)
	if !out.Allow && req.OnceAvailable && (out.Word == WordLocked || out.Word == WordNotApproved) {
		o := res.allow(ModeOnce, true)
		o.NeedsOnce = true
		return o
	}
	return out
}

// sensitiveChain is the path that needs no one-time grant: the item must be
// listed for the project, unlocked and approved.
func sensitiveChain(req Request, d Deps, res resolved, item config.Item, listed bool) Decision {
	if !listed {
		return res.refuse(WordNotApproved, "project is not listed for this item")
	}
	if item.Mode == "per-use" {
		return res.pend(PendAction, "per-use item needs approval for this action", true)
	}
	if !d.Grants.ItemUnlocked(item.Name) {
		return res.refuse(WordLocked, detailLocked)
	}
	if !d.Approvals.IsApproved(req.Project.Root, res.key) {
		return res.pend(PendRef, "reference awaits approval", true)
	}
	out := res.allow(ModeSensitive, true)
	switch item.Mode {
	case "window":
	case "budget":
		if d.Grants.BudgetLeft(item.Name) <= 0 {
			return res.refuse(WordLocked, detailLocked)
		}
		out.UseBudget = item.Name
	default:
		return res.refuse(WordLocked, detailLocked)
	}
	return out
}

// itemIndex maps (vault ID, item ID) to the op-ref item that owns it.
type itemIndex map[string]map[string]config.Item

func (x itemIndex) hasVault(vaultID string) bool { return len(x[vaultID]) > 0 }

func (x itemIndex) lookup(vaultID, itemID string) *config.Item {
	if it, ok := x[vaultID][itemID]; ok {
		return &it
	}
	return nil
}

var errItemConfig = errors.New("invalid op-ref item")

// indexItems fails closed on any op-ref item that is not an ID-only ref, or
// that shares a (vault, item) pair with another; config.Load rejects both,
// so this only catches hand-built values.
func indexItems(items config.Items) (itemIndex, error) {
	names := make([]string, 0, len(items.Items))
	for n := range items.Items {
		names = append(names, n)
	}
	sort.Strings(names)
	idx := itemIndex{}
	for _, n := range names {
		it := items.Items[n]
		if it.Kind != "op-ref" {
			continue
		}
		r, err := manifest.ParseRef(it.Ref)
		if err != nil || !r.HasIDPath() {
			return nil, errItemConfig
		}
		if _, dup := idx[r.Vault][r.Item]; dup {
			return nil, errItemConfig
		}
		if idx[r.Vault] == nil {
			idx[r.Vault] = map[string]config.Item{}
		}
		it.Name = n
		idx[r.Vault][r.Item] = it
	}
	return idx, nil
}

// ProjectListed reports whether item lists the project key root.
func ProjectListed(item config.Item, root string) bool { return projectListed(item, root) }

// projectListed matches a project key against an item's projects entries.
// Local keys are absolute paths and remote keys are remote:<name>:<label>, so
// "*" must not match a remote key: a remote needs its own remote:<name>:*.
func projectListed(item config.Item, root string) bool {
	for _, p := range item.Projects {
		switch {
		case p == wildcard:
			if strings.HasPrefix(root, "/") {
				return true
			}
		case isRemoteWildcard(p):
			if strings.HasPrefix(root, strings.TrimSuffix(p, "*")) {
				return true
			}
		case p == root:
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

// resolve maps the ref's vault segment to a vault ID and token. A vault ID
// is tried first; a ref that is not ID-only may then fall back to the name.
func resolve(v Vaults, ref manifest.Ref, account string) (resolved, *Decision) {
	fail := func(word, detail string) (resolved, *Decision) {
		d := refuse(word, detail)
		return resolved{}, &d
	}
	var vaultID string
	tok, ok := v.ByID(ref.Vault)
	switch {
	case ok:
		vaultID = ref.Vault
	case ref.IsIDOnly():
		return fail(WordNotFound, "vault not found")
	default:
		var err error
		vaultID, tok, err = v.ByName(ref.Vault, account)
		if errors.Is(err, opcli.ErrAmbiguous) {
			return fail(WordAmbiguous, "vault name matches more than one account")
		}
		if err != nil {
			return fail(WordNotFound, "vault not found")
		}
	}
	if account != "" && tok.Account != account {
		return fail(WordNotFound, "vault not found")
	}
	return resolved{
		vaultID: vaultID, tok: tok,
		key: ref.String(), denyKey: vaultID + "/" + ref.Item,
	}, nil
}

// isRemoteWildcard matches remote:<name>:* exactly, as config validation does;
// a path that merely ends in ":*" is not a wildcard.
func isRemoteWildcard(p string) bool {
	after, ok := strings.CutPrefix(p, "remote:")
	if !ok {
		return false
	}
	name, rest, ok := strings.Cut(after, ":")
	return ok && name != "" && rest == "*"
}
