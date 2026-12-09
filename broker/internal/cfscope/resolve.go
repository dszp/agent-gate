package cfscope

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/dszp/agent-gate/broker/internal/cfapi"
)

// A zone ID goes straight into a resource key, so a wildcard must not pass.
var zoneIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

const (
	scopeAccount = "com.cloudflare.api.account"
	scopeZone    = "com.cloudflare.api.account.zone"
)

// WorkerResource wraps cfapi's per-Worker resource: an account key and the
// nested object that names the Worker script. The map is new on every call.
func WorkerResource(accountID, worker string) (key string, nested map[string]any) {
	return cfapi.WorkerResource(accountID, worker)
}

// Line is one permission group of a scope, as displayed to the owner. Group
// is the real group name when the reference resolves; an unresolved reference
// is shown as written, with Unresolved set.
type Line struct {
	Group      string
	Resources  []string
	Broad      []string
	Unresolved bool
}

// Lines describes a scope for display, without any network call. Each group
// in each account is one line, named from groups whether the scope spelled
// it by name or by ID, so broad grants are marked however they were written.
// Every resource names its account.
func Lines(s Scope, groups []cfapi.PermissionGroup) []Line {
	type acc struct {
		line       Line
		account    bool
		allZones   bool
		res        map[string]bool
		sortKey    string
		normalized string
	}
	var order []*acc
	for _, a := range s.canon().Accounts {
		label := a.AccountID
		if label == "" {
			label = "(minter's account)"
		}
		m := map[string]*acc{}
		get := func(ref string) *acc {
			name, unresolved := ref, true
			if c := find(groups, ref); len(c) > 0 {
				name, unresolved = c[0].Name, false
			}
			k := Normalize(name)
			if unresolved {
				k = "?" + k
			}
			if x, ok := m[k]; ok {
				return x
			}
			disp := name
			if unresolved {
				disp = name + " (unresolved)"
			}
			x := &acc{line: Line{Group: disp, Unresolved: unresolved}, res: map[string]bool{}, sortKey: label + "\x00" + k, normalized: Normalize(name)}
			m[k] = x
			order = append(order, x)
			return x
		}
		for _, g := range a.Account {
			x := get(g)
			x.account = true
			x.res[label+" account"] = true
		}
		for _, g := range a.AllZones {
			x := get(g)
			x.allZones = true
			x.res[label+" all zones"] = true
		}
		for w, gs := range a.Workers {
			for _, g := range gs {
				get(g).res[label+" worker "+w] = true
			}
		}
		for z, gs := range a.Zones {
			for _, g := range gs {
				get(g).res[label+" zone "+z] = true
			}
		}
	}
	sort.Slice(order, func(i, j int) bool { return order[i].sortKey < order[j].sortKey })
	out := make([]Line, 0, len(order))
	for _, x := range order {
		l := x.line
		for r := range x.res {
			l.Resources = append(l.Resources, r)
		}
		sort.Strings(l.Resources)
		n := x.normalized
		if x.allZones {
			l.Broad = append(l.Broad, "all zones")
		}
		if x.account && strings.HasPrefix(n, "workers ") {
			l.Broad = append(l.Broad, "all Workers")
		}
		if strings.Contains(n, "access") || strings.Contains(n, "zero trust") {
			l.Broad = append(l.Broad, "Access or Zero Trust")
		}
		if x.account && (strings.HasSuffix(n, " write") || strings.HasSuffix(n, " edit") ||
			n == Normalize(cfapi.GroupWorkersEditor) || n == Normalize(cfapi.GroupWorkersAdmin)) {
			l.Broad = append(l.Broad, "account-level write")
		}
		out = append(out, l)
	}
	return out
}

// ZoneResolver turns a zone name into its ID.
type ZoneResolver interface {
	ZoneID(ctx context.Context, accountID, zone string) (string, error)
}

// find returns every group a reference names, by ID or by normalised name.
func find(groups []cfapi.PermissionGroup, ref string) []cfapi.PermissionGroup {
	n := Normalize(ref)
	var out []cfapi.PermissionGroup
	for _, g := range groups {
		if g.ID == ref || strings.EqualFold(g.ID, strings.TrimSpace(ref)) || Normalize(g.Name) == n {
			out = append(out, g)
		}
	}
	return out
}

func hasScope(g cfapi.PermissionGroup, want string) bool {
	for _, s := range g.Scopes {
		if s == want {
			return true
		}
	}
	return false
}

// pick returns the group for ref that can be used at scope kind want.
func pick(groups []cfapi.PermissionGroup, ref, want string) (cfapi.PermissionGroup, error) {
	cands := find(groups, ref)
	if len(cands) == 0 {
		return cfapi.PermissionGroup{}, &Error{Word: WordUnsupported, Detail: fmt.Sprintf("no permission group named %q", collapse(ref))}
	}
	for _, g := range cands {
		if hasScope(g, want) {
			return g, nil
		}
	}
	return cfapi.PermissionGroup{}, &Error{Word: WordUnsupported,
		Detail: fmt.Sprintf("permission group %q does not apply to %s resources", cands[0].Name, kindWord(want))}
}

func kindWord(scope string) string {
	if scope == scopeZone {
		return "zone"
	}
	return "account or Worker"
}

// workerRoles are the only groups that may sit on one Worker: the Workers
// script roles. Anything else would be a broad grant on a narrow-looking line.
var workerRoles = map[string]bool{
	Normalize(cfapi.GroupWorkersEditor): true,
	Normalize(cfapi.GroupWorkersAdmin):  true,
}

// groupSet resolves refs to a sorted, de-duplicated list of group IDs.
func groupSet(groups []cfapi.PermissionGroup, refs []string, want string, only map[string]bool) ([]string, error) {
	seen := map[string]bool{}
	var ids []string
	for _, r := range refs {
		g, err := pick(groups, r, want)
		if err != nil {
			return nil, err
		}
		if only != nil && !only[Normalize(g.Name)] {
			return nil, &Error{Word: WordUnsupported, Detail: fmt.Sprintf("permission group %q can't be held on a single Worker", g.Name)}
		}
		if !seen[g.ID] {
			seen[g.ID] = true
			ids = append(ids, g.ID)
		}
	}
	sort.Strings(ids)
	return ids, nil
}

func refs(ids []string) []cfapi.GroupRef {
	out := make([]cfapi.GroupRef, len(ids))
	for i, id := range ids {
		out[i] = cfapi.GroupRef{ID: id}
	}
	return out
}

// Resolve turns a scope into token policies, one per (resource set, group
// set). It refuses a denied group, by name or ID, before any zone lookup and
// before it checks that the groups exist. A named Worker only ever becomes a
// per-Worker resource. Every account needs an account_id by now; ForProject
// supplies the default. The result is sorted so equal scopes give equal policies.
func Resolve(ctx context.Context, s Scope, groups []cfapi.PermissionGroup, d *Denier, z ZoneResolver) ([]cfapi.Policy, error) {
	if d == nil {
		return nil, errors.New("cfscope: Resolve needs a Denier")
	}
	c := s.canon()
	every := func(fn func(ref string) error) error {
		for _, a := range c.Accounts {
			lists := [][]string{a.Account, a.AllZones}
			for _, gs := range a.Workers {
				lists = append(lists, gs)
			}
			for _, gs := range a.Zones {
				lists = append(lists, gs)
			}
			for _, l := range lists {
				for _, r := range l {
					if err := fn(r); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}
	denied := func(ref string) error {
		if d.DeniedRef(ref) {
			return &Error{Word: WordDenied, Detail: fmt.Sprintf("permission group %q is not allowed on a minted token", collapse(ref))}
		}
		for _, g := range find(groups, ref) {
			if d.Denied(g) {
				return &Error{Word: WordDenied, Detail: fmt.Sprintf("permission group %q is not allowed on a minted token", collapse(ref))}
			}
		}
		return nil
	}
	if err := every(denied); err != nil {
		return nil, err
	}
	for _, a := range c.Accounts {
		if a.AccountID == "" {
			return nil, badf("a scope needs account_id to resolve")
		}
	}

	type pending struct {
		key    string // sort key
		policy cfapi.Policy
	}
	var out []pending
	add := func(ids []string, res map[string]any) {
		p := cfapi.Policy{Effect: "allow", PermissionGroups: refs(ids), Resources: res}
		b, _ := json.Marshal(p)
		out = append(out, pending{key: string(b), policy: p})
	}
	// Validate every group before the first network call.
	type zoneJob struct {
		account, zone string
		ids           []string
	}
	var zoneJobs []zoneJob
	for _, a := range c.Accounts {
		acctKey := scopeAccount + "." + a.AccountID
		if len(a.Account) > 0 {
			ids, err := groupSet(groups, a.Account, scopeAccount, nil)
			if err != nil {
				return nil, err
			}
			add(ids, map[string]any{acctKey: "*"})
		}
		if len(a.AllZones) > 0 {
			ids, err := groupSet(groups, a.AllZones, scopeZone, nil)
			if err != nil {
				return nil, err
			}
			add(ids, map[string]any{acctKey: map[string]any{scopeZone + ".*": "*"}})
		}
		byWorkerSet := map[string]map[string]any{}
		workerIDs := map[string][]string{}
		for w, gs := range a.Workers {
			ids, err := groupSet(groups, gs, scopeAccount, workerRoles)
			if err != nil {
				return nil, err
			}
			k := strings.Join(ids, ",")
			key, nested := WorkerResource(a.AccountID, w)
			if byWorkerSet[k] == nil {
				byWorkerSet[k] = map[string]any{}
				workerIDs[k] = ids
			}
			merged, _ := byWorkerSet[k][key].(map[string]any)
			if merged == nil {
				merged = map[string]any{}
			}
			for nk, nv := range nested {
				merged[nk] = nv
			}
			byWorkerSet[k][key] = merged
		}
		for k, res := range byWorkerSet {
			add(workerIDs[k], res)
		}
		for zn, gs := range a.Zones {
			ids, err := groupSet(groups, gs, scopeZone, nil)
			if err != nil {
				return nil, err
			}
			zoneJobs = append(zoneJobs, zoneJob{account: a.AccountID, zone: zn, ids: ids})
		}
	}
	sort.Slice(zoneJobs, func(i, j int) bool {
		if zoneJobs[i].account != zoneJobs[j].account {
			return zoneJobs[i].account < zoneJobs[j].account
		}
		return zoneJobs[i].zone < zoneJobs[j].zone
	})
	type zset struct {
		ids []string
		res map[string]any
	}
	zsets := map[string]*zset{}
	for _, j := range zoneJobs {
		id, err := z.ZoneID(ctx, j.account, j.zone)
		if err != nil {
			return nil, fmt.Errorf("resolve zone %q: %w", j.zone, err)
		}
		if !zoneIDRe.MatchString(id) {
			return nil, &Error{Word: WordUnsupported, Detail: fmt.Sprintf("no valid zone id for %q", j.zone)}
		}
		k := j.account + "|" + strings.Join(j.ids, ",")
		if zsets[k] == nil {
			zsets[k] = &zset{ids: j.ids, res: map[string]any{}}
		}
		zsets[k].res[scopeZone+"."+id] = "*"
	}
	for _, zs := range zsets {
		add(zs.ids, zs.res)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key < out[j].key })
	ps := make([]cfapi.Policy, len(out))
	for i, p := range out {
		ps[i] = p.policy
	}
	return ps, nil
}

// SummaryMax bounds the scope summary an audit event carries, in runes.
const SummaryMax = 300

// Summary is a scope's lines as one audit string, at most SummaryMax runes.
func Summary(lines []Line) string {
	parts := make([]string, 0, len(lines))
	for _, l := range lines {
		parts = append(parts, l.Group+" on "+strings.Join(l.Resources, ", "))
	}
	s := strings.Join(parts, "; ")
	if utf8.RuneCountInString(s) > SummaryMax {
		s = string([]rune(s)[:SummaryMax-1]) + "…"
	}
	return s
}
