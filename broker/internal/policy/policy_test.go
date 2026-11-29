package policy

import (
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/manifest"
	"github.com/dszp/agent-gate/broker/internal/opcli"
)

var now = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

const (
	vShared = "aaaaaaaaaaaaaaaaaaaaaaaaaa"
	vProj   = "bbbbbbbbbbbbbbbbbbbbbbbbbb"
	vSens   = "cccccccccccccccccccccccccc"
	itemID  = "iiiiiiiiiiiiiiiiiiiiiiiiii"
	itemID2 = "jjjjjjjjjjjjjjjjjjjjjjjjjj"
)

type fakeVaults struct {
	ids   map[string]opcli.TokenKey
	names map[string]opcli.TokenKey
	amb   map[string]bool
}

func (f fakeVaults) ByID(id string) (opcli.TokenKey, bool) { k, ok := f.ids[id]; return k, ok }
func (f fakeVaults) ByName(n string) (opcli.TokenKey, error) {
	if f.amb[n] {
		return opcli.TokenKey{}, opcli.ErrAmbiguous
	}
	if k, ok := f.names[n]; ok {
		return k, nil
	}
	return opcli.TokenKey{}, opcli.ErrNotFound
}

type fakeGrants struct {
	armed  bool
	open   map[string]bool
	items  map[string]bool
	budget map[string]int
}

func (g fakeGrants) Armed() bool                { return g.armed }
func (g fakeGrants) OpenFor(s string) bool      { return g.open[s] }
func (g fakeGrants) ItemUnlocked(n string) bool { return g.items[n] }
func (g fakeGrants) BudgetLeft(n string) int    { return g.budget[n] }

type fakeApprovals map[string]bool

func (a fakeApprovals) IsApproved(p, r string) bool { return a[p+"|"+r] }

type fakeDenies map[string]time.Time

func (d fakeDenies) DeniedUntil(p, r string) time.Time { return d[p+"|"+r] }

func ref(vault, item, field string) *manifest.Ref {
	return &manifest.Ref{Vault: vault, Item: item, Field: field}
}

func str(r *manifest.Ref) string {
	s := "op://" + r.Vault + "/" + r.Item
	if r.Field != "" {
		s += "/" + r.Field
	}
	return s
}

func vaults() fakeVaults {
	return fakeVaults{
		ids: map[string]opcli.TokenKey{
			vShared: {Account: "acct", Set: "shared"},
			vProj:   {Account: "acct", Set: "project"},
			vSens:   {Account: "acct", Set: "sensitive"},
		},
		names: map[string]opcli.TokenKey{
			"Shared": {Account: "acct", Set: "shared"},
			"Sens":   {Account: "acct", Set: "sensitive"},
			"Dup":    {Account: "a2", Set: "shared"},
		},
		amb: map[string]bool{"Both": true},
	}
}

func baseCfg() *config.Config { return &config.Config{RequireIDRefs: true, ReasonMax: 300} }

func sensItems(mode string, projects ...string) config.Items {
	return config.Items{Items: map[string]config.Item{
		"prod-db": {Name: "prod-db", Kind: "op-ref", Ref: "op://" + vSens + "/" + itemID, Mode: mode, Projects: projects},
		"ssh":     {Name: "ssh", Kind: "ssh-group", Ref: "op://ignored/ignored"},
	}}
}

type fixture struct {
	req Request
	g   fakeGrants
	ap  fakeApprovals
	dn  fakeDenies
	vm  fakeVaults
	it  config.Items
	cfg *config.Config
}

func projReq(r *manifest.Ref) fixture {
	p := &manifest.Project{Root: "/proj", Refs: []manifest.Ref{*r}}
	return fixture{
		req: Request{Verb: "read", Project: p, Ref: r, RefString: str(r), Reason: "deploy"},
		g:   fakeGrants{armed: true, open: map[string]bool{}, items: map[string]bool{}, budget: map[string]int{}},
		ap:  fakeApprovals{"/proj|" + str(r): true},
		dn:  fakeDenies{},
		vm:  vaults(),
		cfg: baseCfg(),
	}
}

func (f fixture) decide() Decision {
	return Decide(f.req, Deps{Grants: f.g, Approvals: f.ap, Denies: f.dn, Vaults: f.vm}, f.it, f.cfg, now)
}

func check(t *testing.T, label string, d Decision, allow bool, word string, pend bool) {
	t.Helper()
	if d.Allow != allow || d.Word != word || d.Pend != pend {
		t.Errorf("%s: got allow=%v word=%q pend=%v (detail %q), want allow=%v word=%q pend=%v",
			label, d.Allow, d.Word, d.Pend, d.Detail, allow, word, pend)
	}
}

func TestProjectServedWhenApprovedAndArmed(t *testing.T) {
	f := projReq(ref(vShared, itemID, "password"))
	for _, verb := range []string{"read", "inject", "run"} {
		f.req.Verb = verb
		d := f.decide()
		check(t, verb, d, true, "", false)
		if d.Mode != "project" || d.Token != (opcli.TokenKey{Account: "acct", Set: "shared"}) {
			t.Errorf("%s: mode %q token %+v", verb, d.Mode, d.Token)
		}
	}
	f = projReq(ref(vProj, itemID, "password"))
	d := f.decide()
	check(t, "project set", d, true, "", false)
	if d.Token.Set != "project" {
		t.Errorf("token set %q", d.Token.Set)
	}
}

func TestRemovedFromManifestNotServed(t *testing.T) {
	f := projReq(ref(vShared, itemID, "password"))
	f.req.Project.Refs = nil
	check(t, "removed", f.decide(), false, "not_approved", false)
}

func TestUnapprovedPends(t *testing.T) {
	f := projReq(ref(vShared, itemID, "password"))
	f.ap = fakeApprovals{}
	d := f.decide()
	check(t, "unapproved", d, false, "not_approved", true)
	if d.PendKind != "ref" {
		t.Errorf("PendKind %q", d.PendKind)
	}
}

func TestNameRefRefused(t *testing.T) {
	r := ref("Shared", "My Item", "password")
	f := projReq(r)
	check(t, "name ref", f.decide(), false, "name_ref", false)
	f.cfg.RequireIDRefs = false
	check(t, "name ref allowed when not required", f.decide(), true, "", false)
}

func TestNotArmedLocked(t *testing.T) {
	f := projReq(ref(vShared, itemID, "password"))
	f.g.armed = false
	check(t, "not armed", f.decide(), false, "locked", false)
}

func TestProjectCannotWrite(t *testing.T) {
	f := projReq(ref(vShared, itemID, "password"))
	for _, verb := range []string{"item.edit", "item.create", "item.delete", "document.edit", "item.get", "item.list", "whoami"} {
		f.req.Verb = verb
		check(t, verb, f.decide(), false, "unsupported", false)
	}
}

func TestOpenAccessWrites(t *testing.T) {
	r := ref(vShared, itemID, "password")
	f := projReq(r)
	f.req.Project = nil
	f.req.Reason = ""
	f.g.open["shared"] = true
	for _, verb := range []string{"item.edit", "item.create", "document.delete", "item.get", "read"} {
		f.req.Verb = verb
		d := f.decide()
		check(t, verb, d, true, "", false)
		if d.Mode != "open" {
			t.Errorf("%s: mode %q", verb, d.Mode)
		}
	}
}

func TestOpenSetMismatch(t *testing.T) {
	f := projReq(ref(vShared, itemID, "password"))
	f.req.Project = nil
	f.req.Verb = "item.edit"
	f.g.open["project"] = true
	check(t, "open for project only", f.decide(), false, "locked", false)
}

func TestSensitiveNeedsItemUnlock(t *testing.T) {
	r := ref(vSens, itemID, "password")
	f := projReq(r)
	f.it = sensItems("window", "/proj")
	check(t, "locked", f.decide(), false, "locked", false)
	f.g.items["prod-db"] = true
	d := f.decide()
	check(t, "unlocked", d, true, "", false)
	if d.Mode != "sensitive" || !d.Sensitive || d.UseBudget != "" {
		t.Errorf("mode %q sensitive %v budget %q", d.Mode, d.Sensitive, d.UseBudget)
	}
}

func TestSensitiveProjectNotListed(t *testing.T) {
	f := projReq(ref(vSens, itemID, "password"))
	f.it = sensItems("window", "/other")
	f.g.items["prod-db"] = true
	check(t, "not listed", f.decide(), false, "not_approved", false)
	f.it = sensItems("window", "*")
	check(t, "wildcard", f.decide(), true, "", false)
}

func TestSensitiveNeverViaOpen(t *testing.T) {
	f := projReq(ref(vSens, itemID, "password"))
	f.req.Project = nil
	f.it = sensItems("window", "*")
	f.g.open = map[string]bool{"shared": true, "project": true, "sensitive": true}
	f.g.items["prod-db"] = true
	check(t, "open+unlocked, no project", f.decide(), false, "locked", false)
}

func TestSensitiveUnconfiguredVaultLocked(t *testing.T) {
	// Vault is in the sensitive set but no op-ref item covers this ref.
	other := ref(vSens, itemID2, "password")
	for _, withProject := range []bool{true, false} {
		f := projReq(other)
		f.it = sensItems("window", "*")
		f.g.open = map[string]bool{"shared": true, "project": true, "sensitive": true}
		f.g.items["prod-db"] = true
		if !withProject {
			f.req.Project = nil
			f.req.Verb = "item.edit"
		}
		check(t, "unmatched sensitive", f.decide(), false, "locked", false)
	}
	// An ssh-group item with the same ref text does not make it servable.
	f := projReq(other)
	f.it = config.Items{Items: map[string]config.Item{
		"g": {Name: "g", Kind: "ssh-group", Ref: str(other), Mode: "window", Projects: []string{"*"}},
	}}
	f.g.items["g"] = true
	check(t, "ssh-group item", f.decide(), false, "locked", false)
}

func TestSensitiveItemLevelRefCovers(t *testing.T) {
	f := projReq(ref(vSens, itemID, "password"))
	f.it = sensItems("window", "/proj")
	f.g.items["prod-db"] = true
	check(t, "item-level config covers field request", f.decide(), true, "", false)
}

func TestSensitiveReadClassOnly(t *testing.T) {
	f := projReq(ref(vSens, itemID, "password"))
	f.it = sensItems("window", "/proj")
	f.g.items["prod-db"] = true
	f.req.OnceOK = true
	f.req.Verb = "item.edit"
	check(t, "write on sensitive", f.decide(), false, "unsupported", false)
}

func TestOnceGrant(t *testing.T) {
	f := projReq(ref(vSens, itemID, "password"))
	f.it = sensItems("per-use", "/proj")
	f.req.OnceOK = true
	d := f.decide()
	check(t, "once", d, true, "", false)
	if d.Mode != "once" || !d.Sensitive {
		t.Errorf("mode %q sensitive %v", d.Mode, d.Sensitive)
	}
	f.req.OnceOK = false
	check(t, "without once", f.decide(), false, "not_approved", true)
}

func TestNoReason(t *testing.T) {
	f := projReq(ref(vShared, itemID, "password"))
	f.req.Reason = ""
	check(t, "project", f.decide(), false, "no_reason", false)
	f.req.Reason = "   "
	check(t, "blank", f.decide(), false, "no_reason", false)
	g := projReq(ref(vSens, itemID, "password"))
	g.req.Project = nil
	g.req.Reason = ""
	g.it = sensItems("window", "*")
	check(t, "sensitive without project", g.decide(), false, "no_reason", false)
}

func TestReasonTooLong(t *testing.T) {
	f := projReq(ref(vShared, itemID, "password"))
	f.req.Reason = strings.Repeat("é", 300)
	check(t, "300 runes", f.decide(), true, "", false)
	f.req.Reason = strings.Repeat("é", 301)
	d := f.decide()
	check(t, "301 runes", d, false, "no_reason", false)
	if d.Detail != "reason too long" {
		t.Errorf("detail %q", d.Detail)
	}
	// Applies even with no project and nothing sensitive.
	f.req.Project = nil
	check(t, "no project", f.decide(), false, "no_reason", false)
}

func TestDenyCooldownNoPend(t *testing.T) {
	r := ref(vShared, itemID, "password")
	f := projReq(r)
	f.ap = fakeApprovals{}
	f.dn = fakeDenies{"/proj|" + str(r): now.Add(time.Minute)}
	check(t, "cooldown", f.decide(), false, "not_approved", false)
	f.dn = fakeDenies{"/proj|" + str(r): now}
	check(t, "expired", f.decide(), false, "not_approved", true)
	// Even an approved ref is refused during cooldown.
	f = projReq(r)
	f.dn = fakeDenies{"/proj|" + str(r): now.Add(time.Second)}
	check(t, "approved but denied", f.decide(), false, "not_approved", false)
}

func TestBudgetDecrementsThenLocks(t *testing.T) {
	f := projReq(ref(vSens, itemID, "password"))
	f.it = sensItems("budget", "/proj")
	f.g.items["prod-db"] = true
	f.g.budget["prod-db"] = 2
	d := f.decide()
	check(t, "uses left", d, true, "", false)
	if d.UseBudget != "prod-db" {
		t.Errorf("UseBudget %q", d.UseBudget)
	}
	f.g.budget["prod-db"] = 0
	check(t, "spent", f.decide(), false, "locked", false)
}

func TestPerUseAlwaysPends(t *testing.T) {
	f := projReq(ref(vSens, itemID, "password"))
	f.it = sensItems("per-use", "/proj")
	f.g.items["prod-db"] = true // even if somehow unlocked
	d := f.decide()
	check(t, "per-use", d, false, "not_approved", true)
	if d.PendKind != "action" || !d.Sensitive {
		t.Errorf("PendKind %q sensitive %v", d.PendKind, d.Sensitive)
	}
}

func TestSensitiveUnapprovedPends(t *testing.T) {
	f := projReq(ref(vSens, itemID, "password"))
	f.it = sensItems("window", "/proj")
	f.g.items["prod-db"] = true
	f.ap = fakeApprovals{}
	d := f.decide()
	check(t, "unapproved sensitive", d, false, "not_approved", true)
	if d.PendKind != "ref" {
		t.Errorf("PendKind %q", d.PendKind)
	}
}

func TestSensitiveNotInManifest(t *testing.T) {
	f := projReq(ref(vSens, itemID, "password"))
	f.it = sensItems("window", "/proj")
	f.g.items["prod-db"] = true
	f.req.Project.Refs = nil
	check(t, "not in manifest", f.decide(), false, "not_approved", false)
}

func TestResolution(t *testing.T) {
	f := projReq(ref(vShared, itemID, "password"))
	f.req.Project = nil
	f.g.open["shared"] = true
	f.cfg.RequireIDRefs = false

	f.req.Ref = ref("zzzzzzzzzzzzzzzzzzzzzzzzzz", itemID, "password")
	check(t, "unknown id", f.decide(), false, "not_found", false)

	f.req.Ref = ref("Nope", "x", "password")
	check(t, "unknown name", f.decide(), false, "not_found", false)

	f.req.Ref = ref("Both", "x", "password")
	check(t, "ambiguous", f.decide(), false, "ambiguous", false)

	f.req.Ref = ref("Shared", "x", "password")
	check(t, "name ok", f.decide(), true, "", false)

	f.req.Account = "acct"
	check(t, "account matches", f.decide(), true, "", false)
	f.req.Account = "other"
	check(t, "account mismatch", f.decide(), false, "ambiguous", false)
}

func TestNameRefToSensitiveVaultLocked(t *testing.T) {
	f := projReq(ref("Sens", "x", "password"))
	f.req.Project = nil
	f.cfg.RequireIDRefs = false
	f.g.open["shared"] = true
	check(t, "name ref into sensitive", f.decide(), false, "locked", false)
}

func TestUnknownVerbAndNilRef(t *testing.T) {
	f := projReq(ref(vShared, itemID, "password"))
	f.req.Verb = "teleport"
	check(t, "unknown verb", f.decide(), false, "unsupported", false)
	f.req.Verb = "item.list"
	f.req.Ref = nil
	f.req.Project = nil
	check(t, "nil ref", f.decide(), false, "unsupported", false)
}

func TestProjectUnknownSetNotFound(t *testing.T) {
	f := projReq(ref(vShared, itemID, "password"))
	f.vm.ids[vShared] = opcli.TokenKey{Account: "acct", Set: "weird"}
	check(t, "weird set", f.decide(), false, "not_found", false)
}

func TestProjectResolutionFailureAfterApproval(t *testing.T) {
	r := ref("zzzzzzzzzzzzzzzzzzzzzzzzzz", itemID, "password")
	f := projReq(r)
	check(t, "unresolvable", f.decide(), false, "not_found", false)
}
