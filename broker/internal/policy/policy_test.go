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
	names map[string]nameEntry
	amb   map[string]bool
}

type nameEntry struct {
	id  string
	tok opcli.TokenKey
}

func (f fakeVaults) ByID(id string) (opcli.TokenKey, bool) { k, ok := f.ids[id]; return k, ok }
func (f fakeVaults) ByName(n, account string) (string, opcli.TokenKey, error) {
	if f.amb[n] && account == "" {
		return "", opcli.TokenKey{}, opcli.ErrAmbiguous
	}
	if f.amb[n] {
		if e, ok := f.names[n+"@"+account]; ok {
			return e.id, e.tok, nil
		}
		return "", opcli.TokenKey{}, opcli.ErrNotFound
	}
	if e, ok := f.names[n]; ok && (account == "" || e.tok.Account == account) {
		return e.id, e.tok, nil
	}
	return "", opcli.TokenKey{}, opcli.ErrNotFound
}

type fakeGrants struct {
	armed  bool
	open   map[string]bool
	items  map[string]bool
	budget map[string]int
}

func (g fakeGrants) Armed() bool { return g.armed }

// open is keyed by set for this host and by "<origin>|<set>" for a remote.
func (g fakeGrants) OpenFor(origin, s string) bool {
	if origin != "" {
		s = origin + "|" + s
	}
	return g.open[s]
}
func (g fakeGrants) ItemUnlocked(n string) bool { return g.items[n] }
func (g fakeGrants) BudgetLeft(n string) int    { return g.budget[n] }

type fakeApprovals map[string]bool

func (a fakeApprovals) IsApproved(p, r string) bool { return a[p+"|"+r] }

type fakeDenies map[string]time.Time

func (d fakeDenies) DeniedUntil(p, r string) time.Time { return d[p+"|"+r] }

func ref(vault, item, field string) *manifest.Ref {
	return &manifest.Ref{Vault: vault, Item: item, Field: field}
}

func str(r *manifest.Ref) string { return r.String() }

func denyKey(r *manifest.Ref) string { return r.Vault + "/" + r.Item }

func vaults() fakeVaults {
	return fakeVaults{
		ids: map[string]opcli.TokenKey{
			vShared: {Account: "acct", Set: "shared"},
			vProj:   {Account: "acct", Set: "project"},
			vSens:   {Account: "acct", Set: "sensitive"},
		},
		names: map[string]nameEntry{
			"Shared":     {vShared, opcli.TokenKey{Account: "acct", Set: "shared"}},
			"Sens":       {vSens, opcli.TokenKey{Account: "acct", Set: "sensitive"}},
			"Both@acct":  {vShared, opcli.TokenKey{Account: "acct", Set: "shared"}},
			"Both@other": {"dddddddddddddddddddddddddd", opcli.TokenKey{Account: "other", Set: "shared"}},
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
		req: Request{Verb: "read", Project: p, Ref: r, Reason: "deploy"},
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

func TestRefIntakeLimit(t *testing.T) {
	field := strings.Repeat("é", (256-len(str(ref(vShared, itemID, "x"))))/2) + "x"
	r := ref(vShared, itemID, field)
	if n := len(r.String()); n != 256 {
		t.Fatalf("boundary fixture is %d bytes", n)
	}
	f := projReq(r)
	f.cfg.RequireIDRefs = false
	f.ap = fakeApprovals{}
	check(t, "256 bytes", f.decide(), false, "not_approved", true)

	f.req.Ref = ref(vShared, itemID, field+"x")
	f.req.Project.Refs = []manifest.Ref{*f.req.Ref}
	d := f.decide()
	check(t, "257 bytes", d, false, "bad_request", false)
	if d.Detail != "reference exceeds 256 bytes" {
		t.Fatalf("detail: %q", d.Detail)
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

// Open access is per origin: this host's window does not serve a remote
// caller, neither for a no-project read nor for a write, nor for a ref
// outside the manifest; a remote's window serves only that remote.
func TestOpenAccessPerOrigin(t *testing.T) {
	r := ref(vShared, itemID, "password")
	for _, verb := range []string{"read", "item.create"} {
		f := projReq(r)
		f.req.Project, f.req.Verb, f.req.Origin = nil, verb, "mac-dev"
		f.g.open["shared"] = true
		check(t, verb+" remote under local window", f.decide(), false, "locked", false)
		f.g.open["mac-two|shared"] = true
		check(t, verb+" remote under another remote's window", f.decide(), false, "locked", false)
		f.g.open["mac-dev|shared"] = true
		check(t, verb+" remote under its window", f.decide(), true, "", false)
		f.req.Origin = ""
		f.g.open["shared"] = false
		check(t, verb+" local under remote windows", f.decide(), false, "locked", false)
	}
	f := projReq(r)
	f.req.Project.Refs, f.req.Origin = nil, "mac-dev"
	f.g.open["shared"] = true
	check(t, "remote ref outside manifest under local window", f.decide(), false, "not_approved", false)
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
	f.req.OnceAvailable = true
	f.req.Verb = "item.edit"
	check(t, "write on sensitive", f.decide(), false, "unsupported", false)
}

func TestOnceGrant(t *testing.T) {
	f := projReq(ref(vSens, itemID, "password"))
	f.it = sensItems("per-use", "/proj")
	f.req.OnceAvailable = true
	d := f.decide()
	check(t, "once", d, true, "", false)
	if d.Mode != "once" || !d.Sensitive {
		t.Errorf("mode %q sensitive %v", d.Mode, d.Sensitive)
	}
	f.req.OnceAvailable = false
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
	check(t, "sensitive without project, no grant", g.decide(), false, "locked", false)
	h := projReq(ref(vSens, itemID, "password"))
	h.req.Reason = ""
	h.it = sensItems("window", "/proj")
	check(t, "sensitive listed project", h.decide(), false, "no_reason", false)
	h.it = sensItems("window", "/other")
	check(t, "sensitive unlisted project reveals no reason oracle", h.decide(), false, "not_approved", false)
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
	f.dn = fakeDenies{"/proj|" + denyKey(r): now.Add(time.Minute)}
	check(t, "cooldown", f.decide(), false, "not_approved", false)
	f.dn = fakeDenies{"/proj|" + denyKey(r): now}
	check(t, "expired", f.decide(), false, "not_approved", true)
	// Even an approved ref is refused during cooldown.
	f = projReq(r)
	f.dn = fakeDenies{"/proj|" + denyKey(r): now.Add(time.Second)}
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

func TestOpenAccessServesRefOutsideManifest(t *testing.T) {
	f := projReq(ref(vShared, itemID, "password"))
	f.req.Project.Refs = nil
	f.ap = fakeApprovals{}
	f.g.open["shared"] = true
	d := f.decide()
	check(t, "open shared, not in manifest", d, true, "", false)
	if d.Mode != "open" {
		t.Errorf("mode %q, want open", d.Mode)
	}
	f.g.open = map[string]bool{"project": true}
	check(t, "open for the other set only", f.decide(), false, "locked", false)

	s := projReq(ref(vSens, itemID, "password"))
	s.req.Project.Refs = nil
	s.it = sensItems("window", "/proj")
	s.g.open = map[string]bool{"shared": true, "project": true}
	s.g.items["prod-db"] = true
	check(t, "sensitive outside manifest under open access", s.decide(), false, "locked", false)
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
	check(t, "account mismatch", f.decide(), false, "not_found", false)
	f.req.Ref = ref(vShared, itemID, "password")
	check(t, "id ref account mismatch", f.decide(), false, "not_found", false)
	f.req.Account = "acct"
	check(t, "id ref account match", f.decide(), true, "", false)
	f.req.Ref = ref("Both", "x", "password")
	check(t, "ambiguous narrowed by account", f.decide(), true, "", false)
}

func TestNameRefToSensitiveVaultLocked(t *testing.T) {
	f := projReq(ref("Sens", "x", "password"))
	f.req.Project = nil
	f.cfg.RequireIDRefs = false
	f.g.open["shared"] = true
	check(t, "name ref into sensitive", f.decide(), false, "name_ref", false)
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

func TestSensitiveByIdentityNotRequestText(t *testing.T) {
	// The item is configured with an item-level ref; requests that name other
	// sections or fields of the same item are still that item.
	for _, r := range []*manifest.Ref{
		ref(vSens, itemID, ""),
		ref(vSens, itemID, "password"),
		{Vault: vSens, Item: itemID, Section: "kkkkkkkkkkkkkkkkkkkkkkkkkk", Field: "username"},
	} {
		f := projReq(r)
		f.it = sensItems("window", "/proj")
		check(t, str(r)+" locked", f.decide(), false, "locked", false)
		f.g.items["prod-db"] = true
		d := f.decide()
		check(t, str(r)+" unlocked", d, true, "", false)
		if d.Mode != "sensitive" {
			t.Errorf("%s: mode %q", str(r), d.Mode)
		}
	}
}

func TestSensitiveItemInSharedSetVault(t *testing.T) {
	// Classification does not depend on which set the vault is in.
	f := projReq(ref(vShared, itemID, "password"))
	f.it = config.Items{Items: map[string]config.Item{
		"s": {Name: "s", Kind: "op-ref", Ref: "op://" + vShared + "/" + itemID + "/password", Mode: "window", Projects: []string{"/proj"}},
	}}
	check(t, "locked item in shared vault", f.decide(), false, "locked", false)
	f.req.Project = nil
	f.g.open["shared"] = true
	check(t, "not via open", f.decide(), false, "locked", false)
	f.req.Ref = ref(vShared, itemID2, "password")
	check(t, "other item in same vault via open", f.decide(), true, "", false)
}

func TestNameRefIntoItemBearingVault(t *testing.T) {
	f := projReq(ref("Shared", "My Item", "password"))
	f.cfg.RequireIDRefs = false
	f.it = config.Items{Items: map[string]config.Item{
		"s": {Name: "s", Kind: "op-ref", Ref: "op://" + vShared + "/" + itemID, Mode: "window", Projects: []string{"*"}},
	}}
	check(t, "name item in vault with sensitive item", f.decide(), false, "name_ref", false)
	f.it = config.Items{}
	check(t, "no items in vault", f.decide(), true, "", false)
	// A vault named rather than identified is not accepted where items live,
	// even when the item segment is an ID.
	g := projReq(ref("Sens", itemID, "password"))
	g.cfg.RequireIDRefs = false
	g.it = sensItems("window", "/proj")
	g.g.items["prod-db"] = true
	check(t, "name vault, id item", g.decide(), false, "name_ref", false)
}

func TestBadItemConfigFailsClosed(t *testing.T) {
	f := projReq(ref(vShared, itemID, "password"))
	f.it = config.Items{Items: map[string]config.Item{
		"s": {Name: "s", Kind: "op-ref", Ref: "op://Shared/Name", Mode: "window"},
	}}
	check(t, "name-form item ref", f.decide(), false, "locked", false)
	f.it = config.Items{Items: map[string]config.Item{
		"a": {Name: "a", Kind: "op-ref", Ref: "op://" + vSens + "/" + itemID, Mode: "window"},
		"b": {Name: "b", Kind: "op-ref", Ref: "op://" + vSens + "/" + itemID + "/username", Mode: "window"},
	}}
	check(t, "duplicate identity", f.decide(), false, "locked", false)
}

func TestNeverPendWhatCannotBeServed(t *testing.T) {
	// Nonexistent vault, project tier.
	f := projReq(ref("zzzzzzzzzzzzzzzzzzzzzzzzzz", itemID, "password"))
	f.ap = fakeApprovals{}
	check(t, "no vault", f.decide(), false, "not_found", false)
	// Write verb on an unapproved ref: refused before approval.
	g := projReq(ref(vShared, itemID, "password"))
	g.ap = fakeApprovals{}
	g.req.Verb = "item.edit"
	check(t, "write verb", g.decide(), false, "unsupported", false)
	// Sensitive per-use item with an unresolvable vault does not pend.
	h := projReq(ref("zzzzzzzzzzzzzzzzzzzzzzzzzz", itemID, "password"))
	h.it = sensItems("per-use", "*")
	check(t, "per-use no vault", h.decide(), false, "not_found", false)
	// Sensitive per-use item with a write verb does not pend.
	k := projReq(ref(vSens, itemID, "password"))
	k.it = sensItems("per-use", "/proj")
	k.req.Verb = "item.edit"
	check(t, "per-use write", k.decide(), false, "unsupported", false)
	// Wrong account does not pend.
	m := projReq(ref(vShared, itemID, "password"))
	m.ap = fakeApprovals{}
	m.req.Account = "other"
	check(t, "wrong account", m.decide(), false, "not_found", false)
}

func TestPendKeys(t *testing.T) {
	r := ref(vShared, itemID, "password")
	f := projReq(r)
	f.ap = fakeApprovals{}
	d := f.decide()
	check(t, "pend", d, false, "not_approved", true)
	if d.Key != "op://"+vShared+"/"+itemID+"/password" || d.DenyKey != vShared+"/"+itemID {
		t.Errorf("Key %q DenyKey %q", d.Key, d.DenyKey)
	}
	// Approval is looked up by the canonical text, not by the request text.
	f.ap = fakeApprovals{"/proj|" + r.String(): true}
	check(t, "approved by canonical key", f.decide(), true, "", false)
	// A name-form vault cooldown is keyed by the resolved vault ID.
	g := projReq(ref("Shared", "x", "password"))
	g.cfg.RequireIDRefs = false
	g.dn = fakeDenies{"/proj|" + vShared + "/x": now.Add(time.Minute)}
	check(t, "cooldown by vault id", g.decide(), false, "not_approved", false)
}

func TestNoOracleWhenNothingUnlocked(t *testing.T) {
	refs := []*manifest.Ref{
		ref(vShared, itemID, "password"),
		ref(vSens, itemID, "password"),
		ref(vSens, itemID2, "password"),
		ref("zzzzzzzzzzzzzzzzzzzzzzzzzz", itemID, "password"),
		ref("Both", "x", "password"),
		ref("Nope", "x", "password"),
		ref("Sens", "x", "password"),
	}
	var first Decision
	for i, r := range refs {
		f := projReq(r)
		f.req.Project = nil
		f.cfg.RequireIDRefs = false
		f.it = sensItems("window", "*")
		d := f.decide()
		check(t, str(r), d, false, "locked", false)
		if i == 0 {
			first = d
		} else if d != first {
			t.Errorf("%s: decision %+v differs from %+v", str(r), d, first)
		}
	}
}

func TestDetailsLeakNoNames(t *testing.T) {
	f := projReq(ref(vSens, itemID, "password"))
	f.it = sensItems("window", "/proj")
	for _, mut := range []func(*fixture){
		func(f *fixture) {},
		func(f *fixture) { f.g.items["prod-db"] = true; f.ap = fakeApprovals{} },
		func(f *fixture) { f.req.Verb = "item.edit" },
		func(f *fixture) { f.it = sensItems("window", "/other") },
	} {
		g := f
		g.g = fakeGrants{armed: true, open: map[string]bool{}, items: map[string]bool{}, budget: map[string]int{}}
		mut(&g)
		d := g.decide()
		for _, bad := range []string{"prod-db", "sensitive", "shared"} {
			if strings.Contains(d.Detail, bad) {
				t.Errorf("detail %q leaks %q", d.Detail, bad)
			}
		}
	}
}

func TestNeedsOnce(t *testing.T) {
	r := ref(vSens, itemID, "password")

	// Chain would serve: no grant needed.
	f := projReq(r)
	f.it = sensItems("window", "/proj")
	f.g.items["prod-db"] = true
	f.req.OnceAvailable = true
	d := f.decide()
	check(t, "chain serves", d, true, "", false)
	if d.NeedsOnce || d.Mode != "sensitive" {
		t.Errorf("NeedsOnce %v mode %q", d.NeedsOnce, d.Mode)
	}

	// Per-use: only the grant serves.
	f.it = sensItems("per-use", "/proj")
	d = f.decide()
	check(t, "per-use with grant", d, true, "", false)
	if !d.NeedsOnce || d.Mode != "once" || !d.Sensitive {
		t.Errorf("NeedsOnce %v mode %q sensitive %v", d.NeedsOnce, d.Mode, d.Sensitive)
	}
	f.req.OnceAvailable = false
	check(t, "per-use without grant pends", f.decide(), false, "not_approved", true)

	// No project at all: the grant is the only way in.
	g := projReq(r)
	g.req.Project = nil
	g.it = sensItems("per-use", "*")
	g.req.OnceAvailable = true
	d = g.decide()
	check(t, "no project with grant", d, true, "", false)
	if !d.NeedsOnce {
		t.Error("NeedsOnce false")
	}

	// A grant does not override the non-grant checks.
	h := projReq(r)
	h.it = sensItems("per-use", "/proj")
	h.req.OnceAvailable = true
	h.req.Reason = ""
	check(t, "once, no reason", h.decide(), false, "no_reason", false)
	h.req.Reason = "x"
	h.dn = fakeDenies{"/proj|" + denyKey(r): now.Add(time.Minute)}
	check(t, "once, cooldown", h.decide(), false, "not_approved", false)
	h.dn = fakeDenies{}
	h.req.Verb = "item.edit"
	check(t, "once, write verb", h.decide(), false, "unsupported", false)
	h.req.Verb = "read"
	h.req.Ref = ref("zzzzzzzzzzzzzzzzzzzzzzzzzz", itemID, "password")
	h.req.Project.Refs = []manifest.Ref{*h.req.Ref}
	check(t, "once, no vault", h.decide(), false, "not_found", false)
}

// A field may be named in a project or sensitive vault as long as the vault
// and item are IDs: the names that identify an account stay out of the
// manifest, and the field name only picks a field within that one item.
func TestFieldNameWithIDPathAccepted(t *testing.T) {
	f := projReq(ref(vShared, itemID, "Client ID"))
	f.req.Project.Refs = []manifest.Ref{*f.req.Ref}
	check(t, "field name, ID vault and item", f.decide(), true, "", false)

	g := projReq(ref(vShared, "My Item", "Client ID"))
	g.req.Project.Refs = []manifest.Ref{*g.req.Ref}
	check(t, "item name", g.decide(), false, "name_ref", false)

	s := projReq(ref(vSens, itemID, "API token"))
	s.req.Project.Refs = []manifest.Ref{*s.req.Ref}
	s.it = sensItems("window", "/proj")
	s.g.items["prod-db"] = true
	d := s.decide()
	check(t, "field name in sensitive item", d, true, "", false)
	if !d.Sensitive {
		t.Error("sensitive item served as non-sensitive")
	}

	n := projReq(ref("Sens", itemID, "API token"))
	n.req.Project.Refs = []manifest.Ref{*n.req.Ref}
	n.it = sensItems("window", "/proj")
	n.g.items["prod-db"] = true
	check(t, "vault name into sensitive", n.decide(), false, "name_ref", false)
}

func TestProjectListedRemote(t *testing.T) {
	for _, c := range []struct {
		entry, root string
		want        bool
	}{
		{"*", "/a", true},
		{"*", "remote:m:/a", false},
		{"remote:m:*", "remote:m:/a", true},
		{"remote:m:*", "remote:n:/a", false},
		{"remote:m:*", "/a", false},
		{"remote:m:/a", "remote:m:/a", true},
		{"remote:m:/a", "remote:m:/b", false},
		{"/a", "/a", true},
		{"/a", "remote:m:/a", false},
		{"remote:m:/a:*", "remote:m:/a:x", false},
		{"remote:m:/a:*", "remote:m:/a:*", true},
	} {
		if got := projectListed(config.Item{Projects: []string{c.entry}}, c.root); got != c.want {
			t.Errorf("projectListed(%q, %q) = %v, want %v", c.entry, c.root, got, c.want)
		}
	}
}
