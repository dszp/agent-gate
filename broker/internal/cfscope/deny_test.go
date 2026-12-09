package cfscope_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/dszp/agent-gate/broker/internal/cfapi"
	"github.com/dszp/agent-gate/broker/internal/cfapi/cffake"
	"github.com/dszp/agent-gate/broker/internal/cfscope"
)

func TestBuiltinWrapsCfapi(t *testing.T) {
	var names []string
	for _, e := range cfscope.Builtin {
		names = append(names, e.Name)
	}
	if !slices.Equal(names, cfapi.BuiltinDenyNames) {
		t.Fatalf("Builtin names %v != cfapi %v", names, cfapi.BuiltinDenyNames)
	}
	// Mutating cfapi's slice afterwards must not change what cfscope denies.
	saved := cfapi.BuiltinDenyNames[0]
	defer func() { cfapi.BuiltinDenyNames[0] = saved }()
	cfapi.BuiltinDenyNames[0] = "Something Harmless"
	if !cfscope.DeniedByName(saved, nil) {
		t.Fatal("cfscope followed a mutation of the cfapi slice")
	}
}

func TestDenyNormalised(t *testing.T) {
	for _, n := range []string{
		" account  api tokens WRITE ", "API TOKENS WRITE", "api\ttokens   read", "Memberships Write",
		"account settings write", "BILLING  read", "user details write",
	} {
		if !cfscope.DeniedByName(n, nil) {
			t.Errorf("%q not denied", n)
		}
	}
	for _, n := range []string{"Zone Read", "Workers Editor", "", "API Tokens"} {
		if cfscope.DeniedByName(n, nil) {
			t.Errorf("%q denied", n)
		}
	}
	if cfscope.Normalize("  Foo \t BAR  baz ") != "foo bar baz" {
		t.Fatalf("Normalize = %q", cfscope.Normalize("  Foo \t BAR  baz "))
	}

	groups := cffake.DefaultGroups()
	d, err := cfscope.NewDenier(groups, nil, cfapi.KindUser)
	if err != nil {
		t.Fatal(err)
	}
	var tokensWrite cfapi.PermissionGroup
	for _, g := range groups {
		if g.Name == "API Tokens Write" {
			tokensWrite = g
		}
	}
	if tokensWrite.ID == "" {
		t.Fatal("fixture has no API Tokens Write")
	}
	if !d.Denied(tokensWrite) {
		t.Fatal("group not denied by name+id")
	}
	// Only the ID is right: the name is something innocent.
	if !d.Denied(cfapi.PermissionGroup{ID: tokensWrite.ID, Name: "Totally Fine"}) {
		t.Fatal("ID alone not denied")
	}
	// Only the name is right.
	if !d.Denied(cfapi.PermissionGroup{ID: "other", Name: " api  TOKENS write"}) {
		t.Fatal("odd-case name alone not denied")
	}
	// A reference as a caller would write it, before it is resolved to a group.
	for _, ref := range []string{tokensWrite.ID, strings.ToUpper(tokensWrite.ID), " " + tokensWrite.ID + " ", "api tokens  WRITE"} {
		if !d.DeniedRef(ref) {
			t.Errorf("ref %q not denied", ref)
		}
	}
	for _, ref := range []string{"Zone Read", groups[len(groups)-1].ID, ""} {
		if d.DeniedRef(ref) {
			t.Errorf("ref %q denied", ref)
		}
	}
	if d.Denied(cfapi.PermissionGroup{ID: "pg-zone-read", Name: "Zone Read"}) {
		t.Fatal("harmless group denied")
	}
}

func TestDenierFailsClosed(t *testing.T) {
	var groups []cfapi.PermissionGroup
	for _, g := range cffake.DefaultGroups() {
		if g.Name != "Memberships Write" {
			groups = append(groups, g)
		}
	}
	d, err := cfscope.NewDenier(groups, nil, cfapi.KindUser)
	if err == nil || !strings.Contains(err.Error(), "Memberships Write") {
		t.Fatalf("want error naming Memberships Write, got %v", err)
	}
	if d != nil {
		t.Fatal("a Denier came back with the error")
	}
	// An extra entry that matches nothing also fails closed.
	_, err = cfscope.NewDenier(cffake.DefaultGroups(), []string{"No Such Group"}, cfapi.KindUser)
	if err == nil || !strings.Contains(err.Error(), "No Such Group") {
		t.Fatalf("want error naming the extra, got %v", err)
	}
}

func TestDenyExtraCannotRemove(t *testing.T) {
	// An extra adds.
	if cfscope.DeniedByName("Zone Read", nil) {
		t.Fatal("precondition")
	}
	if !cfscope.DeniedByName(" zone  READ", []string{"Zone Read"}) {
		t.Fatal("extra did not add")
	}
	// Extras never subtract: listing something else, or nothing, leaves builtins denied.
	for _, extra := range [][]string{nil, {}, {"Zone Read"}, {"-API Tokens Write"}, {""}} {
		if !cfscope.DeniedByName("API Tokens Write", extra) {
			t.Errorf("extra %v removed a builtin", extra)
		}
	}
	groups := cffake.DefaultGroups()
	d, err := cfscope.NewDenier(groups, []string{"Zone Read"}, cfapi.KindUser)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range groups {
		want := g.Name == "Zone Read" || cfscope.DeniedByName(g.Name, nil)
		if d.Denied(g) != want {
			t.Errorf("Denied(%s) = %v, want %v", g.Name, !want, want)
		}
	}
	// Extras may also be given as IDs.
	var dns cfapi.PermissionGroup
	for _, g := range groups {
		if g.Name == "DNS Write" {
			dns = g
		}
	}
	d, err = cfscope.NewDenier(groups, []string{dns.ID}, cfapi.KindUser)
	if err != nil || !d.Denied(dns) || !d.DeniedRef("dns write") {
		t.Fatalf("extra by ID: %v", err)
	}
}

func TestDenierSurvivesBuiltinMutation(t *testing.T) {
	saved := cfscope.Builtin
	defer func() { cfscope.Builtin = saved }()
	groups := cffake.DefaultGroups()
	for name, mut := range map[string][]cfscope.DenyEntry{"truncated": nil, "renamed": {{Name: "Something Harmless"}}} {
		cfscope.Builtin = mut
		d, err := cfscope.NewDenier(groups, nil, cfapi.KindUser)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, n := range cfapi.BuiltinDenyNames {
			for _, g := range groups {
				if g.Name == n && !d.Denied(g) {
					t.Errorf("%s: %q no longer denied", name, n)
				}
			}
		}
		if !cfscope.DeniedByName("API Tokens Write", nil) {
			t.Errorf("%s: DeniedByName followed the mutation", name)
		}
	}
}

// An account minter's permission_groups listing does not offer the
// user-level groups, so it cannot grant them: the built-ins for them need
// no match there, and stay denied by name. Account-level built-ins still
// must match, and a user minter must match every built-in.
func TestDenierAccountMinterListing(t *testing.T) {
	userLevel := map[string]bool{"API Tokens Write": true, "API Tokens Read": true, "Memberships Write": true, "User Details Write": true}
	var acct []cfapi.PermissionGroup
	for _, g := range cffake.DefaultGroups() {
		if !userLevel[g.Name] {
			acct = append(acct, g)
		}
	}
	d, err := cfscope.NewDenier(acct, nil, cfapi.KindAccount)
	if err != nil {
		t.Fatalf("account minter listing: %v", err)
	}
	if !d.Denied(cfapi.PermissionGroup{Name: "API Tokens Write"}) || !d.Denied(cfapi.PermissionGroup{Name: "Account API Tokens Write"}) {
		t.Fatal("a built-in is not denied")
	}
	if _, err := cfscope.NewDenier(acct, nil, cfapi.KindUser); err == nil {
		t.Fatal("a user minter's listing without the user-level groups was accepted")
	}
	// A renamed account-level built-in fails closed for an account minter.
	var renamed []cfapi.PermissionGroup
	for _, g := range acct {
		if g.Name == "Billing Write" {
			g.Name = "Billing Edit"
		}
		renamed = append(renamed, g)
	}
	if _, err := cfscope.NewDenier(renamed, nil, cfapi.KindAccount); err == nil || !strings.Contains(err.Error(), "Billing Write") {
		t.Fatalf("renamed account-level built-in: %v", err)
	}
	// An owner's extra entry must still match.
	if _, err := cfscope.NewDenier(acct, []string{"No Such Group"}, cfapi.KindAccount); err == nil {
		t.Fatal("an unmatched extra was accepted")
	}
}

// An account listing that does offer user-level groups gets no leniency: a
// renamed user-level built-in there fails closed.
func TestDenierAccountListingWithUserGroupsStaysStrict(t *testing.T) {
	var gs []cfapi.PermissionGroup
	for _, g := range cffake.DefaultGroups() {
		if g.Name == "API Tokens Write" {
			g.Name = "API Tokens Edit"
		}
		gs = append(gs, g)
	}
	if _, err := cfscope.NewDenier(gs, nil, cfapi.KindAccount); err == nil || !strings.Contains(err.Error(), "API Tokens Write") {
		t.Fatalf("renamed user-level built-in in a listing with user groups: %v", err)
	}
}

// A user-level built-in's recorded ID gets the same leniency as its name in
// an account listing with no user-level groups.
func TestDenierRecordedUserLevelIDAccountMinter(t *testing.T) {
	i := slices.IndexFunc(cfscope.Builtin, func(e cfscope.DenyEntry) bool { return e.Name == "API Tokens Write" })
	saved := cfscope.Builtin[i]
	cfscope.Builtin[i].ID = "pg-api-tokens-write"
	t.Cleanup(func() { cfscope.Builtin[i] = saved })
	acct := slices.DeleteFunc(cffake.DefaultGroups(), func(g cfapi.PermissionGroup) bool { return cfapi.BuiltinUserLevel(g.Name) })
	if _, err := cfscope.NewDenier(acct, nil, cfapi.KindAccount); err != nil {
		t.Fatalf("account listing with a recorded user-level ID: %v", err)
	}
	if _, err := cfscope.NewDenier(acct, nil, cfapi.KindUser); err == nil {
		t.Fatal("a user minter's listing without the group was accepted")
	}
}
