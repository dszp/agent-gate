package cfscope_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/dszp/agent-gate/broker/internal/cfapi"
	"github.com/dszp/agent-gate/broker/internal/cfapi/cffake"
	"github.com/dszp/agent-gate/broker/internal/cfscope"
)

type fakeZones struct {
	ids   map[string]string
	calls []string
}

func (f *fakeZones) ZoneID(_ context.Context, accountID, zone string) (string, error) {
	f.calls = append(f.calls, accountID+"/"+zone)
	if id, ok := f.ids[zone]; ok {
		return id, nil
	}
	return "", errors.New("zone not found")
}

func lineFor(t *testing.T, lines []cfscope.Line, group string) cfscope.Line {
	t.Helper()
	for _, l := range lines {
		if l.Group == group {
			return l
		}
	}
	t.Fatalf("no line for %q in %+v", group, lines)
	return cfscope.Line{}
}

func fakeGroups() []cfapi.PermissionGroup {
	acct := []string{"com.cloudflare.api.account"}
	zone := []string{"com.cloudflare.api.account.zone"}
	gs := cffake.DefaultGroups()
	for _, n := range []string{"Workers Routes Read", "Zero Trust Reporting Read", "D1 Write", "Page Rules Edit", cfapi.GroupWorkersAdmin, "Account Settings Read", "Access: Apps and Policies Read"} {
		gs = append(gs, cfapi.PermissionGroup{ID: "pg-" + strings.ReplaceAll(strings.ToLower(n), " ", "-"), Name: n, Scopes: acct})
	}
	return append(gs, cfapi.PermissionGroup{ID: "pg-zone-read-x", Name: "Zone Read X", Scopes: zone})
}

func TestLinesBroadMarks(t *testing.T) {
	gs := fakeGroups()
	cases := []struct {
		name  string
		scope string
		group string
		broad []string
		res   []string
	}{
		{"all zones", `{"all_zones":["Zone Read"]}`, "Zone Read", []string{"all zones"}, []string{"(minter's account) all zones"}},
		{"all Workers", `{"account":["Workers Routes Read"]}`, "Workers Routes Read", []string{"all Workers"}, []string{"(minter's account) account"}},
		{"Access", `{"account":["Access: Apps and Policies Read"]}`, "Access: Apps and Policies Read", []string{"Access or Zero Trust"}, []string{"(minter's account) account"}},
		{"Zero Trust", `{"account":["Zero Trust Reporting Read"]}`, "Zero Trust Reporting Read", []string{"Access or Zero Trust"}, []string{"(minter's account) account"}},
		{"account write", `{"account":["D1 Write"]}`, "D1 Write", []string{"account-level write"}, []string{"(minter's account) account"}},
		{"account edit", `{"account":["Page Rules Edit"]}`, "Page Rules Edit", []string{"account-level write"}, []string{"(minter's account) account"}},
		{"workers editor role", `{"account":["Workers Editor"]}`, "Workers Editor", []string{"all Workers", "account-level write"}, []string{"(minter's account) account"}},
		{"workers admin role", `{"account":["workers  admin"]}`, "Workers Admin", []string{"all Workers", "account-level write"}, []string{"(minter's account) account"}},
		{"access write", `{"account":["Access: Apps and Policies Write"]}`, "Access: Apps and Policies Write", []string{"Access or Zero Trust", "account-level write"}, []string{"(minter's account) account"}},
		// Narrow grants carry no mark.
		{"one worker", `{"account_id":"` + acct + `","workers":{"api":["Workers Editor"]}}`, "Workers Editor", nil, []string{acct + " worker api"}},
		{"one zone write", `{"zones":{"a.example":["DNS Write"]}}`, "DNS Write", nil, []string{"(minter's account) zone a.example"}},
		{"account read", `{"account":["Account Settings Read"]}`, "Account Settings Read", nil, []string{"(minter's account) account"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ls := cfscope.Lines(mustParse(t, c.scope), gs)
			l := lineFor(t, ls, c.group)
			if !reflect.DeepEqual(l.Broad, c.broad) {
				t.Errorf("Broad = %v, want %v", l.Broad, c.broad)
			}
			if !reflect.DeepEqual(l.Resources, c.res) {
				t.Errorf("Resources = %v, want %v", l.Resources, c.res)
			}
			if l.Unresolved {
				t.Error("marked unresolved")
			}
		})
	}
	// One group over several resources is one line, resources sorted.
	ls := cfscope.Lines(mustParse(t, `{"account_id":"`+acct+`","workers":{"b":["Workers Editor"],"a":["Workers Editor"]},"zones":{"z.example":["Zone Read"]},"all_zones":["Zone Read"]}`), gs)
	if len(ls) != 2 {
		t.Fatalf("want 2 lines, got %+v", ls)
	}
	if got := lineFor(t, ls, "Workers Editor").Resources; !reflect.DeepEqual(got, []string{acct + " worker a", acct + " worker b"}) {
		t.Fatalf("resources = %v", got)
	}
	zr := lineFor(t, ls, "Zone Read")
	if !reflect.DeepEqual(zr.Resources, []string{acct + " all zones", acct + " zone z.example"}) || !reflect.DeepEqual(zr.Broad, []string{"all zones"}) {
		t.Fatalf("Zone Read line = %+v", zr)
	}
}

func TestLinesNameGroupsGivenByID(t *testing.T) {
	gs := fakeGroups()
	id := map[string]string{}
	for _, g := range gs {
		id[g.Name] = g.ID
	}
	for group, broad := range map[string][]string{
		"D1 Write":                        {"account-level write"},
		"Access: Apps and Policies Write": {"Access or Zero Trust", "account-level write"},
		"Workers Editor":                  {"all Workers", "account-level write"},
	} {
		raw := `{"account_id":"` + acct + `","account":["` + id[group] + `"]}`
		ls := cfscope.Lines(mustParse(t, raw), gs)
		if len(ls) != 1 || ls[0].Group != group || ls[0].Unresolved {
			t.Fatalf("%s by ID shown as %+v", group, ls)
		}
		if !reflect.DeepEqual(ls[0].Broad, broad) {
			t.Errorf("%s by ID: Broad = %v, want %v", group, ls[0].Broad, broad)
		}
		// By name and by ID is one line, not two.
		both := cfscope.Lines(mustParse(t, `{"account_id":"`+acct+`","account":["`+id[group]+`","`+strings.ToLower(group)+`"]}`), gs)
		if len(both) != 1 {
			t.Errorf("%s by ID and name made %d lines", group, len(both))
		}
	}
	// A reference that resolves to nothing is shown as written and marked.
	ls := cfscope.Lines(mustParse(t, `{"account_id":"`+acct+`","account":["deadbeef"]}`), gs)
	if len(ls) != 1 || !ls[0].Unresolved || !strings.Contains(ls[0].Group, "deadbeef") || !strings.Contains(ls[0].Group, "unresolved") {
		t.Fatalf("unresolved ref shown as %+v", ls)
	}
	// With no groups at all nothing resolves, and nothing silently looks narrow.
	ls = cfscope.Lines(mustParse(t, `{"account":["D1 Write"]}`), nil)
	if len(ls) != 1 || !ls[0].Unresolved {
		t.Fatalf("no group list: %+v", ls)
	}
}

const zoneA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const zoneB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
const zoneKey = "com.cloudflare.api.account.zone."

func setup(t *testing.T) ([]cfapi.PermissionGroup, *cfscope.Denier, map[string]string) {
	t.Helper()
	gs := cffake.DefaultGroups()
	d, err := cfscope.NewDenier(gs, nil, cfapi.KindUser)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	for _, g := range gs {
		ids[g.Name] = g.ID
	}
	return gs, d, ids
}

func ctx() context.Context { return context.Background() }

func TestResolve(t *testing.T) {
	gs, d, id := setup(t)
	z := &fakeZones{ids: map[string]string{"a.example": zoneA, "b.example": zoneB}}
	s := mustParse(t, `{"account_id":"`+acct+`",
		"workers":{"api":["Workers Editor"],"web":["Workers Editor"]},
		"zones":{"a.example":["Zone Read","Workers Routes Write"],"b.example":["Zone Read","Workers Routes Write"]},
		"all_zones":["DNS Write"]}`)
	ps, err := cfscope.Resolve(ctx(), s, gs, d, z)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(z.calls, []string{acct + "/a.example", acct + "/b.example"}) {
		t.Fatalf("resolver calls = %v", z.calls)
	}
	wk, wnested := cfapi.WorkerResource(acct, "api")
	_, wnested2 := cfapi.WorkerResource(acct, "web")
	merged := map[string]any{}
	for k, v := range wnested {
		merged[k] = v
	}
	for k, v := range wnested2 {
		merged[k] = v
	}
	want := []cfapi.Policy{
		{Effect: "allow", PermissionGroups: []cfapi.GroupRef{{ID: id["DNS Write"]}},
			Resources: map[string]any{"com.cloudflare.api.account." + acct: map[string]any{"com.cloudflare.api.account.zone.*": "*"}}},
		{Effect: "allow", PermissionGroups: []cfapi.GroupRef{{ID: id["Workers Editor"]}},
			Resources: map[string]any{wk: merged}},
		{Effect: "allow", PermissionGroups: sortedRefs(id["Zone Read"], id["Workers Routes Write"]),
			Resources: map[string]any{zoneKey + zoneA: "*", zoneKey + zoneB: "*"}},
	}
	if !samePolicies(ps, want) {
		gj, _ := json.MarshalIndent(ps, "", " ")
		wj, _ := json.MarshalIndent(want, "", " ")
		t.Fatalf("policies:\n%s\nwant:\n%s", gj, wj)
	}

	// Equal scopes give equal policies, in the same order.
	s2 := mustParse(t, `{"account_id":"`+acct+`","all_zones":["DNS Write"],
		"zones":{"b.example":["Workers Routes Write","Zone Read"],"a.example":["Zone Read","Workers Routes Write"]},
		"workers":{"web":["Workers Editor"],"api":["Workers Editor"]}}`)
	ps2, err := cfscope.Resolve(ctx(), s2, gs, d, z)
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := json.Marshal(ps)
	b2, _ := json.Marshal(ps2)
	if string(b1) != string(b2) {
		t.Fatalf("equal scopes, different policies:\n%s\n%s", b1, b2)
	}
}

func sortedRefs(a, b string) []cfapi.GroupRef {
	if a > b {
		a, b = b, a
	}
	return []cfapi.GroupRef{{ID: a}, {ID: b}}
}

func samePolicies(got, want []cfapi.Policy) bool {
	gb, _ := json.Marshal(got)
	wb, _ := json.Marshal(want)
	var g, w any
	_ = json.Unmarshal(gb, &g)
	_ = json.Unmarshal(wb, &w)
	// Order-insensitive comparison of the list, then a separate order check below.
	ga, wa := g.([]any), w.([]any)
	if len(ga) != len(wa) {
		return false
	}
	used := make([]bool, len(wa))
	for _, x := range ga {
		found := false
		for i, y := range wa {
			if !used[i] && reflect.DeepEqual(x, y) {
				used[i], found = true, true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func TestResolveAccountPolicy(t *testing.T) {
	gs, d, id := setup(t)
	s := mustParse(t, `{"account_id":"`+acct+`","account":["Access: Apps and Policies Write","Workers Editor"]}`)
	ps, err := cfscope.Resolve(ctx(), s, gs, d, &fakeZones{})
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 1 || ps[0].Effect != "allow" {
		t.Fatalf("policies = %+v", ps)
	}
	if !reflect.DeepEqual(ps[0].Resources, map[string]any{"com.cloudflare.api.account." + acct: "*"}) {
		t.Fatalf("resources = %+v", ps[0].Resources)
	}
	if !reflect.DeepEqual(ps[0].PermissionGroups, sortedRefs(id["Access: Apps and Policies Write"], id["Workers Editor"])) {
		t.Fatalf("groups = %+v", ps[0].PermissionGroups)
	}
}

func TestResolveByIDAndOddName(t *testing.T) {
	gs, d, id := setup(t)
	z := &fakeZones{ids: map[string]string{"a.example": zoneA}}
	s := mustParse(t, `{"account_id":"`+acct+`","zones":{"a.example":["`+id["Zone Read"]+`","  zone   READ"]}}`)
	ps, err := cfscope.Resolve(ctx(), s, gs, d, z)
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 1 || !reflect.DeepEqual(ps[0].PermissionGroups, []cfapi.GroupRef{{ID: id["Zone Read"]}}) {
		t.Fatalf("by-ID and odd-name must collapse to one group: %+v", ps)
	}
}

func TestResolveUnknownGroup(t *testing.T) {
	gs, d, _ := setup(t)
	z := &fakeZones{ids: map[string]string{"a.example": zoneA}}
	s := mustParse(t, `{"account_id":"`+acct+`","zones":{"a.example":["Zone Read"]},"account":["Nonexistent Group"]}`)
	_, err := cfscope.Resolve(ctx(), s, gs, d, z)
	e := wantWord(t, err, "scope_unsupported")
	if e.Detail != `no permission group named "Nonexistent Group"` {
		t.Fatalf("detail = %q", e.Detail)
	}
	if len(z.calls) != 0 {
		t.Fatalf("resolver called before the groups were validated: %v", z.calls)
	}
}

func TestResolveDeniedBeforeResolver(t *testing.T) {
	gs, d, id := setup(t)
	for name, grp := range map[string]string{
		"by name":      "API Tokens Write",
		"odd case":     " account  api tokens WRITE ",
		"by id":        id["API Tokens Write"],
		"billing read": "billing read",
	} {
		z := &fakeZones{ids: map[string]string{"a.example": zoneA}}
		// The denied group sits under the account; a zone comes first in document order.
		s := mustParse(t, `{"account_id":"`+acct+`","zones":{"a.example":["Zone Read"]},"account":["`+grp+`"]}`)
		ps, err := cfscope.Resolve(ctx(), s, gs, d, z)
		if ps != nil {
			t.Errorf("%s: policies returned with a denial", name)
		}
		wantWord(t, err, "scope_denied")
		if len(z.calls) != 0 {
			t.Errorf("%s: resolver called: %v", name, z.calls)
		}
	}
	// Denied under a worker and under a zone, as well.
	for _, raw := range []string{
		`{"account_id":"` + acct + `","workers":{"api":["Memberships Write"]}}`,
		`{"account_id":"` + acct + `","all_zones":["User Details Write"]}`,
	} {
		_, err := cfscope.Resolve(ctx(), mustParse(t, raw), gs, d, &fakeZones{})
		wantWord(t, err, "scope_denied")
	}
	// Denied wins over unknown.
	_, err := cfscope.Resolve(ctx(), mustParse(t, `{"account_id":"`+acct+`","account":["Nope","Billing Write"]}`), gs, d, &fakeZones{})
	wantWord(t, err, "scope_denied")
}

func TestResolveGroupScopeKinds(t *testing.T) {
	gs, d, _ := setup(t)
	z := &fakeZones{ids: map[string]string{"a.example": zoneA}}
	// Workers Editor is an account-scoped group: not usable on a zone.
	_, err := cfscope.Resolve(ctx(), mustParse(t, `{"account_id":"`+acct+`","zones":{"a.example":["Workers Editor"]}}`), gs, d, z)
	wantWord(t, err, "scope_unsupported")
	// Zone Read is zone-scoped: not usable at account level, on a Worker, or...
	for _, raw := range []string{
		`{"account_id":"` + acct + `","account":["Zone Read"]}`,
		`{"account_id":"` + acct + `","workers":{"api":["Zone Read"]}}`,
	} {
		_, err := cfscope.Resolve(ctx(), mustParse(t, raw), gs, d, z)
		e := wantWord(t, err, "scope_unsupported")
		if !strings.Contains(e.Detail, "Zone Read") {
			t.Errorf("detail %q should name the group", e.Detail)
		}
	}
	// ...but an account-scoped group is not usable on all_zones either.
	_, err = cfscope.Resolve(ctx(), mustParse(t, `{"account_id":"`+acct+`","all_zones":["Workers Editor"]}`), gs, d, z)
	wantWord(t, err, "scope_unsupported")
	if len(z.calls) != 0 {
		t.Fatalf("resolver called despite a kind mismatch: %v", z.calls)
	}
}

func TestResolveNamedWorkerNeverAccountWide(t *testing.T) {
	gs, d, _ := setup(t)
	s := mustParse(t, `{"account_id":"`+acct+`","workers":{"api":["Workers Editor"]}}`)
	ps, err := cfscope.Resolve(ctx(), s, gs, d, &fakeZones{})
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 1 {
		t.Fatalf("policies = %+v", ps)
	}
	acctKey := "com.cloudflare.api.account." + acct
	v, ok := ps[0].Resources[acctKey]
	if !ok {
		t.Fatalf("no account key: %+v", ps[0].Resources)
	}
	if _, isString := v.(string); isString {
		t.Fatalf("named Worker became account-wide: %+v", ps[0].Resources)
	}
	nested, ok := v.(map[string]any)
	if !ok || len(nested) != 1 {
		t.Fatalf("want one nested Worker resource, got %+v", v)
	}
	key, want := cfscope.WorkerResource(acct, "api")
	if key != acctKey || !reflect.DeepEqual(nested, want) {
		t.Fatalf("nested %+v, WorkerResource %q %+v", nested, key, want)
	}
	ck, cn := cfapi.WorkerResource(acct, "api")
	if ck != key || !reflect.DeepEqual(cn, want) {
		t.Fatal("cfscope.WorkerResource must wrap cfapi.WorkerResource")
	}
	// The same Worker-only scope in a fresh map each time: no shared state.
	cn["x"] = 1
	if _, again := cfscope.WorkerResource(acct, "api"); len(again) != 1 {
		t.Fatal("WorkerResource returned a shared map")
	}
}

func TestResolveNeedsAccountID(t *testing.T) {
	gs, d, _ := setup(t)
	_, err := cfscope.Resolve(ctx(), mustParse(t, `{"account":["Workers Editor"]}`), gs, d, &fakeZones{})
	wantWord(t, err, "bad_request")
	_, err = cfscope.Resolve(ctx(), mustParse(t, `{"account_id":"`+acct+`","account":["Workers Editor"]}`), gs, nil, &fakeZones{})
	if err == nil {
		t.Fatal("nil Denier accepted")
	}
}

func TestResolveZoneErrors(t *testing.T) {
	gs, d, _ := setup(t)
	s := mustParse(t, `{"account_id":"`+acct+`","zones":{"gone.example":["Zone Read"]}}`)
	_, err := cfscope.Resolve(ctx(), s, gs, d, &fakeZones{})
	if err == nil || !strings.Contains(err.Error(), "gone.example") {
		t.Fatalf("want an error naming the zone, got %v", err)
	}
}

func TestResolveWorkerAllowlist(t *testing.T) {
	gs, d, id := setup(t)
	gs = append(gs, cfapi.PermissionGroup{ID: "pg-workers-admin", Name: cfapi.GroupWorkersAdmin, Scopes: []string{"com.cloudflare.api.account"}},
		cfapi.PermissionGroup{ID: "pg-d1-write", Name: "D1 Write", Scopes: []string{"com.cloudflare.api.account"}})
	for _, grp := range []string{"D1 Write", "Access: Apps and Policies Write", "pg-d1-write", id["Access: Apps and Policies Write"]} {
		z := &fakeZones{}
		_, err := cfscope.Resolve(ctx(), mustParse(t, `{"account_id":"`+acct+`","workers":{"api":["Workers Editor","`+grp+`"]}}`), gs, d, z)
		e := wantWord(t, err, "scope_unsupported")
		if !strings.Contains(e.Detail, "single Worker") {
			t.Errorf("%s: detail %q", grp, e.Detail)
		}
	}
	// The Workers roles themselves are fine, by name or ID.
	for _, grp := range []string{"Workers Editor", cfapi.GroupWorkersAdmin, "pg-workers-admin", id["Workers Editor"]} {
		if _, err := cfscope.Resolve(ctx(), mustParse(t, `{"account_id":"`+acct+`","workers":{"api":["`+grp+`"]}}`), gs, d, &fakeZones{}); err != nil {
			t.Errorf("%s refused on a Worker: %v", grp, err)
		}
	}
	// The same group at account level is still allowed: it is shown as broad there.
	if _, err := cfscope.Resolve(ctx(), mustParse(t, `{"account_id":"`+acct+`","account":["D1 Write"]}`), gs, d, &fakeZones{}); err != nil {
		t.Fatalf("account-level D1 Write: %v", err)
	}
}

func TestResolveZoneIDValidated(t *testing.T) {
	gs, d, _ := setup(t)
	for _, bad := range []string{"*", "", "zone-a", strings.ToUpper(zoneA), zoneA + "0", "a.b"} {
		z := &fakeZones{ids: map[string]string{"a.example": bad}}
		ps, err := cfscope.Resolve(ctx(), mustParse(t, `{"account_id":"`+acct+`","zones":{"a.example":["Zone Read"]}}`), gs, d, z)
		if ps != nil {
			t.Errorf("zone id %q: policies returned", bad)
		}
		wantWord(t, err, "scope_unsupported")
	}
}
