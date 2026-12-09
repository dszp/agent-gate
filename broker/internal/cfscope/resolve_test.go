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

func TestLinesBroadMarks(t *testing.T) {
	cases := []struct {
		name  string
		scope string
		group string
		broad []string
		res   []string
	}{
		{"all zones", `{"all_zones":["Zone Read"]}`, "Zone Read", []string{"all zones"}, []string{"all zones"}},
		{"all Workers", `{"account":["Workers Routes Read"]}`, "Workers Routes Read", []string{"all Workers"}, []string{"account"}},
		{"Access", `{"account":["Access: Apps and Policies Read"]}`, "Access: Apps and Policies Read", []string{"Access or Zero Trust"}, []string{"account"}},
		{"Zero Trust", `{"account":["Zero Trust Reporting Read"]}`, "Zero Trust Reporting Read", []string{"Access or Zero Trust"}, []string{"account"}},
		{"account write", `{"account":["D1 Write"]}`, "D1 Write", []string{"account-level write"}, []string{"account"}},
		{"account edit", `{"account":["Page Rules Edit"]}`, "Page Rules Edit", []string{"account-level write"}, []string{"account"}},
		{"workers editor role", `{"account":["Workers Editor"]}`, "Workers Editor", []string{"all Workers", "account-level write"}, []string{"account"}},
		{"workers admin role", `{"account":["workers  admin"]}`, "workers admin", []string{"all Workers", "account-level write"}, []string{"account"}},
		{"access write", `{"account":["Access: Apps and Policies Write"]}`, "Access: Apps and Policies Write", []string{"Access or Zero Trust", "account-level write"}, []string{"account"}},
		// Narrow grants carry no mark.
		{"one worker", `{"workers":{"api":["Workers Editor"]}}`, "Workers Editor", nil, []string{"worker api"}},
		{"one zone write", `{"zones":{"a.example":["DNS Write"]}}`, "DNS Write", nil, []string{"zone a.example"}},
		{"account read", `{"account":["Account Settings Read"]}`, "Account Settings Read", nil, []string{"account"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := lineFor(t, cfscope.Lines(mustParse(t, c.scope)), c.group)
			if !reflect.DeepEqual(l.Broad, c.broad) {
				t.Errorf("Broad = %v, want %v", l.Broad, c.broad)
			}
			if !reflect.DeepEqual(l.Resources, c.res) {
				t.Errorf("Resources = %v, want %v", l.Resources, c.res)
			}
		})
	}
	// One group over several resources is one line, resources sorted.
	ls := cfscope.Lines(mustParse(t, `{"workers":{"b":["Workers Editor"],"a":["Workers Editor"]},"zones":{"z.example":["Zone Read"]},"all_zones":["Zone Read"]}`))
	if len(ls) != 2 {
		t.Fatalf("want 2 lines, got %+v", ls)
	}
	if got := lineFor(t, ls, "Workers Editor").Resources; !reflect.DeepEqual(got, []string{"worker a", "worker b"}) {
		t.Fatalf("resources = %v", got)
	}
	zr := lineFor(t, ls, "Zone Read")
	if !reflect.DeepEqual(zr.Resources, []string{"all zones", "zone z.example"}) || !reflect.DeepEqual(zr.Broad, []string{"all zones"}) {
		t.Fatalf("Zone Read line = %+v", zr)
	}
}

const zoneKey = "com.cloudflare.api.account.zone."

func setup(t *testing.T) ([]cfapi.PermissionGroup, *cfscope.Denier, map[string]string) {
	t.Helper()
	gs := cffake.DefaultGroups()
	d, err := cfscope.NewDenier(gs, nil)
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
	z := &fakeZones{ids: map[string]string{"a.example": "zone-a", "b.example": "zone-b"}}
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
			Resources: map[string]any{zoneKey + "zone-a": "*", zoneKey + "zone-b": "*"}},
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
	z := &fakeZones{ids: map[string]string{"a.example": "zone-a"}}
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
	z := &fakeZones{ids: map[string]string{"a.example": "zone-a"}}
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
		z := &fakeZones{ids: map[string]string{"a.example": "zone-a"}}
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
	z := &fakeZones{ids: map[string]string{"a.example": "zone-a"}}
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
