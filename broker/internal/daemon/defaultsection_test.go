package daemon

import (
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/store"
)

// Fields in the 1Password app's default "add more" section: the section ID
// is "add more", not a generated ID, so a canonical ref leaves it out. A
// second section, with a generated ID, is labeled "add more".
var (
	dsZone    = strings.Repeat("f", 26) // "Zone", default section
	dsRegionA = strings.Repeat("g", 26) // "Region", default section
	dsRegionB = strings.Repeat("h", 26) // "Region", section labeled "add more"
	dsSection = strings.Repeat("k", 26)
	dsDup     = strings.Repeat("m", 26) // in the default section and in section "x"
	dsZoneRef = "op://" + testVault + "/" + testItem + "/" + dsZone
)

func (f *fixture) defaultSectionOp() {
	f.t.Helper()
	item := `{"id":"` + testItem + `","vault":{"id":"%s"},"title":"Example item","fields":[` +
		`{"id":"password","label":"Password","value":"example-value"},` +
		`{"id":"` + dsZone + `","label":"Zone","section":{"id":"add more"},"value":"example-value"},` +
		`{"id":"` + dsRegionA + `","label":"Region","section":{"id":"add more"},"value":"decoy-1"},` +
		`{"id":"` + dsRegionB + `","label":"Region","section":{"id":"` + dsSection + `","label":"add more"},"value":"decoy-2"},` +
		`{"id":"` + dsDup + `","label":"Dup one","section":{"id":"add more"},"value":"decoy-3"},` +
		`{"id":"` + dsDup + `","label":"Dup two","section":{"id":"x"},"value":"decoy-4"}]}`
	putFile(f.t, f.b.cfg.OpBin, `#!/bin/sh
case "$1:$OP_SERVICE_ACCOUNT_TOKEN" in
vault:project-token) printf '[{"id":"`+testVault+`","name":"Example project"}]';;
vault:sensitive-token) printf '[{"id":"`+testSensitive+`","name":"Example sensitive"}]';;
item:*) if [ "$2" != "get" ]; then exit 1; fi
        printf '`+item+`' "${4#--vault=}";;
*) exit 1;;
esac
`, 0700)
}

func TestDefaultSectionFieldInProjectManifest(t *testing.T) {
	f := newFixture(t)
	f.defaultSectionOp()
	putFile(t, f.manifest, `{"secrets":["`+dsZoneRef+`"]}`, 0600)
	f.arm()
	r := <-f.request(dsZoneRef, 0)
	wantWord(t, r, "not_approved")
	rows := f.b.store.Pending()
	if len(rows) != 1 || rows[0].Ref != dsZoneRef || !rows[0].VerifiedRef {
		t.Fatalf("pending rows %+v; want one verified row for %s", rows, dsZoneRef)
	}
	f.approve(f.key(), map[string]any{"approve": []string{r.RequestID}}, nil)
	wantValue(t, <-f.request(dsZoneRef, 0))

	// The section in a ref is a name unless it is a generated ID, and the
	// refusal says which form to use.
	withSection := "op://" + testVault + "/" + testItem + "/add more/" + dsZone
	putFile(t, f.manifest, `{"secrets":["`+withSection+`"]}`, 0600)
	r = <-f.request(withSection, 0)
	wantWord(t, r, "name_ref")
	if !strings.Contains(r.Detail, "op://<vault id>/<item id>/<field id>") {
		t.Fatalf("name_ref detail %q gives no usable form", r.Detail)
	}
}

func TestDefaultSectionFieldUnderOpenAccess(t *testing.T) {
	f := newFixture(t)
	f.defaultSectionOp()
	f.approve(f.key(), map[string]any{"open": map[string]any{"duration": "1h", "sets": []string{"project"}}}, nil)
	wantValue(t, <-f.request("op://Example project/Example item/Zone", 0))
	wantValue(t, <-f.request("op://Example project/Example item/add more/Zone", 0))
	wantValue(t, <-f.request(dsZoneRef, 0))
	// "add more" names the default section and the section labeled so.
	wantWord(t, <-f.request("op://Example project/Example item/add more/Region", 0), "ambiguous")
	wantWord(t, <-f.request("op://Example project/Example item/Region", 0), "ambiguous")
	// A field in the generated-ID section is reached with its section only.
	if r := <-f.request("op://Example project/Example item/"+dsSection+"/Region", 0); !r.OK || string(r.Out) != "decoy-2" {
		t.Fatalf("generated section field = %+v", r)
	}
}

func TestRefIDPrintsAcceptedFormForDefaultSection(t *testing.T) {
	f := newFixture(t)
	f.defaultSectionOp()
	f.arm()
	for _, in := range []string{
		"op://Example project/Example item/Zone",
		"op://Example project/Example item/add more/Zone",
		// The form earlier releases printed.
		"op://" + testVault + "/" + testItem + "/add more/" + dsZone,
	} {
		if r := f.refID(in); !r.OK || string(r.Out) != dsZoneRef+"\n" {
			t.Fatalf("ref-id %q = %+v %q; want %s", in, r, r.Out, dsZoneRef)
		}
	}
	wantWord(t, f.refID("op://Example project/Example item/add more/Region"), "ambiguous")
	if r := f.refID("op://Example project/Example item/" + dsSection + "/Region"); !r.OK || string(r.Out) != "op://"+testVault+"/"+testItem+"/"+dsSection+"/"+dsRegionB+"\n" {
		t.Fatalf("ref-id generated section = %+v %q", r, r.Out)
	}
	// In a sensitive vault a section name is taken only with the vault and
	// item by ID; a vault name is still refused.
	wantWord(t, f.refID("op://Example sensitive/"+testItem+"/add more/"+dsZone), "name_ref")
	wantWord(t, f.refID("op://Example sensitive/Example item/add more/"+dsZone), "name_ref")
}

// A ref without its generated section ID is not labeled, and is not cached
// as missing: at intake it resolves to the ref with its section.
func TestUnpinnedDisplayIsNotCachedMissing(t *testing.T) {
	f := newFixture(t)
	f.defaultSectionOp()
	f.arm()
	bare := "op://" + testVault + "/" + testItem + "/" + dsRegionB
	if label, _ := f.b.lookupDisplay(store.Approval{Project: "/example", Ref: bare, Account: "example"}); label != "" {
		t.Fatalf("labeled %q for a ref without its section", label)
	}
	f.b.mu.Lock()
	missing := f.b.isMissing("example", bare)
	f.b.mu.Unlock()
	if missing {
		t.Fatal("a ref to an existing field was cached as missing")
	}
}

// A sensitive vault whose name has the shape of an ID is still a name: the
// section-name exception in ref-id needs the vault found by its ID.
func TestRefIDSensitiveVaultNameShapedLikeID(t *testing.T) {
	f := newFixture(t)
	f.defaultSectionOp()
	idShapedName := strings.Repeat("n", 26)
	script := strings.Replace(readFile(t, f.b.cfg.OpBin), `"name":"Example sensitive"`, `"name":"`+idShapedName+`"`, 1)
	putFile(t, f.b.cfg.OpBin, script, 0700)
	f.b.mu.Lock()
	err := f.b.seal.Unlock(nil, "")
	f.b.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.b.discover(context.Background(), f.b.cfg, f.b.items); err != nil {
		t.Fatal(err)
	}
	f.arm()
	wantWord(t, f.refID("op://"+idShapedName+"/"+testItem+"/add more/"+dsZone), "name_ref")
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// An ambiguous ref is answered from the negative cache as ambiguous, not as
// not_found.
func TestCachedAmbiguityStaysAmbiguous(t *testing.T) {
	f := newFixture(t)
	f.defaultSectionOp()
	f.approve(f.key(), map[string]any{"open": map[string]any{"duration": "1h", "sets": []string{"project"}}}, nil)
	for range 3 {
		wantWord(t, <-f.request("op://Example project/Example item/Region", 0), "ambiguous")
	}
}

// A sealed broker queues an ID-only ref unverified; approval looks it up.
// An ambiguity found then is refused, and cached so it answers ambiguous.
func TestApprovalTimeAmbiguityIsCachedAsAmbiguous(t *testing.T) {
	f := newFixture(t)
	f.defaultSectionOp()
	dup := "op://" + testVault + "/" + testItem + "/" + dsDup
	putFile(t, f.manifest, `{"secrets":["`+dup+`"]}`, 0600)
	ids := f.pendingIDs(dup)
	w := f.finish(f.key(), f.page("/api/begin", map[string]any{"approve": ids, "arm": "1h"}), nil)
	if w.Code != http.StatusConflict {
		t.Fatalf("finish: %d %s", w.Code, w.Body.String())
	}
	wantWord(t, <-f.request(dup, 0), "ambiguous")
}

// A label cached for a ref that no longer names its field (the field moved
// into a generated-ID section) is dropped on refresh, not kept.
func TestUnpinnedRefDropsCachedLabel(t *testing.T) {
	f := newFixture(t)
	f.defaultSectionOp()
	bare := "op://" + testVault + "/" + testItem + "/" + dsRegionB
	targets := map[string]store.Approval{"k": {Project: "/example", Ref: bare, Account: "example"}}
	if err := f.b.store.RefreshDisplays(targets, map[string]string{"k": "Example item / Region"}, nil); err != nil {
		t.Fatal(err)
	}
	f.arm()
	label, stale := f.b.lookupDisplay(targets["k"])
	if label != "" || !stale {
		t.Fatalf("lookupDisplay = %q, %v; want stale", label, stale)
	}
	if err := f.b.store.RefreshDisplays(targets, map[string]string{}, map[string]bool{"k": true}); err != nil {
		t.Fatal(err)
	}
	if got := f.b.store.DisplayNames()["k"]; got != "" {
		t.Fatalf("stale label kept: %q", got)
	}
	// Without drop, a failed lookup keeps the cached label.
	if err := f.b.store.RefreshDisplays(targets, map[string]string{"k": "kept"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := f.b.store.RefreshDisplays(targets, map[string]string{}, nil); err != nil {
		t.Fatal(err)
	}
	if got := f.b.store.DisplayNames()["k"]; got != "kept" {
		t.Fatalf("label without drop = %q", got)
	}
}

// A standing approval whose field moved into a generated-ID section is
// looked up for display once per missingTTL, not on every sweep.
func TestUnpinnedDisplayIsNotLookedUpEverySweep(t *testing.T) {
	f := newFixture(t)
	f.defaultSectionOp()
	putFile(t, f.manifest, `{"secrets":["`+dsZoneRef+`"]}`, 0600)
	f.arm()
	r := <-f.request(dsZoneRef, 0)
	f.approve(f.key(), map[string]any{"approve": []string{r.RequestID}}, nil)
	wantValue(t, <-f.request(dsZoneRef, 0))
	// Move Zone into the generated-ID section and log every lookup.
	log := f.dir + "/display.log"
	script := strings.Replace(readFile(t, f.b.cfg.OpBin), `"label":"Zone","section":{"id":"add more"}`, `"label":"Zone","section":{"id":"`+dsSection+`","label":"Main"}`, 1)
	script = strings.Replace(script, "item:*) ", "item:*) echo x >>"+log+"; ", 1)
	putFile(t, f.b.cfg.OpBin, script, 0700)
	count := func() int { return strings.Count(readFileOrEmpty(log), "x") }
	sweep := func(refresh bool) {
		f.b.mu.Lock()
		f.b.scheduleDisplay(refresh)
		f.b.mu.Unlock()
	}
	sweep(true)
	deadline := time.Now().Add(5 * time.Second)
	for count() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if count() == 0 {
		t.Fatal("no display lookup")
	}
	time.Sleep(200 * time.Millisecond)
	base := count()
	for range 3 {
		sweep(false)
		time.Sleep(150 * time.Millisecond)
	}
	if n := count(); n != base {
		t.Fatalf("stale ref looked up %d more times", n-base)
	}
}

func readFileOrEmpty(path string) string {
	data, _ := os.ReadFile(path)
	return string(data)
}
