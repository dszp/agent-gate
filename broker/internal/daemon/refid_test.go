package daemon

import (
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/peer"
	"github.com/dszp/agent-gate/broker/internal/rpc"
)

func (f *fixture) refID(args ...string) rpc.Resp {
	f.t.Helper()
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: f.sock, Net: "unix"})
	if err != nil {
		f.t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(8 * time.Second))
	if err := peer.SendNoFD(c); err != nil {
		f.t.Fatal(err)
	}
	if err := json.NewEncoder(c).Encode(rpc.Req{Op: "ref-id", Args: args}); err != nil {
		f.t.Fatal(err)
	}
	var resp rpc.Resp
	if err := json.NewDecoder(c).Decode(&resp); err != nil {
		f.t.Fatal(err)
	}
	return resp
}

// ref-id confirms that named vaults, items and fields exist, so it needs
// Daily Arm or open access, checked before any vault name is looked up: a
// caller without either cannot tell a vault that exists from one that does
// not.
func TestRefIDNeedsArmOrOpenAccess(t *testing.T) {
	f := newFixture(t)
	byName := "op://Example project/" + testItem + "/Password"
	wantWord(t, f.refID(byName), "locked")

	f.b.mu.Lock()
	if err := f.b.seal.Unlock(nil, ""); err != nil {
		t.Fatal(err)
	}
	f.b.mu.Unlock()
	wantWord(t, f.refID(byName), "locked")
	wantWord(t, f.refID("op://Example nowhere/"+testItem+"/Password"), "locked")
	wantWord(t, f.refID("op://Example sensitive/"+testItem+"/Password"), "locked")

	f.arm()
	r := f.refID(byName)
	if want := "op://" + testVault + "/" + testItem + "/password\n"; !r.OK || string(r.Out) != want {
		t.Fatalf("ref-id = %+v %q; want %q", r, r.Out, want)
	}
	wantWord(t, f.refID("op://Example nowhere/"+testItem+"/Password"), "not_found")
	if r := f.refID(byName, "op://Example nowhere/x/y"); r.OK || r.Detail != "reference 2: vault not found" {
		t.Fatalf("second ref failure = %+v", r)
	}
}

// In a sensitive vault ref-id resolves no vault or item name, and a field
// name only where serving the item would be allowed: in a project the item
// lists, while the item is unlocked.
func TestRefIDSensitiveVaultTakesIDs(t *testing.T) {
	f := newFixture(t)
	putFile(t, f.items, `[item.vault]
kind = "op-ref"
ref = "`+onceRef+`"
projects = ["/example"]
default = "1h"
max = "2h"
`, 0600)
	if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	f.arm()
	wantWord(t, f.refID("op://Example sensitive/"+testItem+"/Password"), "name_ref")
	wantWord(t, f.refID("op://"+testSensitive+"/Example item/Password"), "name_ref")
	byField := "op://" + testSensitive + "/" + testItem + "/Password"
	// Outside a project, and in the project while the item is locked.
	wantWord(t, f.refID(byField), "locked")
	wantWord(t, f.send(rpc.Req{Op: "ref-id", Args: []string{byField}}), "locked")

	f.approve(f.key(), map[string]any{"items": map[string]string{"vault": "1h"}}, nil)
	r := f.send(rpc.Req{Op: "ref-id", Args: []string{byField}})
	if want := onceRef + "\n"; !r.OK || string(r.Out) != want {
		t.Fatalf("ref-id in project = %+v %q; want %q", r, r.Out, want)
	}
	wantWord(t, f.refID(byField), "locked")
}

// One caller's lookups are capped per minute.
func TestRefIDCapsLookupsPerCaller(t *testing.T) {
	f := newFixture(t)
	f.arm()
	args := make([]string, refIDMax)
	for i := range args {
		args[i] = "op://Example project/" + testItem + "/Password"
	}
	for i := 0; i < refIDPerMinute/refIDMax; i++ {
		if r := f.refID(args...); !r.OK {
			t.Fatalf("batch %d = %+v", i, r)
		}
	}
	wantWord(t, f.refID(args[0]), "unavailable")
}

// A manifest may name the field as long as vault and item are IDs. The name
// is resolved under Daily Arm and the approval binds to the field's ID.
func TestManifestFieldNameResolvesUnderArm(t *testing.T) {
	f := newFixture(t)
	byLabel := "op://" + testVault + "/" + testItem + "/Password"
	putFile(t, f.manifest, `{"secrets":["`+byLabel+`"]}`, 0600)
	wantWord(t, <-f.request(byLabel, 0), "locked")
	f.arm()
	r := <-f.request(byLabel, 0)
	wantWord(t, r, "not_approved")
	rows := f.b.store.Pending()
	if len(rows) != 1 || rows[0].Ref != testRef || !rows[0].VerifiedRef {
		t.Fatalf("pending rows %+v; want one verified row for %s", rows, testRef)
	}
	f.approve(f.key(), map[string]any{"approve": []string{r.RequestID}}, nil)
	wantValue(t, <-f.request(byLabel, 0))

	// An item name is still refused.
	byItemName := "op://" + testVault + "/Example item/Password"
	putFile(t, f.manifest, `{"secrets":["`+byItemName+`"]}`, 0600)
	wantWord(t, <-f.request(byItemName, 0), "name_ref")
}
