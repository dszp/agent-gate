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

// ref-id returns only IDs, so it needs no grant and covers sensitive vaults;
// it still needs the seal unlocked to read a service account token.
func TestRefIDNeedsNoGrantAndCoversSensitiveVaults(t *testing.T) {
	f := newFixture(t)
	byName := "op://Example sensitive/" + testItem + "/Password"
	wantWord(t, f.refID(byName), "locked")

	f.b.mu.Lock()
	if err := f.b.seal.Unlock(nil, ""); err != nil {
		t.Fatal(err)
	}
	f.b.mu.Unlock()
	if f.b.grants.OpenFor("", "project") || f.b.grants.Armed() {
		t.Fatal("fixture unexpectedly has a grant")
	}
	r := f.refID(byName, "op://Example project/"+testItem+"/Password")
	want := "op://" + testSensitive + "/" + testItem + "/password\nop://" + testVault + "/" + testItem + "/password\n"
	if !r.OK || string(r.Out) != want {
		t.Fatalf("ref-id = %+v %q; want %q", r, r.Out, want)
	}
	if r := f.refID("op://Example nowhere/" + testItem + "/Password"); r.OK || r.Word != "not_found" {
		t.Fatalf("unknown vault = %+v", r)
	}
	if r := f.refID(byName, "op://Example nowhere/x/y"); r.OK || r.Detail != "reference 2: vault not found" {
		t.Fatalf("second ref failure = %+v", r)
	}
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
