package daemon

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dszp/agent-gate/broker/internal/ghscope"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// redefineRemote gives the mac-dev remote another label: another remote
// under the same name.
func redefineRemote(t *testing.T, f *fixture) error {
	t.Helper()
	cfg, err := os.ReadFile(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	putFile(t, f.cfg, strings.Replace(string(cfg), `label = "Mac (Xcode)"`, `label = "Another Mac"`, 1), 0600)
	return f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil })
}

// A remote re-defined under the same name inherits no daily approval: the
// old machine's scope approval is removed and audited, its token revoked,
// and the new machine's gh-token asks again.
func TestGHRedefinedRemoteLosesDailyApproval(t *testing.T) {
	f, fake := ghScopeFixture(t, ghProjectScope)
	mapRemote(t, f)
	uid := os.Getuid()
	wantWord(t, ghCallAs(t, f, uid, rpc.Req{Op: "gh-token"}, true), "not_approved")
	ghApprove(t, f, ghRows(f, store.KindGHScope)[0])
	f.arm()
	got := ghCallAs(t, f, uid, rpc.Req{Op: "gh-token"}, true)
	if !got.OK {
		t.Fatalf("remote daily token: %+v", got)
	}
	tok := got.Values["token"]
	if err := redefineRemote(t, f); err != nil {
		t.Fatal(err)
	}
	if s := f.b.store.GH().Scopes; len(s) != 0 {
		t.Fatalf("the withdrawn remote's approval survived: %+v", s)
	}
	if ev := eventsOf(t, f, "gh-scope-revoke"); len(ev) != 1 || ev[0].Project == "" {
		t.Fatalf("gh-scope-revoke events: %+v", ev)
	}
	wantWord(t, ghCallAs(t, f, uid, rpc.Req{Op: "gh-token"}, true), "not_approved")
	eventually(t, "the withdrawn remote's daily token stayed live", func() bool {
		return !live(fake, tok) && len(f.b.store.GH().Tokens) == 0
	})
}

// A store failure while recording a withdrawal fails the reload: the old
// remote is not replaced, so no machine under its name can use its change,
// and the change and token it held are already ended in memory.
func TestGHWithdrawalStoreFailureFailsReload(t *testing.T) {
	f, fake := ghFixture(t)
	ghEnrol(t, f)
	mapRemote(t, f)
	uid := os.Getuid()
	r := ghCallAs(t, f, uid, rpc.Req{Op: "gh-request", Args: []string{"personal", "1"}, Stdin: []byte(`{"repositories":["new-repo"],"permissions":{"contents":"read"}}`)}, false)
	wantWord(t, r, "not_approved")
	ghApprove(t, f, ghRows(f, store.KindGHChange)[0])
	got := ghCallAs(t, f, uid, rpc.Req{Op: "gh-token", Args: []string{"change", r.RequestID}}, false)
	if !got.OK {
		t.Fatalf("remote change token: %+v", got)
	}
	tok := got.Values["token"]
	old := ghUpdate
	ghUpdate = func(*store.Store, func(*store.GHState) error) error { return errors.New("disk full") }
	err := redefineRemote(t, f)
	ghUpdate = old
	if err == nil {
		t.Fatal("the reload succeeded though the withdrawal was not recorded")
	}
	f.b.mu.Lock()
	labels := []string{}
	for _, x := range f.b.cfg.Remotes {
		labels = append(labels, x.Label)
	}
	f.b.mu.Unlock()
	if !slices.Equal(labels, []string{"Mac (Xcode)"}) {
		t.Fatalf("remotes after the failed reload: %v", labels)
	}
	wantWord(t, ghCallAs(t, f, uid, rpc.Req{Op: "gh-token", Args: []string{"change", r.RequestID}}, false), "locked")
	eventually(t, "the change token stayed live after the failed withdrawal", func() bool { return !live(fake, tok) })
	eventually(t, "the change's lock was not recorded", func() bool {
		c := f.b.store.GH().Changes
		return len(c) == 1 && c[0].Locked
	})
}

// A refused request audits no more of its caller-chosen scope than the
// display summary, and names a minter only once it is a configured one, so
// a flood of large refused requests writes short lines.
func TestGHRefusalAuditBounded(t *testing.T) {
	f, _ := ghFixture(t)
	ghEnrol(t, f)
	var repos []string
	for i := range 300 {
		repos = append(repos, fmt.Sprintf("%q", fmt.Sprintf("example-repository-%03d", i)))
	}
	big := `{"repositories":[` + strings.Join(repos, ",") + `],"permissions":{"contents":"read"}}`
	unknown := strings.Repeat("m", 2000)
	wantWord(t, f.send(rpc.Req{Op: "gh-request", Args: []string{unknown, "1"}, Stdin: []byte(big), Reason: "example reason"}), "not_found")
	wantWord(t, f.send(rpc.Req{Op: "gh-request", Args: []string{"personal", "99"}, Stdin: []byte(big), Reason: "example reason"}), rpc.WordBadRequest)
	ref := ghEventsAll(t, f, "gh-refused")
	if len(ref) != 2 {
		t.Fatalf("gh-refused events: %d", len(ref))
	}
	if ref[0].GH != nil {
		t.Fatalf("an unknown minter's refusal carries GitHub metadata: minter %d bytes", len(ref[0].GH.Minter))
	}
	if g := ref[1].GH; g == nil || g.Minter != "personal" || g.Repositories != nil || g.Permissions != nil ||
		g.Scope == "" || len(g.Scope) > ghscope.SummaryMax {
		t.Fatalf("a refused scope is audited beyond its summary: %+v", g)
	}
	files, _ := filepath.Glob(filepath.Join(f.dir, "audit", "*"))
	for _, p := range files {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range bytes.Split(data, []byte("\n")) {
			if bytes.Contains(line, []byte(`"gh-refused"`)) && len(line) > 2048 {
				t.Fatalf("%s: a gh-refused line is %d bytes", filepath.Base(p), len(line))
			}
		}
	}
}
