package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/store"
)

const ghTestRemote = "\n[remote.mac-dev]\n"

// removeRemoteFromConfig drops the [remote.mac-dev] table mapRemote added.
func removeRemoteFromConfig(t *testing.T, f *fixture) {
	t.Helper()
	cfg, err := os.ReadFile(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(string(cfg), ghTestRemote)
	if i < 0 {
		t.Fatal("no remote table in the config")
	}
	putFile(t, f.cfg, string(cfg[:i]), 0600)
}

// A remote removed while the broker is stopped loses its GitHub grants at
// the next start, before anything is served: its approval is gone, its
// change locked, its tokens revoked. Restored later with the identical
// entry, it inherits nothing and nothing is minted.
func TestGHStartupSweepRemovedRemote(t *testing.T) {
	f, fake := ghScopeFixture(t, ghProjectScope)
	mapRemote(t, f)
	uid := os.Getuid()
	wantWord(t, ghCallAs(t, f, uid, rpc.Req{Op: "gh-token"}, true), "not_approved")
	ghApprove(t, f, ghRows(f, store.KindGHScope)[0])
	r := ghCallAs(t, f, uid, rpc.Req{Op: "gh-request", Args: []string{"personal", "1"}, Stdin: []byte(`{"repositories":["new-repo"],"permissions":{"contents":"read"}}`)}, false)
	wantWord(t, r, "not_approved")
	ghApprove(t, f, ghRows(f, store.KindGHChange)[0])
	f.arm()
	var toks []string
	for _, req := range []rpc.Req{{Op: "gh-token"}, {Op: "gh-token", Args: []string{"change", r.RequestID}}} {
		got := ghCallAs(t, f, uid, req, req.Args == nil)
		if !got.OK {
			t.Fatalf("remote token: %+v", got)
		}
		toks = append(toks, got.Values["token"])
	}

	removeRemoteFromConfig(t, f)
	restartGH(f, fake)
	st := f.b.store.GH()
	if len(st.Scopes) != 0 {
		t.Fatalf("the removed remote's approval survived the start: %+v", st.Scopes)
	}
	if len(st.Changes) != 1 || !st.Changes[0].Locked {
		t.Fatalf("the removed remote's change was not locked at start: %+v", st.Changes)
	}
	for _, tk := range st.Tokens {
		if !tk.Revoking {
			t.Fatalf("a removed remote's token was not marked for revoke: %+v", tk)
		}
	}
	if ev := eventsOf(t, f, "gh-scope-revoke"); len(ev) != 1 {
		t.Fatalf("gh-scope-revoke events: %+v", ev)
	}
	f.b.ghStartupCleanup()
	eventually(t, "the removed remote's tokens stayed live", func() bool {
		return !live(fake, toks[0]) && !live(fake, toks[1])
	})

	// The identical entry comes back.
	mapRemote(t, f)
	f.arm()
	creates := posts(fake)
	wantWord(t, ghCallAs(t, f, uid, rpc.Req{Op: "gh-token"}, true), "not_approved")
	wantWord(t, ghCallAs(t, f, uid, rpc.Req{Op: "gh-token", Args: []string{"change", r.RequestID}}, false), "locked")
	if n := posts(fake); n != creates {
		t.Fatalf("%d tokens minted for the restored remote", n-creates)
	}
}

// A withdrawal that cannot be recorded at startup stops the start: the
// broker never serves on the stale grants.
func TestGHStartupSweepWriteFailureFailsStart(t *testing.T) {
	f, fake := ghScopeFixture(t, ghProjectScope)
	_ = fake
	mapRemote(t, f)
	wantWord(t, ghCallAs(t, f, os.Getuid(), rpc.Req{Op: "gh-token"}, true), "not_approved")
	ghApprove(t, f, ghRows(f, store.KindGHScope)[0])
	removeRemoteFromConfig(t, f)
	f.stop()
	old := ghUpdate
	ghUpdate = func(*store.Store, func(*store.GHState) error) error { return errors.New("disk full") }
	_, err := newBroker(t.Context(), f.cfg, f.items, filepath.Join(f.dir, "state"), filepath.Join(f.dir, "audit"), func(string) error { return nil })
	ghUpdate = old
	if err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("the start went ahead without recording the withdrawal: %v", err)
	}
	f.start()
	if s := f.b.store.GH().Scopes; len(s) != 0 {
		t.Fatalf("the next good start kept the removed remote's approval: %+v", s)
	}
}

// A reload withdraws a stored remote record whose origin the new config
// lacks, even when the old config lacked it too.
func TestGHReloadSweepsOriginAbsentFromBothConfigs(t *testing.T) {
	f, _ := ghScopeFixture(t, ghProjectScope)
	if err := f.b.store.UpdateGH(func(s *store.GHState) error {
		s.Scopes = append(s.Scopes, store.GHScopeApproval{Project: "remote:ghost:/example", Origin: "ghost", Minter: "personal",
			Digest: "example", OriginBind: originBind(config.Remote{Name: "ghost", UID: 4242, Label: "Ghost"})})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if s := f.b.store.GH().Scopes; len(s) != 0 {
		t.Fatalf("a reload kept an approval for a remote absent from both configs: %+v", s)
	}
}

// Two identical change requests from one remote name under two entries
// stay two requests, each bound to its own entry.
func TestGHPendingChangeDistinctPerBinding(t *testing.T) {
	f, _ := ghFixture(t)
	ghEnrol(t, f)
	mapRemote(t, f)
	uid := os.Getuid()
	req := rpc.Req{Op: "gh-request", Args: []string{"personal", "1"}, Stdin: []byte(`{"repositories":["new-repo"],"permissions":{"contents":"read"}}`)}
	first := ghCallAs(t, f, uid, req, false)
	wantWord(t, first, "not_approved")
	f.b.mu.Lock()
	cfg := *f.b.cfg
	cfg.Remotes = append([]config.Remote(nil), cfg.Remotes...)
	cfg.Remotes[0].Label = "Another Mac"
	f.b.cfg, f.b.remotes = &cfg, remoteMap(cfg.Remotes)
	f.b.mu.Unlock()
	second := ghCallAs(t, f, uid, req, false)
	wantWord(t, second, "not_approved")
	if first.RequestID == second.RequestID {
		t.Fatalf("the second machine's request merged into the first's: %s", first.RequestID)
	}
	binds := map[string]string{}
	for _, row := range ghRows(f, store.KindGHChange) {
		binds[row.ID] = row.OriginBind
	}
	if len(binds) != 2 || binds[first.RequestID] == "" || binds[second.RequestID] == "" || binds[first.RequestID] == binds[second.RequestID] {
		t.Fatalf("request bindings: %v", binds)
	}
}
