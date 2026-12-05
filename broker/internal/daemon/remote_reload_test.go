package daemon

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/rpc"
)

// Removing a remote withdraws its pending rows and answers its waiting
// connections, so a later approval serves no one.
func TestReloadWithdrawsRemovedRemoteRequests(t *testing.T) {
	f := remoteFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	waiting := f.waitingRead(ctx, audit.Caller{UID: os.Getuid()}, "/x")
	f.waitersOn("remote:mac-dev:/x", 1)
	if r := f.remoteCall(unlockReq("arm", "deploy"), nil); !r.OK {
		t.Fatalf("remote request-unlock = %+v", r)
	}
	local := f.localCall(rpc.Req{Op: "request-unlock", Args: []string{"arm"}, Reason: "deploy"}, nil)
	if !local.OK {
		t.Fatalf("local request-unlock = %+v", local)
	}
	cfg, err := os.ReadFile(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	putFile(t, f.cfg, strings.Split(string(cfg), "\n[remote.mac-dev]")[0], 0600)
	if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-waiting:
		wantWord(t, r, "not_approved")
	case <-time.After(3 * time.Second):
		t.Fatal("removed remote's wait was not answered")
	}
	rows := f.b.store.Pending()
	if len(rows) != 1 || rows[0].Origin != "" || rows[0].ID != local.RequestID {
		t.Errorf("pending after reload = %+v, want only the local row", rows)
	}
}

// removeRemote reloads the config without the mac-dev entry.
func (f *fixture) removeRemote() {
	f.t.Helper()
	cfg, err := os.ReadFile(f.cfg)
	if err != nil {
		f.t.Fatal(err)
	}
	putFile(f.t, f.cfg, strings.Split(string(cfg), "\n[remote.mac-dev]")[0], 0600)
	if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
		f.t.Fatal(err)
	}
}

// A reload that removes the remote while its read is resolving refs (after
// Handle mapped the caller, before it queues) must not leave a row behind:
// withdrawRemoteRequests has already run, so the queueing path re-checks.
func TestRemoteRemovedWhileResolvingQueuesNothing(t *testing.T) {
	f := remoteFixture(t)
	started, release := filepath.Join(f.dir, "started"), filepath.Join(f.dir, "release")
	op, err := os.ReadFile(f.b.cfg.OpBin)
	if err != nil {
		t.Fatal(err)
	}
	// The fake op holds every item lookup until the test releases it.
	hold := "item:*) : > " + started + "; while [ ! -e " + release + " ]; do sleep 0.01; done; if [ \"$2\" != \"get\" ]; then exit 1; fi"
	putFile(t, f.b.cfg.OpBin, strings.Replace(string(op), `item:*) if [ "$2" != "get" ]; then exit 1; fi`, hold, 1), 0700)
	// A field given by label is resolved through op item get, which needs
	// the seal open: arming keeps it open.
	labelRef := "op://" + testVault + "/" + testItem + "/Password"
	putFile(t, f.manifest, `{"secrets":["`+labelRef+`"]}`, 0600)
	f.arm()
	mf, err := os.Open(f.manifest)
	if err != nil {
		t.Fatal(err)
	}
	defer mf.Close()
	resp := make(chan rpc.Resp, 1)
	go func() {
		r, _ := f.b.Handle(context.Background(), audit.Caller{UID: os.Getuid()}, rpc.Req{Op: "read", Args: []string{labelRef}, ProjectLabel: "/x", Reason: "example reason"}, mf)
		resp <- r
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(started); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("op lookup never started")
		}
		time.Sleep(time.Millisecond)
	}
	f.removeRemote()
	putFile(t, release, "", 0600)
	select {
	case r := <-resp:
		if r.Word != "unsupported" || r.Detail != "remote machine not configured" {
			t.Errorf("resp = %+v, want unsupported, remote machine not configured", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("read never answered")
	}
	if rows := f.b.store.Pending(); len(rows) != 0 {
		t.Errorf("pending after a revoked remote's read = %+v", rows)
	}
}

// remoteRevoked compares the whole entry mapped at entry, so git-sign and
// request-unlock refuse a remote removed or changed since.
func TestRemoteRevoked(t *testing.T) {
	f := remoteFixture(t)
	f.b.mu.Lock()
	entry, ok := f.b.remoteFor(os.Getuid())
	f.b.mu.Unlock()
	if !ok {
		t.Fatal("fixture remote not mapped")
	}
	check := func(e config.Remote, want bool) {
		t.Helper()
		f.b.mu.Lock()
		defer f.b.mu.Unlock()
		if got := f.b.remoteRevoked(e); got != want {
			t.Errorf("remoteRevoked(%+v) = %v, want %v", e, got, want)
		}
	}
	check(config.Remote{}, false)
	check(entry, false)
	changed := entry
	changed.Label = "Other"
	check(changed, true)
	f.removeRemote()
	check(entry, true)
	check(config.Remote{}, false)
}
