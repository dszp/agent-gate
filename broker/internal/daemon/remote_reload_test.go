package daemon

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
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
