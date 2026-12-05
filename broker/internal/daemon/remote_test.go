package daemon

import (
	"context"
	"os"
	"os/user"
	"strconv"
	"testing"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/rpc"
)

func TestValidateRemoteUsers(t *testing.T) {
	lookup := func(uid string) (*user.User, error) {
		names := map[string]string{"981": "opgate-r-mac-dev", "982": "alice", "0": "root", "1000": "opgate-r-self"}
		return &user.User{Uid: uid, Username: names[uid]}, nil
	}
	const self = 1000
	for _, c := range []struct {
		name string
		r    config.Remote
		ok   bool
	}{
		{"matching user", config.Remote{Name: "mac-dev", UID: 981}, true},
		{"root", config.Remote{Name: "mac-dev", UID: 0}, false},
		{"daemon's own uid", config.Remote{Name: "self", UID: self}, false},
		{"user with another name", config.Remote{Name: "alice", UID: 982}, false},
		{"name differs from user", config.Remote{Name: "other", UID: 981}, false},
	} {
		err := validateRemoteUsers([]config.Remote{c.r}, self, lookup)
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok = %v", c.name, err, c.ok)
		}
	}
}

func TestValidateRemoteItems(t *testing.T) {
	cfg := &config.Config{Remotes: []config.Remote{{Name: "mac-dev", UID: 981, Label: "M"}}}
	for p, ok := range map[string]bool{"*": true, "/a": true, "remote:mac-dev:*": true, "remote:mac-dev:/a": true, "remote:ghost:*": false} {
		items := &config.Items{Items: map[string]config.Item{"s": {Projects: []string{p}}}}
		if err := validateRemoteItems(cfg, items); (err == nil) != ok {
			t.Errorf("projects entry %q: err = %v, want ok = %v", p, err, ok)
		}
	}
}

func TestRemoteProjectKey(t *testing.T) {
	remote, local := audit.Caller{Remote: "mac-dev"}, audit.Caller{}
	if got, err := projectKey(remote, "/Users/x/proj"); err != nil || got != "remote:mac-dev:/Users/x/proj" {
		t.Errorf("remote key = %q, %v", got, err)
	}
	if got, err := projectKey(local, "/home/x/proj"); err != nil || got != "/home/x/proj" {
		t.Errorf("local key = %q, %v", got, err)
	}
	for _, c := range []audit.Caller{remote, local} {
		if _, err := projectKey(c, "proj"); err == nil {
			t.Errorf("caller %+v: relative label accepted", c)
		}
	}
}

// remoteFixture maps the test process's own UID to remote "mac-dev". The
// user lookup and the daemon's own UID are stubbed so the checks pass.
func remoteFixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	oldUID, oldLookup := daemonUID, lookupUser
	t.Cleanup(func() { daemonUID, lookupUser = oldUID, oldLookup })
	daemonUID = func() int { return os.Getuid() + 1 }
	lookupUser = func(uid string) (*user.User, error) {
		return &user.User{Uid: uid, Username: "opgate-r-mac-dev"}, nil
	}
	cfg, err := os.ReadFile(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	putFile(t, f.cfg, string(cfg)+"\n[remote.mac-dev]\nuid = "+strconv.Itoa(os.Getuid())+"\nlabel = \"Mac (Xcode)\"\n", 0600)
	if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestRemoteCallerNamespacesProject(t *testing.T) {
	f := remoteFixture(t)
	mf, err := os.Open(f.manifest)
	if err != nil {
		t.Fatal(err)
	}
	defer mf.Close()
	resp, _ := f.b.Handle(context.Background(), audit.Caller{UID: os.Getuid()}, rpc.Req{
		Op: "read", Args: []string{testRef}, ProjectLabel: "/Users/x/proj", Reason: "example reason",
	}, mf)
	if resp.OK {
		t.Fatalf("unapproved read succeeded: %+v", resp)
	}
	rows := f.b.store.Pending()
	if len(rows) != 1 || rows[0].Project != "remote:mac-dev:/Users/x/proj" {
		t.Fatalf("pending rows = %+v", rows)
	}
}

func TestRemoteCallerRelativeLabelRefused(t *testing.T) {
	f := remoteFixture(t)
	mf, _ := os.Open(f.manifest)
	defer mf.Close()
	resp, _ := f.b.Handle(context.Background(), audit.Caller{UID: os.Getuid()}, rpc.Req{Op: "read", Args: []string{testRef}, ProjectLabel: "proj", Reason: "example reason"}, mf)
	if resp.Word != rpc.WordBadRequest || len(f.b.store.Pending()) != 0 {
		t.Errorf("resp = %+v, pending = %d", resp, len(f.b.store.Pending()))
	}
}

func TestLocalRelativeLabelRefused(t *testing.T) {
	f := newFixture(t)
	mf, _ := os.Open(f.manifest)
	defer mf.Close()
	resp, _ := f.b.Handle(context.Background(), audit.Caller{UID: os.Getuid()}, rpc.Req{Op: "read", Args: []string{testRef}, ProjectLabel: "proj", Reason: "example reason"}, mf)
	if resp.Word != rpc.WordBadRequest {
		t.Errorf("word = %q, want %q", resp.Word, rpc.WordBadRequest)
	}
	if n := len(f.b.store.Pending()); n != 0 {
		t.Errorf("%d pending rows added", n)
	}
}

func TestRemoteCallerAuditNamesRemote(t *testing.T) {
	f := remoteFixture(t)
	var got []audit.Event
	f.b.writeAudit = func(e audit.Event) error { got = append(got, e); return nil }
	resp, _ := f.b.Handle(context.Background(), audit.Caller{UID: os.Getuid()}, rpc.Req{Op: "status"}, nil)
	if !resp.OK {
		t.Fatalf("status: %+v", resp)
	}
	// A refused request logs through the caller it was handed.
	f.b.Handle(context.Background(), audit.Caller{UID: os.Getuid()}, rpc.Req{Op: "read", ProjectLabel: "/p"}, nil)
	for _, e := range got {
		if e.Caller == nil || e.Caller.Remote != "mac-dev" {
			t.Errorf("event %s has caller %+v, want Remote mac-dev", e.Type, e.Caller)
		}
	}
	if len(got) == 0 {
		t.Error("no audit events seen")
	}
}
