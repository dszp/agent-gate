package daemon

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/user"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/store"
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

// Revoking a machine by deleting its [remote.*] entry must not turn its
// relay user into a local caller.
func TestRevokedRemoteIsRefused(t *testing.T) {
	f := remoteFixture(t)
	cfg, err := os.ReadFile(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	putFile(t, f.cfg, string(cfg[:strings.Index(string(cfg), "\n[remote.mac-dev]")]), 0600)
	if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	res, _ := f.handleRead(testRef, "")
	wantWord(t, res, "unsupported")
	if res.Detail != "remote machine not configured" {
		t.Errorf("detail = %q", res.Detail)
	}
	if n := len(f.b.store.Pending()); n != 0 {
		t.Errorf("%d pending rows added", n)
	}
	// Ops without a manifest are refused too.
	if r, _ := f.b.Handle(context.Background(), audit.Caller{UID: os.Getuid()}, rpc.Req{Op: "status"}, nil); r.Word != "unsupported" {
		t.Errorf("status word = %q", r.Word)
	}
}

func TestUnmappedRemoteLookupFailsClosed(t *testing.T) {
	f := newFixture(t)
	daemonUID = func() int { return os.Getuid() + 1 }
	t.Cleanup(func() { daemonUID = os.Getuid })
	lookupUser = func(string) (*user.User, error) { return nil, errors.New("no such user") }
	t.Cleanup(func() { lookupUser = user.LookupId })
	res, _ := f.handleRead(testRef, "")
	wantWord(t, res, "unsupported")
}

// An item listing only "*" is local-only: a remote caller is refused even
// while the item is unlocked, where a local caller is served.
func TestWildcardItemRefusesRemoteCaller(t *testing.T) {
	read := func(f *fixture) rpc.Resp {
		f.addUnlockItems()
		f.approve(f.key(), map[string]any{"items": map[string]string{"vault": "1h"}, "arm": "1h"}, nil)
		if f.remaining("vault") == 0 {
			t.Fatal("vault not unlocked")
		}
		// Approve the ref under both keys so only the "*" listing decides.
		for _, project := range []string{"/example", "remote:mac-dev:/example"} {
			if err := f.b.store.Approve(store.Approval{Project: project, Ref: onceRef, Account: "example"}); err != nil {
				t.Fatal(err)
			}
		}
		res, _ := f.handleRead(onceRef, "example")
		return res
	}
	if res := read(newFixture(t)); !res.OK {
		t.Fatalf("control: local caller not served: %+v", res)
	}
	res := read(remoteFixture(t))
	if res.OK || len(res.Out) != 0 {
		t.Fatalf("remote caller served by a \"*\" item: %+v", res)
	}
}

// A local approval for /example says nothing about a remote's /example.
func TestLocalApprovalDoesNotServeRemote(t *testing.T) {
	f := remoteFixture(t)
	if err := f.b.store.Approve(store.Approval{Project: "/example", Account: "example", Ref: testRef}); err != nil {
		t.Fatal(err)
	}
	f.approve(f.key(), map[string]any{"arm": "1h"}, nil)
	res, _ := f.handleRead(testRef, "")
	wantWord(t, res, "not_approved")
	rows := f.b.store.Pending()
	if len(rows) != 1 || rows[0].Project != "remote:mac-dev:/example" {
		t.Fatalf("pending rows = %+v", rows)
	}
}

func TestReloadRefusesItemNamingUndefinedRemote(t *testing.T) {
	f := newFixture(t)
	putFile(t, f.items, "[item.vault]\nkind = \"op-ref\"\nref = \""+onceRef+"\"\nprojects = [\"remote:ghost:*\"]\ndefault = \"1h\"\nmax = \"2h\"\n", 0600)
	err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "ghost") {
		t.Fatalf("reload err = %v", err)
	}
	if _, ok := f.b.items.Items["vault"]; ok {
		t.Error("refused items file was applied")
	}
}

// localCaller is the broker's own UID: unmapped and not an opgate-r-* user.
func localCaller() audit.Caller { return audit.Caller{UID: daemonUID()} }

func TestRemoteRowsSeparate(t *testing.T) {
	f := remoteFixture(t)
	f.addUnlockItems()
	ctx := context.Background()
	mf, err := os.Open(f.manifest)
	if err != nil {
		t.Fatal(err)
	}
	defer mf.Close()
	read := func(c audit.Caller) {
		t.Helper()
		resp, _ := f.b.Handle(ctx, c, rpc.Req{Op: "read", Args: []string{testRef}, ProjectLabel: "/x", Reason: "example reason"}, mf)
		wantWord(t, resp, "not_approved")
	}
	// A local approval for /x does not serve the remote's /x: the remote
	// gets its own row, stamped with its origin.
	if err := f.b.store.Approve(store.Approval{Project: "/x", Account: "example", Ref: testRef}); err != nil {
		t.Fatal(err)
	}
	read(audit.Caller{UID: os.Getuid()})
	rows := f.b.store.Pending()
	if len(rows) != 1 || rows[0].Origin != "mac-dev" || rows[0].Project != "remote:mac-dev:/x" {
		t.Fatalf("remote ref rows = %+v", rows)
	}

	// The same request-unlock from local and remote is two rows.
	for _, c := range []audit.Caller{localCaller(), {UID: os.Getuid()}} {
		resp, _ := f.b.Handle(ctx, c, unlockReq("arm", "deploy"), nil)
		if !resp.OK {
			t.Fatalf("request-unlock from %+v: %+v", c, resp)
		}
	}
	unlocks := f.unlockRows()
	if len(unlocks) != 2 {
		t.Fatalf("unlock rows = %+v", unlocks)
	}
	origins := map[string]string{}
	for _, r := range unlocks {
		origins[r.Origin] = r.DenyKey
	}
	if origins[""] != "unlock arm" || origins["mac-dev"] != "remote:mac-dev:unlock arm" {
		t.Errorf("origin -> DenyKey = %v", origins)
	}

	// Denying the remote's row leaves the local request open.
	until := time.Now().Add(time.Hour)
	if err := f.b.store.Deny("", "remote:mac-dev:unlock arm", until); err != nil {
		t.Fatal(err)
	}
	resp, _ := f.b.Handle(ctx, localCaller(), unlockReq("arm", "deploy"), nil)
	if !resp.OK {
		t.Errorf("local request-unlock refused after a remote deny: %+v", resp)
	}
	resp, _ = f.b.Handle(ctx, audit.Caller{UID: os.Getuid()}, unlockReq("arm", "deploy"), nil)
	wantWord(t, resp, "denied")
}

func TestRemoteGitSignRowsSeparate(t *testing.T) {
	f := remoteFixture(t)
	pub := f.addGitSign()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	local := make(chan rpc.Resp, 1)
	go func() {
		resp, _ := f.b.Handle(ctx, localCaller(), gitSignReq("tags", pub, "git", exampleTag), nil)
		local <- resp
	}()
	remote := f.gitSignAsync(gitSignReq("tags", pub, "git", exampleTag))
	f.waitingIDs(2)
	origins := map[string]bool{}
	for _, r := range f.gitSignRows() {
		origins[r.Origin] = true
		want := "git-sign tags"
		if r.Origin != "" {
			want = "remote:" + r.Origin + ":git-sign tags"
		}
		if r.DenyKey != want {
			t.Errorf("origin %q DenyKey = %q, want %q", r.Origin, r.DenyKey, want)
		}
	}
	if len(f.gitSignRows()) != 2 || !origins[""] || !origins["mac-dev"] {
		t.Fatalf("git-sign rows = %+v", f.gitSignRows())
	}
	cancel()
	<-local
	_ = remote
}

func TestRemoteVaultPassRefused(t *testing.T) {
	f := remoteFixture(t)
	mf, _ := os.Open(f.manifest)
	defer mf.Close()
	resp, _ := f.b.Handle(context.Background(), audit.Caller{UID: os.Getuid()}, rpc.Req{Op: "vault-pass", ProjectLabel: "/x", Reason: "example reason"}, mf)
	if resp.Word != "unsupported" || resp.Detail != "not available to remote callers" {
		t.Fatalf("resp = %+v", resp)
	}
	if n := len(f.b.store.Pending()); n != 0 {
		t.Errorf("%d rows queued", n)
	}
}

func TestRemoteNotifyNamesOrigin(t *testing.T) {
	f := remoteFixture(t)
	messages := make(chan string, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.Method != http.MethodPost || r.Form.Get("token") == "" {
			http.NotFound(w, r)
			return
		}
		messages <- r.Form.Get("message")
		_, _ = w.Write([]byte(`{"status":1}`))
	}))
	defer srv.Close()
	f.b.mu.Lock()
	f.b.cfg.PushoverUser = "example"
	f.b.pusher = f.b.newPusher(f.b.cfg)
	f.b.pusher.Endpoint = srv.URL
	err := f.b.seal.PutAlways("pushover", []byte("example-token"))
	f.b.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	f.handleRead(testRef, "")
	select {
	case m := <-messages:
		if !strings.HasPrefix(m, "from Mac (Xcode): ") {
			t.Errorf("message = %q", m)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no notification")
	}
}
