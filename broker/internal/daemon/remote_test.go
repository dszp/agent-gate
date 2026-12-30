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
	"github.com/dszp/agent-gate/broker/internal/grants"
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
	mapRemote(t, f)
	return f
}

// mapRemote maps the test process's own UID to remote "mac-dev" in f.
func mapRemote(t *testing.T, f *fixture) {
	t.Helper()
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
	f.b.setWriteAudit(func(e audit.Event) error { got = append(got, e); return nil })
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
	if res.Detail != "caller account unknown" {
		t.Errorf("detail = %q, want caller account unknown", res.Detail)
	}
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
	remote := f.dialGitSign(gitSignReq("tags", pub, "git", exampleTag))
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
	remote.Close()
	f.waitingIDs(0)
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

// remoteCall runs req as the remote machine (the fixture maps the test UID
// to mac-dev). A nil manifest makes a read a no-project read.
func (f *fixture) remoteCall(req rpc.Req, mf *os.File) rpc.Resp {
	f.t.Helper()
	resp, commit := f.b.Handle(context.Background(), audit.Caller{UID: os.Getuid()}, req, mf)
	if commit != nil {
		commit(resp.OK)
	}
	return resp
}

// localCall runs req as a caller on this host: daemonUID is stubbed to the
// test UID + 1, which is exempt from the unmapped-remote check.
func (f *fixture) localCall(req rpc.Req, mf *os.File) rpc.Resp {
	f.t.Helper()
	resp, commit := f.b.Handle(context.Background(), audit.Caller{UID: os.Getuid() + 1}, req, mf)
	if commit != nil {
		commit(resp.OK)
	}
	return resp
}

func remoteOpenSel(sets ...string) map[string]any {
	return map[string]any{"remote_open": map[string]any{"mac-dev": map[string]any{"duration": "2h", "sets": sets}}}
}

var openWrite = rpc.Req{Op: "item.edit", Args: []string{testItem, "--vault", testVault, "--set", "project", "--reveal"}}

// Review focus 4: a window for this host does not let a remote machine
// write; the remote's own window does, and opening it leaves this host's
// window as it was.
func TestRemoteOpenWrites(t *testing.T) {
	f := remoteFixture(t)
	putFile(t, f.b.cfg.OpBin, `#!/bin/sh
case "$1:$OP_SERVICE_ACCOUNT_TOKEN" in
vault:project-token) printf '[{"id":"`+testVault+`","name":"Example project"}]';;
vault:sensitive-token) printf '[{"id":"`+testSensitive+`","name":"Example sensitive"}]';;
*) printf example-output;;
esac
`, 0700)
	f.approve(f.key(), map[string]any{"open": map[string]any{"duration": "1h", "sets": []string{"project"}}}, nil)
	f.b.mu.Lock()
	local := f.b.grants.Snapshot().Open
	f.b.mu.Unlock()
	if r := f.remoteCall(openWrite, nil); r.OK || r.Word != "locked" {
		t.Fatalf("remote write under this host's window: %+v", r)
	}
	if r := f.localCall(openWrite, nil); !r.OK || string(r.Out) != "example-output" {
		t.Fatalf("local write under its window: %+v", r)
	}
	f.approve(f.key(), remoteOpenSel("project"), nil)
	if r := f.remoteCall(openWrite, nil); !r.OK || string(r.Out) != "example-output" {
		t.Fatalf("remote write under its window: %+v", r)
	}
	f.b.mu.Lock()
	st := f.b.grants.Snapshot()
	f.b.mu.Unlock()
	if !st.Open.Equal(local) || st.RemoteOpen["mac-dev"].Until.IsZero() {
		t.Fatalf("local window changed or remote window missing: %+v", st)
	}
	assertAudit(t, f, func(e audit.Event) bool {
		return e.Type == "unlock" && e.Tier == "open" && e.Duration == 2*time.Hour && e.Detail == "origin mac-dev sets project"
	})
}

// The reverse: a remote machine's window serves neither this host's writes
// nor its no-project reads.
func TestRemoteOpenDoesNotServeLocal(t *testing.T) {
	f := remoteFixture(t)
	f.approve(f.key(), remoteOpenSel("project"), nil)
	if r := f.localCall(openWrite, nil); r.OK || r.Word != "locked" {
		t.Fatalf("local write under a remote window: %+v", r)
	}
	if r := f.localCall(rpc.Req{Op: "read", Args: []string{testRef}}, nil); r.OK || r.Word != "locked" {
		t.Fatalf("local no-project read under a remote window: %+v", r)
	}
	if r := f.remoteCall(rpc.Req{Op: "read", Args: []string{testRef}}, nil); !r.OK || string(r.Out) != "example-value" {
		t.Fatalf("remote no-project read under its window: %+v", r)
	}
}

// A no-project read, and a ref the manifest does not list, are refused to a
// remote machine while only this host's window is open.
func TestRemoteNoProjectReadNeedsOwnWindow(t *testing.T) {
	f := remoteFixture(t)
	f.approve(f.key(), map[string]any{"open": map[string]any{"duration": "1h", "sets": []string{"project"}}}, nil)
	if r := f.localCall(rpc.Req{Op: "read", Args: []string{testRef}}, nil); !r.OK {
		t.Fatalf("local no-project read under its window: %+v", r)
	}
	if r := f.remoteCall(rpc.Req{Op: "read", Args: []string{testRef}}, nil); r.OK || r.Word != "locked" {
		t.Fatalf("remote no-project read under this host's window: %+v", r)
	}
	other := "op://" + testVault + "/dddddddddddddddddddddddddd/password"
	mf, err := os.Open(f.manifest)
	if err != nil {
		t.Fatal(err)
	}
	defer mf.Close()
	r := f.remoteCall(rpc.Req{Op: "read", Args: []string{other}, ProjectLabel: "/Users/x/proj", Reason: "example reason"}, mf)
	if r.OK || r.Word != "not_approved" || len(f.b.store.Pending()) != 0 {
		t.Fatalf("remote ref outside the manifest under this host's window: %+v", r)
	}
	if r := f.remoteCall(rpc.Req{Op: "whoami"}, nil); r.OK {
		t.Fatalf("remote whoami under this host's window: %+v", r)
	}
}

func TestRemoteStatusShowsOwnWindow(t *testing.T) {
	f := remoteFixture(t)
	f.approve(f.key(), map[string]any{"open": map[string]any{"duration": "1h", "sets": []string{"project"}}}, nil)
	if r := f.remoteCall(rpc.Req{Op: "status"}, nil); !r.OK || !r.Status.Open.IsZero() || len(r.Status.OpenSets) != 0 || r.Status.RemoteOpen != nil {
		t.Fatalf("remote status under this host's window: %+v", r.Status)
	}
	f.approve(f.key(), remoteOpenSel("shared", "project"), nil)
	r := f.remoteCall(rpc.Req{Op: "status"}, nil)
	if !r.OK || time.Until(r.Status.Open) < time.Hour+50*time.Minute || strings.Join(r.Status.OpenSets, ",") != "project,shared" || r.Status.RemoteOpen != nil {
		t.Fatalf("remote status: %+v", r.Status)
	}
	l := f.localCall(rpc.Req{Op: "status"}, nil)
	if !l.OK || time.Until(l.Status.Open) > time.Hour || strings.Join(l.Status.OpenSets, ",") != "project" || l.Status.RemoteOpen != nil {
		t.Fatalf("local status: %+v", l.Status)
	}
}

func TestRemoteOpenUnknownName(t *testing.T) {
	f := remoteFixture(t)
	w := f.page("/api/begin", map[string]any{"remote_open": map[string]any{"ghost": map[string]any{"duration": "1h", "sets": []string{"project"}}}})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("unknown remote accepted: %d %s", w.Code, w.Body.String())
	}
	// The daemon checks the names again under its own lock, in case the
	// config changed between the page's check and the apply.
	f.b.mu.Lock()
	defer f.b.mu.Unlock()
	if err := f.b.checkRemoteOpen(&grants.Unlock{RemoteOpen: map[string]grants.OpenSel{"ghost": {Duration: time.Hour, Sets: []string{"project"}}}}); err == nil {
		t.Fatal("daemon accepted an unknown remote")
	}
	if err := f.b.checkRemoteOpen(&grants.Unlock{RemoteOpen: map[string]grants.OpenSel{"mac-dev": {Duration: time.Hour, Sets: []string{"project"}}}}); err != nil {
		t.Fatal(err)
	}
}

// The page's summary names the machine by its label.
func TestRemoteOpenSummary(t *testing.T) {
	f := remoteFixture(t)
	w := f.page("/api/begin", remoteOpenSel("shared", "project"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Open access for Mac (Xcode) (project and shared) for 2h") {
		t.Fatalf("summary: %d %s", w.Code, w.Body.String())
	}
}

// Ending one origin's window cancels only the work running under it.
func TestCancelOpenPerOrigin(t *testing.T) {
	f := remoteFixture(t)
	f.approve(f.key(), map[string]any{"open": map[string]any{"duration": "1h", "sets": []string{"project"}}}, nil)
	f.approve(f.key(), remoteOpenSel("project"), nil)
	f.b.mu.Lock()
	defer f.b.mu.Unlock()
	cancelled := map[string]bool{}
	if f.b.openWork == nil {
		f.b.openWork = map[*openInvocation]struct{}{}
	}
	for _, origin := range []string{"", "mac-dev"} {
		target := grants.OpenTier(origin)
		f.b.openWork[&openInvocation{target: target, lease: f.b.grants.Lease(target), cfg: f.b.cfg, cancel: func() { cancelled[origin] = true }}] = struct{}{}
	}
	if err := f.b.lock(grants.Tier("open"), nil); err != nil {
		t.Fatal(err)
	}
	if !cancelled[""] || cancelled["mac-dev"] {
		t.Fatalf("locking this host's window cancelled %v", cancelled)
	}
	if err := f.b.lock(grants.OpenTier("mac-dev"), nil); err != nil {
		t.Fatal(err)
	}
	if !cancelled["mac-dev"] {
		t.Fatal("locking the remote window left its work running")
	}
}

// A remote caller's "opgate lock open" ends its own window, not this host's.
func TestRemoteLockOpenIsOwnWindow(t *testing.T) {
	f := remoteFixture(t)
	f.approve(f.key(), map[string]any{"open": map[string]any{"duration": "1h", "sets": []string{"project"}}}, nil)
	f.approve(f.key(), remoteOpenSel("project"), nil)
	if r := f.remoteCall(rpc.Req{Op: "lock", Args: []string{"open"}}, nil); !r.OK {
		t.Fatal(r)
	}
	f.b.mu.Lock()
	defer f.b.mu.Unlock()
	if f.b.grants.OpenFor("mac-dev", "project") || !f.b.grants.OpenFor("", "project") {
		t.Fatal("remote lock open ended the wrong window")
	}
}

// A remote window alone keeps the seal open, as this host's does.
func TestRemoteOpenKeepsSealOpen(t *testing.T) {
	f := remoteFixture(t)
	f.approve(f.key(), remoteOpenSel("project"), nil)
	f.b.mu.Lock()
	defer f.b.mu.Unlock()
	f.b.lockIdle()
	if !f.b.seal.Unlocked() {
		t.Fatal("seal locked under an open remote window")
	}
}

// Removing a remote from the config ends its window, so a later entry with
// the same name does not inherit it.
func TestReloadDropsRemovedRemoteWindow(t *testing.T) {
	f := remoteFixture(t)
	f.approve(f.key(), remoteOpenSel("project"), nil)
	cfg, err := os.ReadFile(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	putFile(t, f.cfg, strings.Split(string(cfg), "\n[remote.mac-dev]")[0], 0600)
	if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	f.b.mu.Lock()
	defer f.b.mu.Unlock()
	if f.b.grants.OpenFor("mac-dev", "project") {
		t.Fatal("removed remote kept its open window")
	}
}

// Open access for a remote machine is refused while the sensitive vaults
// are unclassified, as this host's is.
func TestUnknownSensitiveInventoryRefusesRemoteOpen(t *testing.T) {
	f := remoteFixture(t)
	f.reclassifyOp()
	f.b.mu.Lock()
	f.b.names, f.b.writeRoutes = store.NameCache{}, nil
	f.b.mu.Unlock()
	w := f.page("/api/begin", remoteOpenSel("project"))
	if w = f.finish(f.key(), w, nil); w.Code == http.StatusOK || !strings.Contains(w.Body.String(), "cannot classify the sensitive vaults") {
		t.Fatalf("remote open with unknown sensitive inventory: %d %s", w.Code, w.Body.String())
	}
	f.b.mu.Lock()
	defer f.b.mu.Unlock()
	if f.b.grants.OpenFor("mac-dev", "project") {
		t.Fatal("remote window opened")
	}
}

// The page can end one remote machine's window by its lease target name.
func TestPageLocksRemoteWindow(t *testing.T) {
	f := remoteFixture(t)
	f.approve(f.key(), map[string]any{"open": map[string]any{"duration": "1h", "sets": []string{"project"}}}, nil)
	f.approve(f.key(), remoteOpenSel("project"), nil)
	if w := f.page("/api/lock", map[string]string{"kind": "tier", "what": "open:ghost"}); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown remote window: %d", w.Code)
	}
	if w := f.page("/api/lock", map[string]string{"kind": "tier", "what": "open:mac-dev"}); w.Code != http.StatusOK {
		t.Fatalf("lock remote window: %d %s", w.Code, w.Body.String())
	}
	f.b.mu.Lock()
	defer f.b.mu.Unlock()
	if f.b.grants.OpenFor("mac-dev", "project") || !f.b.grants.OpenFor("", "project") {
		t.Fatal("page lock ended the wrong window")
	}
}

func onceReadReq() rpc.Req {
	return rpc.Req{Op: "read", Args: []string{onceRef}, Once: true, Reason: "example reason"}
}

// A project-less --once read queues a row with no project. Denying it on
// one origin must not cool down the same read from another origin.
func TestOnceDenyIsPerOrigin(t *testing.T) {
	for _, denied := range []string{"remote", "local"} {
		t.Run(denied, func(t *testing.T) {
			f := remoteFixture(t)
			f.addSensitive()
			first, other := f.remoteCall, f.localCall
			if denied == "local" {
				first, other = f.localCall, f.remoteCall
			}
			r := first(onceReadReq(), nil)
			if r.Word != "not_approved" || r.RequestID == "" {
				t.Fatalf("first request = %+v", r)
			}
			if err := f.b.deny([]string{r.RequestID}); err != nil {
				t.Fatal(err)
			}
			r = first(onceReadReq(), nil)
			// The cooldown leaves no one-time path, so the read answers as
			// it would without --once, and queues nothing.
			if r.OK || r.RequestID != "" || len(f.b.store.Pending()) != 0 {
				t.Errorf("re-request from the denied origin = %+v, pending = %+v", r, f.b.store.Pending())
			}
			r = other(onceReadReq(), nil)
			if r.Word != "not_approved" || r.RequestID == "" {
				t.Errorf("other origin's request = %+v, want a queued row", r)
			}
		})
	}
}

// Denying a remote's git-sign row through the page's deny path cools down
// that remote only.
func TestRemoteGitSignDenyIsPerOrigin(t *testing.T) {
	f := remoteFixture(t)
	pub := f.addGitSign()
	remote := f.gitSignAsync(gitSignReq("tags", pub, "git", exampleTag))
	ids := f.waitingIDs(1)
	if err := f.b.deny(ids); err != nil {
		t.Fatal(err)
	}
	wantWord(t, <-remote, "denied")
	wantWord(t, <-f.gitSignAsync(gitSignReq("tags", pub, "git", exampleTag)), "denied")

	ctx, cancel := context.WithCancel(context.Background())
	local := make(chan rpc.Resp, 1)
	go func() {
		resp, _ := f.b.Handle(ctx, localCaller(), gitSignReq("tags", pub, "git", exampleTag), nil)
		local <- resp
	}()
	f.waitingIDs(1)
	cancel()
	if r := <-local; r.Word == "denied" {
		t.Errorf("local git-sign refused after a remote deny: %+v", r)
	}
}

// Denying a remote's unlock request through the page's deny path cools down
// that remote only.
func TestRemoteUnlockDenyIsPerOrigin(t *testing.T) {
	f := remoteFixture(t)
	f.addUnlockItems()
	r := f.remoteCall(unlockReq("arm", "deploy"), nil)
	if !r.OK || r.RequestID == "" {
		t.Fatalf("remote request-unlock = %+v", r)
	}
	if err := f.b.deny([]string{r.RequestID}); err != nil {
		t.Fatal(err)
	}
	wantWord(t, f.remoteCall(unlockReq("arm", "deploy"), nil), "denied")
	if r := f.localCall(unlockReq("arm", "deploy"), nil); !r.OK {
		t.Errorf("local request-unlock refused after a remote deny: %+v", r)
	}
}

// waitingRead starts a read that waits for approval, as caller.
func (f *fixture) waitingRead(ctx context.Context, caller audit.Caller, label string) <-chan rpc.Resp {
	f.t.Helper()
	mf, err := os.Open(f.manifest)
	if err != nil {
		f.t.Fatal(err)
	}
	out := make(chan rpc.Resp, 1)
	go func() {
		defer mf.Close()
		resp, _ := f.b.Handle(ctx, caller, rpc.Req{Op: "read", Args: []string{testRef}, ProjectLabel: label, Reason: "example reason", Wait: time.Minute}, mf)
		out <- resp
	}()
	return out
}

// waitersOn waits until the row for project has n waiting connections.
func (f *fixture) waitersOn(project string, n int) {
	f.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, p := range f.b.store.Pending() {
			if p.Project == project && p.Waiting == n {
				return
			}
		}
		time.Sleep(time.Millisecond)
	}
	f.t.Fatalf("never saw %d waiters on %q", n, project)
}

// Waiter slots are per origin: a remote holding all of its slots does not
// starve this host's waiting reads and git signatures.
func TestRemoteWaitersDoNotStarveLocal(t *testing.T) {
	f := remoteFixture(t)
	pub := f.addGitSign()
	items, err := os.ReadFile(f.items)
	if err != nil {
		t.Fatal(err)
	}
	putFile(t, f.items, string(items)+"\n[item.example]\nkind = \"op-ref\"\nref = \""+onceRef+"\"\nmode = \"per-use\"\nprojects = [\"*\"]\ndefault = \"1h\"\nmax = \"1h\"\n", 0600)
	if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var all []<-chan rpc.Resp
	defer func() {
		cancel()
		// A channel localWaiting already read from never answers again.
		for _, ch := range all {
			select {
			case <-ch:
			case <-time.After(3 * time.Second):
			}
		}
	}()
	remote := audit.Caller{UID: os.Getuid()}
	for range 3 {
		all = append(all, f.waitingRead(ctx, remote, "/x"))
	}
	f.waitersOn("remote:mac-dev:/x", 3)
	r := <-f.waitingRead(ctx, remote, "/x")
	if r.Word != "not_approved" || r.Detail != "too many waiting clients" {
		t.Fatalf("fourth remote wait = %+v, want too many waiting clients", r)
	}

	// A local project-less --once read waits for its approval.
	read := make(chan rpc.Resp, 1)
	all = append(all, read)
	go func() {
		req := onceReadReq()
		req.Wait = time.Minute
		resp, _ := f.b.Handle(ctx, localCaller(), req, nil)
		read <- resp
	}()
	f.localWaiting(read, func(p store.Pending) bool { return p.Action == "read "+onceRef })

	// So does a local git-sign.
	sign := make(chan rpc.Resp, 1)
	all = append(all, sign)
	go func() {
		resp, _ := f.b.Handle(ctx, localCaller(), gitSignReq("tags", pub, "git", exampleTag), nil)
		sign <- resp
	}()
	f.localWaiting(sign, func(p store.Pending) bool { return strings.HasPrefix(p.Action, "git-sign ") })
}

// localWaiting waits until a local row matching match has a waiter, and
// fails if resp answers first.
func (f *fixture) localWaiting(resp <-chan rpc.Resp, match func(store.Pending) bool) {
	f.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		for _, p := range f.b.store.Pending() {
			if p.Origin == "" && p.Waiting == 1 && match(p) {
				return
			}
		}
		select {
		case r := <-resp:
			f.t.Fatalf("local request returned instead of waiting: %+v", r)
		default:
		}
		if time.Now().After(deadline) {
			f.t.Fatalf("local request never waited; pending = %+v", f.b.store.Pending())
		}
		time.Sleep(time.Millisecond)
	}
}
