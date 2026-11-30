package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/approve"
	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/grants"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/sshagent"
	"github.com/dszp/agent-gate/broker/internal/store"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func (f *fixture) handleRead(ref, account string) (rpc.Resp, func(bool)) {
	f.t.Helper()
	file, err := os.Open(f.manifest)
	if err != nil {
		f.t.Fatal(err)
	}
	defer file.Close()
	return f.b.Handle(context.Background(), audit.Caller{UID: os.Getuid()}, rpc.Req{
		Op: "read", Args: []string{ref}, ProjectLabel: "example", Account: account, Reason: "example reason",
	}, file)
}

func TestNamedApprovalsBindAccountAndCanonicalIDs(t *testing.T) {
	f := newFixture(t)
	otherVault := "dddddddddddddddddddddddddd"
	otherItem := "eeeeeeeeeeeeeeeeeeeeeeeeee"
	named := "op://Example vault/Example item/Password"
	alias := "op://" + testVault + "/Example item/Password"
	putFile(t, f.manifest, fmt.Sprintf(`{"secrets":[%q,%q]}`, named, alias), 0600)
	putFile(t, f.b.cfg.OpBin, `#!/bin/sh
name="Example vault"
case "$OP_SERVICE_ACCOUNT_TOKEN" in
project-token) vault=`+testVault+`; item=`+testItem+`;;
other-token) vault=`+otherVault+`; item=`+otherItem+`;;
sensitive-token) vault=`+testSensitive+`; item=`+testItem+`; name="Sensitive";;
esac
case "$1" in
vault) printf '[{"id":"%s","name":"%s"}]' "$vault" "$name";;
item) printf '{"id":"%s","title":"Example item","vault":{"id":"%s"},"fields":[{"id":"password","label":"Password","value":"example-value"}]}' "$item" "$vault";;
read) printf 'example-value';;
esac
`, 0700)
	f.b.mu.Lock()
	f.b.cfg.RequireIDRefs = false
	f.b.cfg.Accounts = append(f.b.cfg.Accounts, config.Account{Name: "other", Sets: map[string]string{"project": "other"}})
	if err := f.b.seal.Unlock(nil, ""); err != nil {
		t.Fatal(err)
	}
	if err := f.b.seal.Put("other", []byte("other-token")); err != nil {
		t.Fatal(err)
	}
	if err := f.b.discover(context.Background(), f.b.cfg, f.b.items); err != nil {
		t.Fatal(err)
	}
	f.b.mu.Unlock()
	key := f.key()
	f.approve(key, map[string]any{"arm": "1h"}, nil)
	res, _ := f.handleRead(named, "")
	wantWord(t, res, "ambiguous")
	if err := f.b.store.Approve(store.Approval{Project: "example", Ref: named}); err != nil {
		t.Fatal(err)
	}
	res, _ = f.handleRead(named, "example")
	wantWord(t, res, "not_approved")
	id := res.RequestID
	sheet := f.page("/api/begin", map[string]any{"approve": []string{id}})
	if sheet.Code != 200 || !strings.Contains(sheet.Body.String(), `"account":"example"`) || !strings.Contains(sheet.Body.String(), testRef) {
		t.Fatalf("confirmation lacks canonical account and ref: %s", sheet.Body)
	}
	f.approve(key, map[string]any{"approve": []string{id}}, nil)
	res, commit := f.handleRead(alias, "example")
	wantValue(t, res)
	commit(true)
	res, _ = f.handleRead(named, "other")
	wantWord(t, res, "not_approved")
	if res.RequestID == id || len(f.b.store.Pending()) != 1 || f.b.store.Pending()[0].Account != "other" {
		t.Fatalf("second account did not get its own approval: %#v", res)
	}
	if err := f.b.deny([]string{res.RequestID}); err != nil {
		t.Fatal(err)
	}
	res, _ = f.handleRead(named, "other")
	if res.RequestID != "" || res.Detail != "recently denied" {
		t.Fatalf("resolved cooldown missed: %#v", res)
	}
	res, commit = f.handleRead(named, "example")
	wantValue(t, res)
	commit(true)
}

func TestSensitiveWindowAndBudgetWithoutArm(t *testing.T) {
	for _, mode := range []string{"window", "budget"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			uses := ""
			if mode == "budget" {
				uses = "uses = 1"
			}
			putFile(t, f.items, fmt.Sprintf(`[item.example]
kind = "op-ref"
ref = %q
mode = %q
%s
default = "1h"
max = "1h"
projects = ["example"]
`, onceRef, mode, uses), 0600)
			if err := f.b.reloadChecked(f.cfg, f.items, f.b.checkBin); err != nil {
				t.Fatal(err)
			}
			key := f.key()
			f.approve(key, map[string]any{"items": map[string]string{"example": "1h"}}, nil)
			pending := <-f.request(onceRef, 0)
			wantWord(t, pending, "not_approved")
			f.approve(key, map[string]any{"approve": []string{pending.RequestID}}, nil)
			if f.b.grants.Armed() {
				t.Fatal("daily arm unexpectedly active")
			}
			res, settle := f.handleRead(onceRef, "")
			wantValue(t, res)
			settle(false)
			res, settle = f.handleRead(onceRef, "")
			wantValue(t, res)
			if mode == "budget" {
				second, _ := f.handleRead(onceRef, "")
				wantWord(t, second, "locked")
			}
			settle(true)
			if mode == "budget" {
				second, _ := f.handleRead(onceRef, "")
				wantWord(t, second, "locked")
			}
		})
	}
}

func TestDisplayLookupDoesNotBlockUnlock(t *testing.T) {
	f := newFixture(t)
	marker := filepath.Join(f.dir, "describe-started")
	putFile(t, f.b.cfg.OpBin, fmt.Sprintf(`#!/bin/sh
case "$1:$OP_SERVICE_ACCOUNT_TOKEN" in
vault:project-token) printf '[{"id":"%s","name":"Test"}]';;
vault:sensitive-token) printf '[{"id":"%s","name":"Sensitive"}]';;
item:*) : > %q; /usr/bin/sleep 10;;
esac
`, testVault, testSensitive, marker), 0700)
	if _, err := f.b.store.AddPending(store.Pending{Kind: store.KindRef, Account: "example", Project: "example", Ref: testRef}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	f.arm()
	if time.Since(start) >= 2*time.Second || !f.b.grants.Armed() {
		t.Fatal("owner unlock waited for display lookup")
	}
	waitForFile(t, marker)
}

func waitForFile(t *testing.T, path string) {
	t.Helper()
	for until := time.Now().Add(3 * time.Second); time.Now().Before(until); {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("subprocess did not reach %s", filepath.Base(path))
}

func TestOpenWriteCancelledOnLockOrReplacement(t *testing.T) {
	for _, replace := range []bool{false, true} {
		t.Run(fmt.Sprint(replace), func(t *testing.T) {
			f := newFixture(t)
			started := filepath.Join(f.dir, "op-started")
			putFile(t, f.b.cfg.OpBin, fmt.Sprintf(`#!/bin/sh
case "$1" in
vault) if [ "$OP_SERVICE_ACCOUNT_TOKEN" = "project-token" ]; then
    printf '[{"id":"%s","name":"Project"}]'
else
    printf '[{"id":"%s","name":"Sensitive"}]'
fi;;
item) : > %q; /usr/bin/sleep 10;;
esac
`, testVault, testSensitive, started), 0700)
			key := f.key()
			selection := map[string]any{"open": map[string]any{"duration": "1h", "sets": []string{"project"}}}
			f.approve(key, selection, nil)
			done := make(chan rpc.Resp, 1)
			go func() {
				done <- f.b.openOp(context.Background(), audit.Caller{}, rpc.Req{Op: "item.edit", Args: []string{testItem, "--vault", testVault, "--set", "project"}})
			}()
			waitForFile(t, started)
			if replace {
				f.approve(key, selection, nil)
			} else {
				res, _ := f.b.Handle(context.Background(), audit.Caller{}, rpc.Req{Op: "lock", Args: []string{"open"}}, nil)
				if !res.OK {
					t.Fatalf("lock failed: %#v", res)
				}
			}
			select {
			case res := <-done:
				if res.Word != "unavailable" || !strings.Contains(res.Detail, "write outcome uncertain") {
					t.Fatalf("interrupted command: %#v", res)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("command outlived its grant")
			}
			assertAudit(t, f, func(e audit.Event) bool {
				return e.Type == "write-outcome" && e.Result == "uncertain" && e.Account == "example" && e.Ref == testVault && e.Item == testItem
			})
		})
	}
}

func TestBackendMissAndOutageHaveDistinctWords(t *testing.T) {
	f := newFixture(t)
	f.arm()
	for _, tc := range []struct{ message, word string }{
		{"item does not have a field password", "not_found"},
		{"server unavailable", "unavailable"},
	} {
		putFile(t, f.b.cfg.OpBin, fmt.Sprintf("#!/bin/sh\nprintf '%%s %%s\nignored\n' %q \"$OP_SERVICE_ACCOUNT_TOKEN\" >&2\nexit 1\n", tc.message), 0700)
		f.b.mu.Lock()
		clear(f.b.missing) // the miss above is cached; this case needs a fresh lookup
		f.b.mu.Unlock()
		res := <-f.request(testRef, 0)
		wantWord(t, res, tc.word)
		if res.Detail != "could not verify the 1Password reference" {
			t.Fatalf("unexpected resolution detail: %q", res.Detail)
		}
	}
}

func TestEnrollmentBindsTargetAtExecution(t *testing.T) {
	f := newFixture(t)
	key := f.key()
	r := f.adminRPC(0, AdminRequest{Op: "request", Payload: approve.Payload{Action: "admin", Admin: "enroll-token example project"}})
	parts := strings.Fields(r.Out)
	if r.Code != 0 || len(parts) != 2 {
		t.Fatalf("request: %#v", r)
	}
	f.approve(key, map[string]any{"approve": []string{parts[0]}}, nil)
	req := AdminRequest{Op: "enroll-token", Args: []string{"example", "sensitive"}, Input: []byte("sensitive-token"), RequestID: parts[0], Token: parts[1]}
	if r = f.adminRPC(0, req); r.Code != 78 {
		t.Fatalf("mismatched target: %#v", r)
	}
	req.Args[1], req.Input = "project", []byte("project-token")
	if r = f.adminRPC(0, req); r.Code != 0 {
		t.Fatalf("approved enrollment: %#v", r)
	}
	if r = f.adminRPC(0, req); r.Code != 75 {
		t.Fatalf("replayed enrollment: %#v", r)
	}
}

func TestLiveConfigValidationAndReloadDigest(t *testing.T) {
	f := newFixture(t)
	bad := []byte(fmt.Sprintf(`[item.example]
kind = "op-ref"
ref = %q
default = "1h"
max = "1h"
`, testRef))
	if r := f.adminRPC(0, AdminRequest{Op: "validate-config", Args: []string{"items"}, Input: bad}); r.Code != 78 {
		t.Fatalf("live validation accepted a nonsensitive vault: %#v", r)
	}
	putFile(t, f.items, string(bad), 0600)
	hash := fmt.Sprintf("%x", sha256.Sum256(bad))
	if r := f.adminRPC(0, AdminRequest{Op: "reload", Args: []string{"items", hash}}); r.Code != 78 {
		t.Fatalf("reload accepted invalid candidate: %#v", r)
	}
	good := []byte("# valid candidate\n")
	putFile(t, f.items, string(good), 0600)
	if r := f.adminRPC(0, AdminRequest{Op: "reload", Args: []string{"items", hash}}); r.Code != 78 {
		t.Fatalf("reload confirmed a different digest: %#v", r)
	}
	hash = fmt.Sprintf("%x", sha256.Sum256(good))
	if r := f.adminRPC(0, AdminRequest{Op: "reload", Args: []string{"items", hash}}); r.Code != 0 || strings.TrimSpace(r.Out) != hash {
		t.Fatalf("reload did not confirm applied digest: %#v", r)
	}
}

func TestPRFOnlyRotationAndLatestEvidence(t *testing.T) {
	f := newFixture(t)
	a, b := f.key(), f.key()
	first, second := bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x32}, 32)
	selection := map[string]any{"arm": "1h"}
	f.approve(a, selection, first)
	f.b.mu.Lock()
	if err := f.b.unlockVerified(a.pk, first, "macos"); err != nil {
		t.Fatal(err)
	}
	if err := f.b.seal.RequirePRF(f.b.store.PRFEvidence()); err != nil {
		t.Fatal(err)
	}
	remove := approve.Payload{Action: "admin", Admin: "remove-passkey " + a.pk.ID}
	f.b.mu.Unlock()
	if err := f.b.apply(time.Now(), remove, b.pk, nil, "ios"); err == nil {
		t.Fatal("removed the only wrapped passkey")
	}
	f.approve(b, selection, second)
	if err := f.b.apply(time.Now(), approve.Payload{Action: "unlock", Unlock: &grants.Unlock{Arm: time.Hour}}, b.pk, nil, "ios"); err == nil {
		t.Fatal("PRF-only unlock accepted missing PRF")
	}
	for _, pk := range f.b.store.Passkeys() {
		if pk.ID == b.pk.ID && pk.PRF["ios"] {
			t.Fatal("latest missing PRF left an old success")
		}
	}
	f.approve(b, map[string]any{"removePasskey": a.pk.ID}, nil)
	assertAudit(t, f, func(e audit.Event) bool { return e.Type == "prf-wrap-add" && e.Passkey == b.pk.ID })
	f.stop()
	f.start()
	f.approve(b, selection, second)
	if !f.b.grants.Armed() || len(f.b.store.Passkeys()) != 1 {
		t.Fatal("replacement could not unlock after restart")
	}
}

func TestPasskeyRemovalWriteFailurePreservesWrap(t *testing.T) {
	f := newFixture(t)
	a, b := f.key(), f.key()
	prf := bytes.Repeat([]byte{0x31}, 32)
	f.approve(b, map[string]any{"arm": "1h"}, prf)
	path := filepath.Join(f.b.stateDir, "state", "passkeys.json")
	if err := os.Rename(path, path+".backup"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	err := f.b.apply(time.Now(), approve.Payload{Action: "admin", Admin: "remove-passkey " + b.pk.ID}, a.pk, nil, "ios")
	if err == nil || !f.b.hasPasskey(b.pk.ID) || f.b.seal.PRFWrapFingerprint(b.pk.ID) == "" {
		t.Fatalf("revocation failure lost the credential or wrap: %v", err)
	}
}

func TestVaultSSHFirstUseIndependentOfDailyArm(t *testing.T) {
	f := newFixture(t)
	private, pub := sshagent.Generate()
	pemBlock, err := ssh.MarshalPrivateKey(private, "test")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.dir, "key.pem")
	putFile(t, f.items, fmt.Sprintf(`[item.example]
kind = "ssh-group"
storage = "vault"
ref = %q
public_key = %q
mode = "per-use"
default = "1h"
max = "1h"
`, onceRef, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))), 0600)
	keyRead := filepath.Join(f.dir, "key-read")
	putFile(t, f.b.cfg.OpBin, fmt.Sprintf(`#!/bin/sh
case "$1:$OP_SERVICE_ACCOUNT_TOKEN" in
vault:project-token) printf '[{"id":"%s","name":"Test"}]';;
vault:sensitive-token) printf '[{"id":"%s","name":"Sensitive"}]';;
read:sensitive-token) : > %q; /usr/bin/cat %q;;
esac
`, testVault, testSensitive, keyRead, path), 0700)
	f.b.runDir = f.dir
	if err := f.b.reloadChecked(f.cfg, f.items, f.b.checkBin); err != nil {
		t.Fatal(err)
	}
	defer f.b.closeSSH()
	key := f.key()
	f.approve(key, map[string]any{"arm": "1h"}, nil)
	if _, err := os.Stat(keyRead); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("daily arm fetched the unavailable vault-backed key")
	}
	putFile(t, path, string(pem.EncodeToMemory(pemBlock)), 0600)
	res, _ := f.b.Handle(context.Background(), audit.Caller{}, rpc.Req{Op: "lock"}, nil)
	if !res.OK {
		t.Fatalf("lock: %#v", res)
	}
	c, err := net.Dial("unix", filepath.Join(f.dir, "ssh-example.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	ac := agent.NewClient(c)
	keys, err := ac.List()
	if err != nil || len(keys) != 1 {
		t.Fatalf("first-use public key missing: %v, %v", keys, err)
	}
	data := ssh.Marshal(struct {
		Session               string
		Msg                   byte
		User, Service, Method string
		HasSig                bool
		Algorithm             string
		Key                   []byte
	}{"session", 50, "example", "ssh-connection", "publickey", true, pub.Type(), pub.Marshal()})
	result := make(chan error, 1)
	go func() {
		sig, err := ac.Sign(pub, data)
		if err == nil {
			err = pub.Verify(data, sig)
		}
		result <- err
	}()
	id := f.waiting(1)
	f.approve(key, map[string]any{"approve": []string{id}}, nil)
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	waitForFile(t, keyRead)

	t.Run("relock while retrieving key", func(t *testing.T) {
		started := filepath.Join(f.dir, "blocked-key-read")
		release := filepath.Join(f.dir, "release-key-read")
		putFile(t, f.b.cfg.OpBin, fmt.Sprintf(`#!/bin/sh
case "$1:$OP_SERVICE_ACCOUNT_TOKEN" in
vault:project-token) printf '[{"id":"%s","name":"Test"}]';;
vault:sensitive-token) printf '[{"id":"%s","name":"Sensitive"}]';;
read:sensitive-token)
    : > %q
    while [ ! -e %q ]; do /usr/bin/sleep .02; done
    /usr/bin/cat %q;;
esac
`, testVault, testSensitive, started, release, path), 0700)
		c.SetDeadline(time.Now().Add(5 * time.Second))
		go func() { _, err := ac.Sign(pub, data); result <- err }()
		id := f.waiting(1)
		f.approve(key, map[string]any{"approve": []string{id}}, nil)
		waitForFile(t, started)
		res, _ := f.b.Handle(context.Background(), audit.Caller{}, rpc.Req{Op: "lock", Args: []string{"example"}}, nil)
		if !res.OK {
			t.Fatalf("lock: %#v", res)
		}
		putFile(t, release, "", 0600)
		if err := <-result; err == nil {
			t.Fatal("signing completed after the group was locked")
		}
	})
}

func assertAudit(t *testing.T, f *fixture, match func(audit.Event) bool) {
	t.Helper()
	events, err := f.b.audit.Tail(100)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		if match(event) {
			return
		}
	}
	t.Fatalf("expected audit record missing: %+v", events)
}

func TestStartupSweepsRevokedPRFWrappedCredential(t *testing.T) {
	f := newFixture(t)
	a, b := f.key(), f.key()
	first, second := bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x32}, 32)
	f.approve(a, map[string]any{"arm": "1h"}, first)
	f.approve(b, map[string]any{"arm": "1h"}, second)
	if err := f.b.store.RemovePasskey(a.pk.ID); err != nil {
		t.Fatal(err)
	}
	if f.b.seal.PRFWrapFingerprint(a.pk.ID) == "" {
		t.Fatal("expected orphaned wrap")
	}
	f.stop()
	f.start()
	if f.b.seal.PRFWrapFingerprint(a.pk.ID) != "" || f.b.seal.PRFWrapFingerprint(b.pk.ID) == "" {
		t.Fatal("startup did not keep exactly the registered credential's wrap")
	}
}

func TestBootstrapPageUsesTextEnrollmentCode(t *testing.T) {
	f := newFixture(t)
	r := httptest.NewRequest(http.MethodGet, "https://"+testHost+"/", nil)
	r.RemoteAddr = "100.64.0.9:41000"
	w := httptest.NewRecorder()
	f.b.page.ServeHTTP(w, r)
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, "opgate-admin enroll-code") || !strings.Contains(body, `id="enroll-code" inputmode="text"`) {
		t.Fatalf("bootstrap page has the wrong command or keyboard (HTTP %d)", w.Code)
	}
}
