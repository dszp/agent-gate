package daemon

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/approve"
	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/grants"
	"github.com/dszp/agent-gate/broker/internal/peer"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/store"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const (
	testHost      = "opgate.example.ts.net"
	testVault     = "aaaaaaaaaaaaaaaaaaaaaaaaaa"
	testSensitive = "cccccccccccccccccccccccccc"
	testItem      = "bbbbbbbbbbbbbbbbbbbbbbbbbb"
	testRef       = "op://" + testVault + "/" + testItem + "/password"
	onceRef       = "op://" + testSensitive + "/" + testItem + "/password"
)

type fixture struct {
	t                               *testing.T
	b                               *broker
	cfg, items, dir, sock, manifest string
	stop                            func()
}

func putFile(t *testing.T, path, contents string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(contents), mode); err != nil {
		t.Fatal(err)
	}
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, dir: t.TempDir()}
	f.cfg = filepath.Join(f.dir, "config.toml")
	f.items = filepath.Join(f.dir, "items.toml")
	f.sock = filepath.Join(f.dir, "rpc.sock")
	f.manifest = filepath.Join(f.dir, "vault.json")
	op := filepath.Join(f.dir, "fake-op")
	putFile(t, op, `#!/bin/sh
case "$1:$OP_SERVICE_ACCOUNT_TOKEN" in
vault:project-token) printf '[{"id":"`+testVault+`","name":"Example project"}]';;
vault:sensitive-token) printf '[{"id":"`+testSensitive+`","name":"Example sensitive"}]';;
item:shared-token) printf "updated";;
item:*) if [ "$2" != "get" ]; then exit 1; fi
        printf '{"id":"%s","vault":{"id":"%s"},"title":"Example item","fields":[{"id":"password","label":"Password","value":"example-value"}]}' "$3" "${4#--vault=}";;
read:*) printf 'example-value';;
*) exit 1;;
esac
`, 0700)
	putFile(t, f.cfg, `op_bin = "`+op+`"
allowed_nodes = ["example-node"]
[[origin]]
origin = "https://`+testHost+`"
rp_id = "`+testHost+`"
[[account]]
name = "example"
[account.sets]
project = "project"
sensitive = "sensitive"
`, 0600)
	putFile(t, f.items, "", 0600)
	putFile(t, f.manifest, `{"secrets":["`+testRef+`","`+onceRef+`"]}`, 0600)
	f.start()
	f.b.mu.Lock()
	if err := f.b.seal.Unlock(nil, ""); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"project", "sensitive"} {
		if err := f.b.seal.Put(s, []byte(s+"-token")); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.b.discover(context.Background(), f.b.cfg, f.b.items); err != nil {
		t.Fatal(err)
	}
	f.b.seal.Lock()
	f.b.mu.Unlock()
	return f
}

func (f *fixture) start() {
	f.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	b, err := newBroker(ctx, f.cfg, f.items, filepath.Join(f.dir, "state"), filepath.Join(f.dir, "audit"), func(string) error { return nil })
	if err != nil {
		f.t.Fatal(err)
	}
	f.b = b
	b.whoIs = verifiedWhoIs(func(addr string) (string, error) {
		if addr == "100.64.0.9:41000" {
			return "example-node", nil
		}
		return "", errors.New("unknown node")
	})
	b.page, err = b.makePage(b.cfg, b.items)
	if err != nil {
		f.t.Fatal(err)
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: f.sock, Net: "unix"})
	if err != nil {
		f.t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = rpc.Serve(ctx, l, b, rpc.Limits{}) }()
	workerDone := make(chan struct{})
	go func() { defer close(workerDone); b.cfWorker() }()
	ghWorkerDone := make(chan struct{})
	go func() { defer close(ghWorkerDone); b.ghWorker() }()
	var stopped bool
	f.stop = func() {
		if !stopped {
			stopped = true
			cancel()
			<-done
			<-workerDone
			<-ghWorkerDone
			<-b.displayDone
			b.bg.Wait()
			if err := b.audit.Close(); err != nil {
				f.t.Error(err)
			}
		}
	}
	f.t.Cleanup(f.stop)
}

func (f *fixture) request(ref string, wait time.Duration) <-chan rpc.Resp {
	f.t.Helper()
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: f.sock, Net: "unix"})
	if err != nil {
		f.t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(8 * time.Second))
	mf, err := os.Open(f.manifest)
	if err != nil {
		f.t.Fatal(err)
	}
	defer mf.Close()
	if err = peer.SendFD(c, mf); err != nil {
		f.t.Fatal(err)
	}
	if err = json.NewEncoder(c).Encode(rpc.Req{Op: "read", Args: []string{ref}, ProjectLabel: "/example", Reason: "example reason", Wait: wait}); err != nil {
		f.t.Fatal(err)
	}
	out := make(chan rpc.Resp, 1)
	go func() {
		defer c.Close()
		var resp rpc.Resp
		if err := json.NewDecoder(c).Decode(&resp); err != nil {
			resp.Word = err.Error()
		}
		out <- resp
	}()
	return out
}

func (f *fixture) waiting(n int) string {
	f.t.Helper()
	until := time.Now().Add(3 * time.Second)
	for time.Now().Before(until) {
		f.b.mu.Lock()
		for id, w := range f.b.waiters {
			if len(w) == n {
				f.b.mu.Unlock()
				return id
			}
		}
		f.b.mu.Unlock()
		time.Sleep(time.Millisecond)
	}
	f.t.Fatalf("never found pending with %d waiters", n)
	return ""
}

type softwareKey struct {
	key *ecdsa.PrivateKey
	pk  store.Passkey
}

func (f *fixture) key() softwareKey {
	f.t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		f.t.Fatal(err)
	}
	pk := store.Passkey{ID: base64.RawURLEncoding.EncodeToString(randomBytes(24)), PublicKeySPKI: spki, Alg: approve.AlgES256}
	if err = f.b.store.AddPasskey(pk); err != nil {
		f.t.Fatal(err)
	}
	return softwareKey{k, pk}
}

func (f *fixture) page(path string, body any) *httptest.ResponseRecorder {
	return f.pageFrom("100.64.0.9:41000", path, body)
}

func (f *fixture) pageFrom(remote, path string, body any) *httptest.ResponseRecorder {
	data, _ := json.Marshal(body)
	r := httptest.NewRequest(http.MethodPost, "https://"+testHost+path, bytes.NewReader(data))
	r.RemoteAddr = remote
	r.Header.Set("Origin", "https://"+testHost)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("User-Agent", "iPhone")
	w := httptest.NewRecorder()
	f.b.page.ServeHTTP(w, r)
	return w
}

func (f *fixture) approve(key softwareKey, selection map[string]any, prf []byte) {
	f.t.Helper()
	w := f.page("/api/begin", selection)
	if w.Code != 200 {
		f.t.Fatalf("begin: %d %s", w.Code, w.Body.String())
	}
	w = f.finish(key, w, prf)
	if w.Code != 200 {
		f.t.Fatalf("finish: %d %s", w.Code, w.Body.String())
	}
}

func (f *fixture) finish(key softwareKey, begin *httptest.ResponseRecorder, prf []byte) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.page("/api/finish", json.RawMessage(f.finishBody(key, begin, prf...)))
}

// finishBody is the page's /api/finish body for begin, signed by key.
func (f *fixture) finishBody(key softwareKey, begin *httptest.ResponseRecorder, prf ...byte) []byte {
	f.t.Helper()
	var x struct{ Challenge string }
	if err := json.Unmarshal(begin.Body.Bytes(), &x); err != nil {
		f.t.Fatal(err)
	}
	cd, _ := json.Marshal(map[string]string{"type": "webauthn.get", "challenge": x.Challenge, "origin": "https://" + testHost})
	rp := sha256.Sum256([]byte(testHost))
	ad := append(rp[:], 5, 0, 0, 0, 0)
	h := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte(nil), ad...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, key.key, digest[:])
	if err != nil {
		f.t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	body, _ := json.Marshal(map[string]string{"id": key.pk.ID, "clientDataJSON": enc(cd), "authenticatorData": enc(ad), "signature": enc(sig), "prf": enc(prf)})
	return body
}

func (f *fixture) arm() {
	f.approve(f.key(), map[string]any{"arm": "1h"}, nil)
}

func (f *fixture) approveAndArm(id string) {
	f.t.Helper()
	f.approve(f.key(), map[string]any{"approve": []string{id}, "arm": "1h"}, nil)
}
func wantWord(t *testing.T, r rpc.Resp, word string) {
	t.Helper()
	if r.Word != word {
		t.Fatalf("response word %q, want %q (%s)", r.Word, word, r.Detail)
	}
}
func wantValue(t *testing.T, r rpc.Resp) {
	t.Helper()
	if !r.OK || string(r.Out) != "example-value" {
		t.Fatalf("response %#v", r)
	}
}

func TestEndToEndProjectFlow(t *testing.T) {
	f := newFixture(t)
	r := <-f.request(testRef, 0)
	wantWord(t, r, "not_approved")
	rows := f.b.store.Pending()
	if len(rows) != 1 || rows[0].ID != r.RequestID || rows[0].VerifiedRef ||
		rows[0].Account != "example" || rows[0].Ref != testRef {
		t.Fatalf("expected an account-qualified unverified row, got %+v", rows)
	}
	state := httptest.NewRequest(http.MethodGet, "https://"+testHost+"/api/state", nil)
	state.RemoteAddr = "100.64.0.9:41000"
	w := httptest.NewRecorder()
	f.b.page.ServeHTTP(w, state)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"unverified":true`) {
		t.Fatalf("state: %d %s", w.Code, w.Body.String())
	}
	key := f.key()
	w = f.page("/api/begin", map[string]any{"approve": []string{r.RequestID}, "arm": "1h"})
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"unverified":true`) {
		t.Fatalf("confirmation: %d %s", w.Code, w.Body.String())
	}
	if w = f.finish(key, w, nil); w.Code != 200 {
		t.Fatalf("finish: %d %s", w.Code, w.Body.String())
	}
	if len(f.b.store.Pending()) != 0 || !f.b.store.IsApprovedAccount("/example", testRef, "example") {
		t.Fatal("verified request was not approved")
	}
	wantValue(t, <-f.request(testRef, 0))
	events, err := f.b.audit.Tail(20)
	if err != nil {
		t.Fatal(err)
	}
	for _, typ := range []string{"refused", "approve", "unlock", "served"} {
		found := false
		for _, e := range events {
			found = found || e.Type == typ
		}
		if !found {
			t.Errorf("missing audit %q", typ)
		}
	}
}
func TestWaitApproved(t *testing.T) {
	f := newFixture(t)
	ch := f.request(testRef, 5*time.Second)
	id := f.waiting(1)
	time.Sleep(time.Second)
	f.approveAndArm(id)
	wantValue(t, <-ch)
}
func TestWaitDenied(t *testing.T) {
	f := newFixture(t)
	f.arm()
	ch := f.request(testRef, 5*time.Second)
	id := f.waiting(1)
	if w := f.page("/api/deny", map[string]any{"ids": []string{id}}); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	wantWord(t, <-ch, "denied")
	r := <-f.request(testRef, 0)
	wantWord(t, r, "not_approved")
	if r.RequestID != "" {
		t.Fatal("cooldown queued a request")
	}
}
func TestRestartForgetsUnlocks(t *testing.T) {
	f := newFixture(t)
	f.arm()
	r := <-f.request(testRef, 0)
	f.approveAndArm(r.RequestID)
	p, err := f.b.store.AddPending(store.Pending{Kind: "ref", Project: "other", Ref: testRef})
	if err != nil {
		t.Fatal(err)
	}
	f.stop()
	f.start()
	wantWord(t, <-f.request(testRef, 0), "locked")
	if ps := f.b.store.Pending(); len(ps) != 1 || ps[0].ID != p.ID {
		t.Fatalf("pending %#v", ps)
	}
}
func TestShutdownAnswersWaiters(t *testing.T) {
	f := newFixture(t)
	f.arm()
	ch := f.request(testRef, 5*time.Second)
	f.waiting(1)
	f.stop()
	wantWord(t, <-ch, "unavailable")
}
func TestFourthWaiterRefused(t *testing.T) {
	f := newFixture(t)
	f.arm()
	for range 3 {
		f.request(testRef, 5*time.Second)
	}
	f.waiting(3)
	wantWord(t, <-f.request(testRef, 5*time.Second), "not_approved")
}
func TestOnceRedeemOnlyOnWaitingConn(t *testing.T) {
	f := newFixture(t)
	f.arm()
	f.addSensitive()
	ch := f.request(onceRef, 5*time.Second)
	id := f.waiting(1)
	second := f.request(onceRef, 5*time.Second)
	f.waiting(2)
	f.approve(f.key(), map[string]any{"approve": []string{id}}, nil)
	wantValue(t, <-ch)
	wantWord(t, <-second, "not_approved")
	wantWord(t, <-f.request(onceRef, 0), "not_approved")
}
func (f *fixture) addSensitive() {
	f.t.Helper()
	putFile(f.t, f.items, `[item.example]
kind = "op-ref"
ref = "`+onceRef+`"
mode = "per-use"
projects = ["*"]
default = "1h"
max = "1h"
`, 0600)
	if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
		f.t.Fatal(err)
	}
}
func TestSighupRemovesItem(t *testing.T) {
	f := newFixture(t)
	f.arm()
	f.addSensitive()
	ch := f.request(onceRef, 5*time.Second)
	f.waiting(1)
	putFile(t, f.items, "", 0600)
	if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	wantWord(t, <-ch, "locked")
}
func TestRefusesNonRootOpBin(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("fixture must be owned by a non-root UID")
	}
	p := filepath.Join(t.TempDir(), "op")
	putFile(t, p, "", 0700)
	if err := validateOpBin(p); err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("validateOpBin = %v", err)
	}
}
func TestWebWhoIsFailsClosed(t *testing.T) {
	f := newFixture(t)
	for _, addr := range []string{"127.0.0.1:80", "[::1]:80", "invalid", "100.64.0.10:80"} {
		if w := f.pageFrom(addr, "/api/lock", map[string]string{"what": ""}); w.Code != 403 {
			t.Errorf("%s: %d", addr, w.Code)
		}
	}
}
func TestPRFSaltSurvivesRestart(t *testing.T) {
	f := newFixture(t)
	salt := append([]byte(nil), f.b.salt...)
	f.stop()
	f.start()
	if len(salt) != 32 || !bytes.Equal(salt, f.b.salt) {
		t.Fatal("PRF salt changed")
	}
}
func TestRemovePasskeyDropsWrap(t *testing.T) {
	f := newFixture(t)
	key, other := f.key(), f.key()
	prf := bytes.Repeat([]byte{42}, 32)
	f.approve(other, map[string]any{"arm": "1h"}, prf)
	f.approve(key, map[string]any{"removePasskey": other.pk.ID}, nil)
	if err := f.b.seal.Unlock(prf, other.pk.ID); err == nil {
		t.Fatal("removed passkey still opens wrap")
	}
}
func TestServedAuditFailure(t *testing.T) {
	f := newFixture(t)
	f.arm()
	r := <-f.request(testRef, 0)
	f.approveAndArm(r.RequestID)
	f.b.mu.Lock()
	n := 0
	f.b.setWriteAudit(func(e audit.Event) error {
		if e.Type == "served" {
			n++
			if err := f.b.audit.Write(e); err != nil {
				return err
			}
			return errors.New("rotation failed after append")
		}
		return nil
	})
	f.b.mu.Unlock()
	r = <-f.request(testRef, 0)
	wantWord(t, r, "internal")
	if len(r.Out) > 0 || n != 1 {
		t.Fatalf("secret or retry on audit error: writes=%d", n)
	}
}
func TestAdminRequiresRoot(t *testing.T) {
	f := newFixture(t)
	r := f.adminRPC(1234, AdminRequest{Op: "status"})
	if r.Code != 78 {
		t.Fatalf("admin response %#v", r)
	}
}
func TestAdminOpNeedsGrantOncePasskeyExists(t *testing.T) {
	f := newFixture(t)
	key := f.key()
	if r := f.adminRPC(0, AdminRequest{Op: "enroll-code"}); r.Code != 78 {
		t.Fatalf("without grant: %#v", r)
	}
	r := f.adminRPC(0, AdminRequest{Op: "request", Payload: approve.Payload{Action: "admin", Admin: "enroll-code"}})
	parts := strings.Fields(r.Out)
	if r.Code != 0 || len(parts) != 2 {
		t.Fatalf("request: %#v", r)
	}
	poll := AdminRequest{Op: "approval-status", Args: parts}
	if r := f.adminRPC(0, poll); r.Code != 77 {
		t.Fatalf("pending: %#v", r)
	}
	f.approve(key, map[string]any{"approve": []string{parts[0]}}, nil)
	if r := f.adminRPC(0, poll); r.Code != 0 {
		t.Fatalf("poll: %#v", r)
	}
	if r := f.adminRPC(0, AdminRequest{Op: "consume", Args: parts}); r.Code != 78 {
		t.Fatalf("standalone consumption must be refused: %#v", r)
	}
	if r := f.adminRPC(0, AdminRequest{Op: "enroll-code"}); r.Code != 78 {
		t.Fatal("accepting an approval did not require the request credential")
	}
	redeem := AdminRequest{Op: "enroll-code", RequestID: parts[0], Token: parts[1]}
	if r := f.adminRPC(0, redeem); r.Code != 0 || r.Out == "" {
		t.Fatalf("enroll: %#v", r)
	}
	if r := f.adminRPC(0, redeem); r.Code == 0 {
		t.Fatal("enrolled twice")
	}
}
func (f *fixture) adminRPC(uid int, req AdminRequest) AdminResponse {
	f.t.Helper()
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(f.dir, "admin.sock"), Net: "unix"})
	if err != nil {
		f.t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.AcceptUnix()
		if err == nil {
			f.b.adminConn(c, func(*net.UnixConn) (int, error) { return uid, nil })
		}
	}()
	return CallAdmin(l.Addr().String(), req)
}

func TestWaitExpiresAndReleasesSlot(t *testing.T) {
	f := newFixture(t)
	f.arm()
	ch := f.request(testRef, 250*time.Millisecond)
	id := f.waiting(1)
	wantWord(t, <-ch, "not_approved")
	f.b.mu.Lock()
	defer f.b.mu.Unlock()
	if len(f.b.nwait) != 0 || len(f.b.waiters) != 0 || f.b.store.Pending()[0].ID != id || f.b.store.Pending()[0].Waiting != 0 {
		t.Fatal("the expired connection did not release its wait slot")
	}
	assertAudit(t, f, func(e audit.Event) bool { return e.Type == "wait-start" && e.Detail == id })
	assertAudit(t, f, func(e audit.Event) bool { return e.Type == "wait-end" && e.Detail == id && e.Word == "not_approved" })
}

func TestOnceDoesNotTransferToAnotherWaiter(t *testing.T) {
	f := newFixture(t)
	f.arm()
	f.addSensitive()
	first := f.request(onceRef, 500*time.Millisecond)
	id := f.waiting(1)
	second := f.request(onceRef, 5*time.Second)
	f.waiting(2)
	wantWord(t, <-first, "not_approved")
	wantWord(t, <-second, "not_approved")
	third := f.request(onceRef, 5*time.Second)
	replacement := f.waiting(1)
	if replacement == id {
		t.Fatal("new connection inherited the expired action")
	}
	f.approve(f.key(), map[string]any{"approve": []string{replacement}}, nil)
	wantValue(t, <-third)
}

func TestGrantExpiryLocksSeal(t *testing.T) {
	f := newFixture(t)
	f.b.mu.Lock()
	err := f.b.seal.Unlock(nil, "")
	if err == nil {
		err = f.b.grants.Apply(grants.Unlock{Arm: 200 * time.Millisecond}, f.b.cfg.Tiers, f.b.items.Items)
	}
	f.b.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); f.b.maintenance() }()
	defer func() { f.stop(); <-done }()
	until := time.Now().Add(3 * time.Second)
	for f.b.seal.Unlocked() && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if f.b.seal.Unlocked() {
		t.Fatal("data key stayed loaded after expiry")
	}
	assertAudit(t, f, func(e audit.Event) bool { return e.Type == "grant-expire" && e.Tier == "arm" })
}

func TestAdminBindingDenialCancellationAndExpiry(t *testing.T) {
	f := newFixture(t)
	key := f.key()
	payload := approve.Payload{Action: "install", Install: &approve.Install{Commit: strings.Repeat("a", 40), SHA256: strings.Repeat("b", 64), Subject: "example subject", DiffStat: "example file | 1 +\n"}}
	request := func() []string {
		r := f.adminRPC(0, AdminRequest{Op: "request", Payload: payload})
		parts := strings.Fields(r.Out)
		if r.Code != 0 || len(parts) != 2 {
			t.Fatalf("request %#v", r)
		}
		return parts
	}
	args := request()
	begin := f.page("/api/begin", map[string]any{"approve": []string{args[0]}})
	if begin.Code != 200 || !strings.Contains(begin.Body.String(), payload.Install.Commit) || !strings.Contains(begin.Body.String(), payload.Install.SHA256) || !strings.Contains(begin.Body.String(), "example subject") || !strings.Contains(begin.Body.String(), "example file") {
		t.Fatalf("approval omits signed details: %d %s", begin.Code, begin.Body.String())
	}
	if w := f.page("/api/deny", map[string]any{"ids": []string{args[0]}}); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if r := f.adminRPC(0, AdminRequest{Op: "consume", Args: args}); r.Code != 78 {
		t.Fatalf("denial %#v", r)
	}
	args = request()
	f.approve(key, map[string]any{"approve": []string{args[0]}}, nil)
	if r := f.adminRPC(0, AdminRequest{Op: "consume", Args: []string{args[0], randomID(32)}}); r.Code != 75 {
		t.Fatalf("wrong token %#v", r)
	}
	if r := f.adminRPC(0, AdminRequest{Op: "cancel", Args: args[:1]}); r.Code != 0 {
		t.Fatalf("cancel %#v", r)
	}
	if r := f.adminRPC(0, AdminRequest{Op: "consume", Args: args}); r.Code != 75 {
		t.Fatalf("cancelled %#v", r)
	}
	args = request()
	f.approve(key, map[string]any{"approve": []string{args[0]}}, nil)
	f.b.mu.Lock()
	f.b.admin[args[0]].expires = time.Now().Add(-time.Second)
	f.b.mu.Unlock()
	if r := f.adminRPC(0, AdminRequest{Op: "consume", Args: args}); r.Code != 75 {
		t.Fatalf("expired %#v", r)
	}
}

func TestStartupAndReloadRejectNonSensitiveVault(t *testing.T) {
	f := newFixture(t)
	putFile(t, f.items, `[item.example]
kind = "op-ref"
ref = "`+testRef+`"
default = "1h"
max = "1h"
`, 0600)
	check := func(string) error { return nil }
	if err := f.b.reloadChecked(f.cfg, f.items, check); err == nil {
		t.Fatal("reload accepted a non-sensitive vault")
	}
	f.stop()
	if _, err := newBroker(context.Background(), f.cfg, f.items, filepath.Join(f.dir, "state"), filepath.Join(f.dir, "audit"), check); err == nil {
		t.Fatal("startup accepted a non-sensitive vault")
	}
}

func TestOpenWritesUseExplicitSet(t *testing.T) {
	f := newFixture(t)
	// Two tokens can see the same vault. Reads keep the first sorted route,
	// while a write explicitly selects the later route.
	f.b.mu.Lock()
	f.b.writeRoutes[testVault]["shared"] = []store.TokenRef{{Account: "example", Set: "shared"}}
	f.b.cfg.Accounts[0].Sets["shared"] = "shared"
	err := f.b.seal.Unlock(nil, "")
	if err == nil {
		err = f.b.seal.Put("shared", []byte("shared-token"))
	}
	if err == nil {
		err = f.b.grants.Apply(grants.Unlock{Open: time.Hour, OpenSets: []string{"shared"}}, f.b.cfg.Tiers, f.b.items.Items)
	}
	f.b.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	r := f.b.openOp(context.Background(), audit.Caller{}, rpc.Req{Op: "item.edit", Args: []string{"example", "--vault", testVault, "--set", "shared", "title=example"}})
	if !r.OK {
		t.Fatalf("explicit write route failed: %#v", r)
	}
	for _, args := range [][]string{
		{"example", "--vault", testVault, "title=example"},
		{"example", "--vault", testVault, "--set", "shared", "example[file]=/etc/example"},
		{"example", "--vault", testVault, "--set", "shared", "--template=/etc/example"},
	} {
		r := f.b.openOp(context.Background(), audit.Caller{}, rpc.Req{Op: "item.edit", Args: args})
		wantWord(t, r, "unsupported")
	}
}

func TestRunReceivesSighup(t *testing.T) {
	dir := t.TempDir()
	cfg, items := filepath.Join(dir, "opgate.toml"), filepath.Join(dir, "items.toml")
	putFile(t, cfg, "op_bin = \"/usr/bin/true\"\n", 0600)
	putFile(t, items, `[item.example]
kind = "ssh-group"
default = "1h"
max = "1h"
`, 0600)
	runtime := filepath.Join(dir, "run")
	admin := filepath.Join(dir, "admin.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, cfg, items, filepath.Join(dir, "state"), runtime, Local{Addr: "127.0.0.1:0", AdminPath: admin}, func(string) error { return nil }, false)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	status := func() bool {
		c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: filepath.Join(runtime, clientSocket), Net: "unix"})
		if err != nil {
			return false
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(time.Second))
		var r rpc.Resp
		return peer.SendNoFD(c) == nil && json.NewEncoder(c).Encode(rpc.Req{Op: "status"}) == nil && json.NewDecoder(c).Decode(&r) == nil && r.OK
	}
	until := time.Now().Add(4 * time.Second)
	for !status() {
		if time.Now().After(until) {
			t.Fatal("daemon did not accept client connections")
		}
		time.Sleep(10 * time.Millisecond)
	}
	group := filepath.Join(runtime, "ssh-example.sock")
	for path, mode := range map[string]os.FileMode{runtime: 0750, filepath.Join(runtime, clientSocket): 0660, group: 0660, admin: 0600} {
		st, err := os.Stat(path)
		if err != nil || st.Mode().Perm() != mode {
			t.Fatalf("wrong mode on %s: %v, %v", path, st, err)
		}
	}
	want := 78
	if os.Getuid() == 0 {
		want = 0
	}
	if r := CallAdmin(admin, AdminRequest{Op: "status"}); r.Code != want {
		t.Fatalf("production peer credential check returned %#v", r)
	}
	putFile(t, items, "", 0600)
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	until = time.Now().Add(4 * time.Second)
	for {
		if _, err := os.Stat(group); errors.Is(err, os.ErrNotExist) {
			break
		}
		if time.Now().After(until) {
			t.Fatal("SIGHUP did not remove the group socket")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestPushoverLinkUsesConfiguredOriginAndOpaqueID(t *testing.T) {
	f := newFixture(t)
	messages := make(chan [2]string, 1)
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		// Other local clients probe new loopback listeners; only the
		// notifier's POST carries the token.
		if r.Method != http.MethodPost || r.Form.Get("token") == "" {
			http.NotFound(w, r)
			return
		}
		messages <- [2]string{r.Form.Get("url"), r.Form.Get("message")}
		_, _ = w.Write([]byte(`{"status":1}`))
	}))
	defer httpServer.Close()
	f.b.mu.Lock()
	f.b.cfg.PushoverUser = "example"
	f.b.pusher = f.b.newPusher(f.b.cfg)
	f.b.pusher.Endpoint = httpServer.URL
	err := f.b.seal.PutAlways("pushover", []byte("example-token"))
	f.b.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	r := <-f.request(testRef, 0)
	select {
	case message := <-messages:
		if message[0] != "https://"+testHost+"/r/"+r.RequestID || !strings.Contains(message[1], "Account example") {
			t.Fatalf("unexpected notification %q", message)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no Pushover notification")
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		events, err := f.b.audit.Tail(10)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range events {
			if e.Type == "notify-sent" {
				if e.Project != "/example" || e.Ref != testRef || e.Account != "example" || e.Detail != r.RequestID || e.Reason != "" {
					t.Fatalf("notification audit lost or exposed request details: %+v", e)
				}
				return
			}
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("successful notification had no audit event")
}

func TestPRFEvidenceRequiresVerifiedAssertion(t *testing.T) {
	f := newFixture(t)
	key := f.key()
	prf := bytes.Repeat([]byte{7}, 32)
	selection := map[string]any{"arm": "1h"}
	resp := f.page("/api/begin", selection)
	var x struct{ Challenge string }
	if resp.Code != 200 || json.Unmarshal(resp.Body.Bytes(), &x) != nil {
		t.Fatalf("begin %s", resp.Body.String())
	}
	cd, _ := json.Marshal(map[string]string{"type": "webauthn.get", "challenge": x.Challenge, "origin": "https://" + testHost})
	rp := sha256.Sum256([]byte(testHost))
	enc := base64.RawURLEncoding.EncodeToString
	resp = f.page("/api/finish", map[string]string{"id": key.pk.ID, "clientDataJSON": enc(cd), "authenticatorData": enc(append(rp[:], 5, 0, 0, 0, 0)), "signature": enc([]byte("invalid")), "prf": enc(prf)})
	if resp.Code != 403 || len(f.b.store.Passkeys()[0].PRF) != 0 || f.b.seal.Unlocked() {
		t.Fatal("unverified assertion changed PRF evidence or seal")
	}
	f.approve(key, selection, prf)
	if !f.b.store.PRFEvidence().IOS {
		t.Fatal("verified PRF unlock was not recorded")
	}
}

func TestSSHAgentBudgetAndServeAudit(t *testing.T) {
	f := newFixture(t)
	putFile(t, f.items, `[item.example]
kind = "ssh-group"
mode = "budget"
uses = 2
default = "1h"
max = "1h"
storage = "sealed"
`, 0600)
	f.b.runDir = f.dir
	if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	defer f.b.closeSSH()
	f.b.mu.Lock()
	// An open seal is used as it is, so the stub redemption suffices.
	if err := f.b.seal.Unlock(nil, ""); err != nil {
		t.Fatal(err)
	}
	enrolled := f.b.enroll(AdminRequest{Op: "ssh-new", Args: []string{"example"}}, func() AdminResponse { return AdminResponse{} })
	f.b.mu.Unlock()
	if enrolled.Code != 0 {
		t.Fatalf("enrolment %#v", enrolled)
	}
	f.approve(f.key(), map[string]any{"items": map[string]string{"example": "1h"}}, nil)
	c, err := net.Dial("unix", filepath.Join(f.dir, "ssh-example.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	ac := agent.NewClient(c)
	ks, err := ac.List()
	if err != nil || len(ks) != 1 {
		t.Fatalf("list %v, %v", ks, err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(enrolled.Out))
	if err != nil {
		t.Fatal(err)
	}
	data := ssh.Marshal(struct {
		Session               string
		Msg                   byte
		User, Service, Method string
		HasSig                bool
		Algorithm             string
		Key                   []byte
	}{"example-session", 50, "example", "ssh-connection", "publickey", true, pub.Type(), pub.Marshal()})
	sig, err := ac.Sign(pub, data)
	if err != nil || pub.Verify(data, sig) != nil {
		t.Fatalf("sign: %v", err)
	}
	f.b.mu.Lock()
	f.b.setWriteAudit(func(e audit.Event) error {
		if e.Type == "ssh-sign" && e.Result == "served" {
			return errors.New("audit write failed")
		}
		return nil
	})
	f.b.mu.Unlock()
	if _, err := ac.Sign(pub, data); err == nil {
		t.Fatal("signature was served with an audit failure")
	}
	ks, err = ac.List()
	if err != nil || len(ks) != 1 {
		t.Fatalf("failed audit spent a budget use: %v, %v", ks, err)
	}
}

func TestAdminPendingAndApprovedRequestsSurviveRestart(t *testing.T) {
	f := newFixture(t)
	key := f.key()
	r := f.adminRPC(0, AdminRequest{Op: "request", Payload: approve.Payload{Action: "admin", Admin: "reload"}})
	parts := strings.Fields(r.Out)
	if r.Code != 0 || len(parts) != 2 {
		t.Fatalf("request %#v", r)
	}
	consume := AdminRequest{Op: "consume", Args: parts}
	f.stop()
	f.start()
	if r := f.adminRPC(0, consume); r.Code != 77 {
		t.Fatalf("pending after restart %#v", r)
	}
	f.approve(key, map[string]any{"approve": []string{parts[0]}}, nil)
	f.stop()
	f.start()
	if r := f.adminRPC(0, consume); r.Code != 0 {
		t.Fatalf("approval after restart %#v", r)
	}
	f.stop()
	f.start()
	if r := f.adminRPC(0, consume); r.Code != 75 {
		t.Fatalf("consumed grant replayed after restart: %#v", r)
	}
}

func TestSSHAgentProtocolLogRateLimit(t *testing.T) {
	var out bytes.Buffer
	w := &agentLog{out: &out}
	for range 12 {
		data := []byte("agent 13: example untrusted payload\n")
		if n, err := w.Write(data); err != nil || n != len(data) {
			t.Fatalf("log write %d, %v", n, err)
		}
	}
	if strings.Count(out.String(), "SSH agent refused") != 10 || strings.Contains(out.String(), "untrusted payload") {
		t.Fatalf("unexpected agent stderr: %q", out.String())
	}
}

// A ref the manifest does not list is refused inside the project while open
// access is off, and served under open access, as it would be outside it.
func TestOpenAccessServesRefOutsideManifest(t *testing.T) {
	f := newFixture(t)
	other := "op://" + testVault + "/dddddddddddddddddddddddddd/password"
	r := <-f.request(other, 0)
	wantWord(t, r, "not_approved")
	if r.RequestID != "" || len(f.b.store.Pending()) != 0 {
		t.Fatal("a ref outside the manifest queued a request")
	}
	f.approve(f.key(), map[string]any{"open": map[string]any{"duration": "1h", "sets": []string{"project"}}}, nil)
	wantValue(t, <-f.request(other, 0))
	if len(f.b.store.Pending()) != 0 {
		t.Fatal("open access read queued a request")
	}
}
