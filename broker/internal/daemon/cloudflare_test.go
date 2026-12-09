package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/approve"
	"github.com/dszp/agent-gate/broker/internal/cfapi"
	"github.com/dszp/agent-gate/broker/internal/cfapi/cffake"
	"github.com/dszp/agent-gate/broker/internal/cfmint"
)

const cfTestAccount = "0123456789abcdef0123456789abcdef"

// cfFixture is a fixture whose items.toml configures an account minter "main"
// and a user minter "other", with the Cloudflare client pointed at a fake.
func cfFixture(t *testing.T) (*fixture, *cffake.Server, string) {
	t.Helper()
	f := newFixture(t)
	putFile(t, f.items, `[cloudflare]
host_label = "host-a"
[cloudflare.minter.main]
kind = "account"
label = "Cloudflare: main"
account_id = "`+cfTestAccount+`"
[cloudflare.minter.other]
kind = "user"
label = "Cloudflare: user"
`, 0600)
	f.stop()
	f.start()
	fake := cffake.New(t)
	token := fake.AddMinter(cfapi.KindAccount, cfTestAccount, cfapi.GroupWorkersEditor)
	f.b.cfAPI = cfapi.NewHTTP(fake.URL(), nil)
	return f, fake, token
}

func requestCFEnroll(t *testing.T, f *fixture, name string) []string {
	t.Helper()
	r := f.adminRPC(0, AdminRequest{Op: "request", Payload: approve.Payload{Action: "admin", Admin: "enroll-cf-minter " + name}})
	parts := strings.Fields(r.Out)
	if r.Code != 0 || len(parts) != 2 {
		t.Fatalf("request: %+v", r)
	}
	return parts
}

// auditText is every audit file, concatenated.
func auditText(t *testing.T, f *fixture) string {
	t.Helper()
	var all []byte
	files, _ := filepath.Glob(filepath.Join(f.dir, "audit", "*"))
	for _, p := range files {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, data...)
	}
	return string(all)
}

func TestEnrollCFMinter(t *testing.T) {
	f, fake, token := cfFixture(t)
	key := f.key()
	parts := requestCFEnroll(t, f, "main")
	f.approve(key, map[string]any{"approve": []string{parts[0]}}, nil)
	r := f.adminRPC(0, AdminRequest{Op: "enroll-cf-minter", Args: []string{"main"}, RequestID: parts[0], Token: parts[1], Input: []byte(token + "\n")})
	if r.Code != 0 || !strings.Contains(r.Out, "minter saved") || !strings.Contains(r.Out, "status: active") {
		t.Fatalf("enroll: %+v", r)
	}
	if !f.b.seal.Has(cfmint.SealName("main")) {
		t.Fatal("minter was not sealed")
	}
	if st := f.b.store.CF().Minters["main"]; st.Status != "active" || len(st.Groups) == 0 {
		t.Fatalf("status: %+v", st)
	}
	if f.b.seal.Unlocked() || f.b.cf.Loaded("main") {
		t.Fatal("the seal or the minter stayed open after the enrolment")
	}
	if got := fake.Bearers("GET", "/accounts/"+cfTestAccount+"/tokens/verify"); len(got) != 1 || got[0] != token {
		t.Fatalf("verify did not run with the enrolled token: %v", got)
	}
	// The sealed file is the only place the value lands.
	for _, s := range []string{r.Out, r.Detail, auditText(t, f)} {
		if strings.Contains(s, token) {
			t.Fatal("minter value leaked")
		}
	}
	events := eventsOf(t, f, "cf-minter-verify")
	if len(events) != 1 || events[0].CF == nil || events[0].CF.Minter != "main" {
		t.Fatalf("verify audit: %+v", events)
	}
	if again := f.adminRPC(0, AdminRequest{Op: "enroll-cf-minter", Args: []string{"main"}, RequestID: parts[0], Token: parts[1], Input: []byte(token)}); again.Code != 75 {
		t.Fatalf("replayed enrolment: %+v", again)
	}
}

func TestEnrollCFMinterVerifyFailureStillSaves(t *testing.T) {
	f, _, token := cfFixture(t)
	f.b.cfAPI = cfapi.NewHTTP(cffake.New(t).URL(), nil) // a Cloudflare that does not know the token
	parts := requestCFEnroll(t, f, "main")
	f.approve(f.key(), map[string]any{"approve": []string{parts[0]}}, nil)
	r := f.adminRPC(0, AdminRequest{Op: "enroll-cf-minter", Args: []string{"main"}, RequestID: parts[0], Token: parts[1], Input: []byte(token)})
	if r.Code != 0 || !strings.Contains(r.Out, "minter saved") || !strings.Contains(r.Out, "status: failed") {
		t.Fatalf("enroll: %+v", r)
	}
	if !f.b.seal.Has(cfmint.SealName("main")) || strings.Contains(r.Out+auditText(t, f), token) {
		t.Fatal("saved state or leak check failed")
	}
}

func TestEnrollCFMinterUnknownName(t *testing.T) {
	f, _, token := cfFixture(t)
	parts := requestCFEnroll(t, f, "nope")
	f.approve(f.key(), map[string]any{"approve": []string{parts[0]}}, nil)
	r := f.adminRPC(0, AdminRequest{Op: "enroll-cf-minter", Args: []string{"nope"}, RequestID: parts[0], Token: parts[1], Input: []byte(token)})
	if r.Code != 64 {
		t.Fatalf("enroll: %+v", r)
	}
	if f.b.seal.Has(cfmint.SealName("nope")) || len(eventsOf(t, f, "seal")) != 0 {
		t.Fatal("an unknown minter wrote or opened the seal")
	}
	// The approval was not spent: the right enrolment under it is still
	// refused only because its target differs, not because it is consumed.
	if r = f.adminRPC(0, AdminRequest{Op: "approval-status", Args: parts}); r.Code != 0 {
		t.Fatalf("approval consumed: %+v", r)
	}
}

func TestEnrollCFMinterPRFOnly(t *testing.T) {
	f, _, token := cfFixture(t)
	key := f.key()
	prf := bytes.Repeat([]byte{0x33}, 32)
	prfOnly(t, f, key, prf)
	parts := requestCFEnroll(t, f, "main")
	begin := f.page("/api/begin", map[string]any{"approve": []string{parts[0]}})
	var b struct{ PRFSalt string }
	if begin.Code != 200 || json.Unmarshal(begin.Body.Bytes(), &b) != nil || b.PRFSalt == "" {
		t.Fatalf("begin must request PRF for a minter enrolment: %d %s", begin.Code, begin.Body.String())
	}
	// No PRF output: refused on the page, request still pending, nothing written.
	if w := f.finish(key, begin, nil); w.Code != 409 || !strings.Contains(w.Body.String(), "carried no PRF output") {
		t.Fatalf("finish without PRF: %d %s", w.Code, w.Body.String())
	}
	if f.b.seal.Has(cfmint.SealName("main")) || f.b.seal.Unlocked() {
		t.Fatal("a refused approval changed state")
	}
	begin = f.page("/api/begin", map[string]any{"approve": []string{parts[0]}})
	if w := f.finish(key, begin, prf); w.Code != 200 {
		t.Fatalf("finish: %d %s", w.Code, w.Body.String())
	}
	r := f.adminRPC(0, AdminRequest{Op: "enroll-cf-minter", Args: []string{"main"}, RequestID: parts[0], Token: parts[1], Input: []byte(token)})
	if r.Code != 0 || !strings.Contains(r.Out, "status: active") {
		t.Fatalf("enroll: %+v", r)
	}
	if f.b.seal.Unlocked() || f.b.cf.Loaded("main") || !f.b.seal.Has(cfmint.SealName("main")) {
		t.Fatal("seal or minter state wrong after a PRF-only enrolment")
	}
	events := eventsOf(t, f, "seal")
	if len(events) != 1 || events[0].Detail != "open-for enroll-cf-minter main" {
		t.Fatalf("seal audit: %+v", events)
	}
}

func TestArmVerifiesMinters(t *testing.T) {
	f, fake, token := cfFixture(t)
	f.b.mu.Lock()
	if err := f.b.seal.Unlock(nil, ""); err != nil {
		t.Fatal(err)
	}
	if err := f.b.seal.Put(cfmint.SealName("main"), []byte(token)); err != nil {
		t.Fatal(err)
	}
	f.b.seal.Lock()
	f.b.mu.Unlock()
	f.arm()
	deadline := time.Now().Add(5 * time.Second)
	for f.b.store.CF().Minters["main"].Status != "active" {
		if time.Now().After(deadline) {
			t.Fatalf("minter was not verified at arm: %+v", f.b.store.CF().Minters)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if n := fake.Calls("GET", "/user/tokens/verify"); n != 0 {
		t.Fatalf("a minter that is not enrolled was verified (%d calls)", n)
	}
	if _, ok := f.b.store.CF().Minters["other"]; ok {
		t.Fatal("a status was written for a minter that is not enrolled")
	}
	for f.b.cf.Loaded("main") {
		if time.Now().After(deadline) {
			t.Fatal("minter stayed in memory after the arm verification")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if strings.Contains(auditText(t, f), token) {
		t.Fatal("minter value in the audit log")
	}
}

// gated holds Verify until released, and records whether b.mu was free while
// it ran.
type gated struct {
	cfapi.Client
	b         *broker
	entered   chan struct{}
	release   chan struct{}
	muWasFree bool
}

func (g *gated) Verify(ctx context.Context, m cfapi.Minter) (cfapi.Verified, error) {
	if g.b.mu.TryLock() {
		g.muWasFree = true
		g.b.mu.Unlock()
	}
	close(g.entered)
	<-g.release
	return g.Client.Verify(ctx, m)
}

// The Cloudflare call during an enrolment must not run under b.mu: a slow
// Cloudflare would stall every other request.
func TestEnrollCFMinterVerifyRunsWithoutBrokerLock(t *testing.T) {
	f, _, token := cfFixture(t)
	g := &gated{Client: f.b.cfAPI, b: f.b, entered: make(chan struct{}), release: make(chan struct{})}
	f.b.cfAPI = g
	parts := requestCFEnroll(t, f, "main")
	f.approve(f.key(), map[string]any{"approve": []string{parts[0]}}, nil)
	done := make(chan AdminResponse, 1)
	go func() {
		done <- f.adminRPC(0, AdminRequest{Op: "enroll-cf-minter", Args: []string{"main"}, RequestID: parts[0], Token: parts[1], Input: []byte(token)})
	}()
	select {
	case <-g.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("verify never started")
	}
	other := make(chan AdminResponse, 1)
	go func() { other <- f.b.handleAdmin(AdminRequest{Op: "status"}) }()
	select {
	case r := <-other:
		if r.Code != 0 {
			t.Fatalf("status: %+v", r)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("another admin request blocked behind the enrolment's Cloudflare call")
	}
	if !f.b.cf.Loaded("main") {
		t.Fatal("minter must stay loaded while its verification runs")
	}
	close(g.release)
	r := <-done
	if r.Code != 0 || !strings.Contains(r.Out, "minter saved") || !strings.Contains(r.Out, "status: active") {
		t.Fatalf("enroll: %+v", r)
	}
	if !g.muWasFree {
		t.Fatal("b.mu was held during Verify")
	}
	if f.b.cf.Loaded("main") || f.b.cf.Held("main") {
		t.Fatal("minter stayed in memory after the enrolment")
	}
}
