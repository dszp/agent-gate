package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/approve"
	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/cfapi"
	"github.com/dszp/agent-gate/broker/internal/cfapi/cffake"
	"github.com/dszp/agent-gate/broker/internal/cfmint"
	"github.com/dszp/agent-gate/broker/internal/cfscope"
	"github.com/dszp/agent-gate/broker/internal/grants"
	"github.com/dszp/agent-gate/broker/internal/manifest"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/store"
)

const cfTestAccount = "0123456789abcdef0123456789abcdef"

// cfOtherAccount is a second synthetic account ID, for a minter moved to
// another account.
var cfOtherAccount = strings.Repeat("fe", 16)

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
	token := fake.AddMinter(cfapi.KindAccount, cfTestAccount, cfapi.GroupWorkersEditor, cfapi.GroupWorkersScriptsWrite)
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

// A deploy scope a project might ask for: the Workers editor role on one
// Worker and routes on one zone.
const cfDeployScope = `{"minter":"main","account":["Workers Scripts Write"],"zones":{"example.test":["Workers Routes Write"]}}`

// cfScopeFixture is cfFixture with minter "main" enrolled and verified (so
// its permission groups are cached), zone example.test known to the fake,
// and a manifest whose cloudflare entry is scope.
func cfScopeFixture(t *testing.T, scope string) (*fixture, *cffake.Server, string) {
	t.Helper()
	f, fake, _ := cfFixture(t)
	token := fake.AddMinter(cfapi.KindAccount, cfTestAccount, cfapi.GroupWorkersEditor, cfapi.GroupWorkersScriptsWrite, cfapi.GroupWorkersRoutesWrite, cfapi.GroupZoneRead)
	zone := fake.AddZone(cfTestAccount, "example.test")
	f.b.mu.Lock()
	if err := f.b.seal.Unlock(nil, ""); err != nil {
		t.Fatal(err)
	}
	if err := f.b.seal.Put(cfmint.SealName("main"), []byte(token)); err != nil {
		t.Fatal(err)
	}
	f.b.mu.Unlock()
	if st, err := f.b.cf.Verify(context.Background(), "main"); err != nil || st.Status != "active" {
		t.Fatalf("verify: %+v %v", st, err)
	}
	f.b.mu.Lock()
	f.b.seal.Lock()
	f.b.mu.Unlock()
	setCFManifest(t, f, scope)
	return f, fake, zone
}

func setCFManifest(t *testing.T, f *fixture, scope string) {
	t.Helper()
	putFile(t, f.manifest, `{"cloudflare":`+scope+`}`, 0600)
}

func cfToken(f *fixture) rpc.Resp { return f.send(rpc.Req{Op: "cf-token"}) }

// wantDigest is the digest the broker should record for scope: the scope as
// parsed, with the account a project scope resolves to filled in.
func wantDigest(t *testing.T, scope string) string {
	t.Helper()
	s, err := cfscope.Parse([]byte(scope))
	if err != nil {
		t.Fatal(err)
	}
	s.Accounts[0].AccountID = cfTestAccount
	return s.Digest()
}

func cfRows(f *fixture) []store.Pending {
	var out []store.Pending
	for _, p := range f.b.store.Pending() {
		if p.Kind == store.KindCFScope {
			out = append(out, p)
		}
	}
	return out
}

// approveCF approves a pending scope row on the page, as daily.
func approveCF(t *testing.T, f *fixture, row store.Pending) {
	t.Helper()
	f.approve(f.key(), cfSelection(row), nil)
}

func cfSelection(row store.Pending) map[string]any {
	return map[string]any{"cf": map[string]any{row.ID: map[string]string{"mode": "daily", "digest": row.Digest}}}
}

func TestScopeQueuedNotApproved(t *testing.T) {
	f, _, _ := cfScopeFixture(t, cfDeployScope)
	r := cfToken(f)
	wantWord(t, r, "not_approved")
	if r.RequestID == "" || !strings.HasSuffix(r.PageURL, "/r/"+r.RequestID) {
		t.Fatalf("no request ID or page link: %+v", r)
	}
	rows := f.b.store.Pending()
	if len(rows) != 1 {
		t.Fatalf("pending = %+v", rows)
	}
	row := rows[0]
	if row.ID != r.RequestID || row.Kind != store.KindCFScope || row.Project != "/example" || row.CFMinter != "main" ||
		row.Origin != "" || row.Reason != "example reason" || row.DenyKey != "cf:/example" || !row.Sensitive {
		t.Fatalf("row = %+v", row)
	}
	if want := wantDigest(t, cfDeployScope); row.Digest != want {
		t.Fatalf("digest %q, want %q", row.Digest, want)
	}
	// The stored scope is the canonical form the digest covers, naming the
	// account it resolved to.
	s, err := cfscope.Parse(row.CFScope)
	if err != nil || s.Digest() != row.Digest || s.Accounts[0].AccountID != cfTestAccount {
		t.Fatalf("stored scope %s (%v) does not match its digest", row.CFScope, err)
	}
	// The same request again merges into the same row.
	if again := cfToken(f); again.RequestID != row.ID || len(f.b.store.Pending()) != 1 {
		t.Fatalf("re-request: %+v, rows %d", again, len(f.b.store.Pending()))
	}
	if strings.Contains(auditText(t, f), "cfm-") {
		t.Fatal("minter value in the audit log")
	}
}

func TestScopeNoMinter(t *testing.T) {
	f, _, _ := cfScopeFixture(t, `{"minter":"nope","account":["Workers Scripts Write"]}`)
	r := cfToken(f)
	wantWord(t, r, "not_found")
	if r.Detail != `no Cloudflare minter "nope"` {
		t.Fatalf("detail %q", r.Detail)
	}
	putFile(t, f.manifest, `{"secrets":[]}`, 0600)
	wantWord(t, cfToken(f), "not_found")
	if len(f.b.store.Pending()) != 0 {
		t.Fatal("a request was queued")
	}
}

// Review Focus 3 / ruling F3: a deny-list group is refused before anything is
// queued, by name in any spelling and by ID.
func TestScopeDeniedNotQueued(t *testing.T) {
	f, _, _ := cfScopeFixture(t, cfDeployScope)
	// The account minter's listing has no user-level groups: a user-level
	// built-in is denied by name, an account-level one by name or ID.
	for _, ref := range []string{"api tokens  write", "account api tokens  write", "pg-account-api-tokens-write", "PG-ACCOUNT-API-TOKENS-WRITE"} {
		setCFManifest(t, f, `{"minter":"main","account":[`+jsonString(ref)+`]}`)
		r := cfToken(f)
		wantWord(t, r, "scope_denied")
		if !strings.Contains(r.Detail, "is never granted") {
			t.Errorf("%q: detail %q", ref, r.Detail)
		}
		if n := len(f.b.store.Pending()); n != 0 {
			t.Fatalf("%q: %d rows queued", ref, n)
		}
	}
	// A denied group beside allowed ones still refuses the whole scope.
	setCFManifest(t, f, `{"minter":"main","account":["Workers Scripts Write","Billing Read"]}`)
	wantWord(t, cfToken(f), "scope_denied")
	if n := len(f.b.store.Pending()); n != 0 {
		t.Fatalf("%d rows queued", n)
	}
}

// Without a verified minter there is no group list: a name on the deny list
// is still refused, and any reference that is not a known name is refused
// rather than queued, since it cannot be checked.
func TestScopeDeniedNoGroupCache(t *testing.T) {
	f, _, _ := cfFixture(t)
	setCFManifest(t, f, `{"minter":"main","account":["Account API Tokens Read"]}`)
	wantWord(t, cfToken(f), "scope_denied")
	for _, ref := range []string{"pg-api-tokens-write", "Workers KV Storage Write"} {
		setCFManifest(t, f, `{"minter":"main","account":[`+jsonString(ref)+`]}`)
		r := cfToken(f)
		wantWord(t, r, "scope_unsupported")
		if !strings.Contains(r.Detail, "minter not verified yet") {
			t.Errorf("%q: detail %q", ref, r.Detail)
		}
	}
	if n := len(f.b.store.Pending()); n != 0 {
		t.Fatalf("%d rows queued", n)
	}
	// A known name queues even before the minter is verified.
	setCFManifest(t, f, `{"minter":"main","account":["Workers Scripts Write"]}`)
	wantWord(t, cfToken(f), "not_approved")
}

func TestScopeUnknownGroupRefused(t *testing.T) {
	f, _, _ := cfScopeFixture(t, `{"minter":"main","account":["Workers Teleport Write"]}`)
	r := cfToken(f)
	wantWord(t, r, "scope_unsupported")
	if !strings.Contains(r.Detail, "Workers Teleport Write") {
		t.Fatalf("detail %q", r.Detail)
	}
	// A zone group on a Worker would be a broad grant on a narrow line.
	setCFManifest(t, f, `{"minter":"main","account":["DNS Write"]}`)
	wantWord(t, cfToken(f), "scope_unsupported")
	if n := len(f.b.store.Pending()); n != 0 {
		t.Fatalf("%d rows queued", n)
	}
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestScopeApproveResolves(t *testing.T) {
	f, fake, zone := cfScopeFixture(t, cfDeployScope)
	// An agent waits on the request; the approval answers it.
	done := make(chan rpc.Resp, 1)
	go func() { done <- f.send(rpc.Req{Op: "cf-token", Wait: 5 * time.Second}) }()
	f.waiting(1)
	rows := cfRows(f)
	if len(rows) != 1 {
		t.Fatalf("rows = %+v", rows)
	}
	approveCF(t, f, rows[0])
	select {
	case r := <-done:
		// The approved scope is served under the daily arm, which is off.
		wantWord(t, r, "locked")
		if r.Detail != "daily arm is off" {
			t.Fatalf("detail %q", r.Detail)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the waiting agent was not answered")
	}
	if n := len(f.b.store.Pending()); n != 0 {
		t.Fatalf("%d rows still pending", n)
	}
	scopes := f.b.store.CF().Scopes
	if len(scopes) != 1 {
		t.Fatalf("scopes = %+v", scopes)
	}
	a := scopes[0]
	if a.Project != "/example" || a.Minter != "main" || a.Digest != rows[0].Digest || a.Mode != "daily" ||
		a.AccountID != cfTestAccount || a.Passkey == "" || a.ApprovedAt.IsZero() {
		t.Fatalf("approval = %+v", a)
	}
	var policies []cfapi.Policy
	if err := json.Unmarshal(a.Policies, &policies); err != nil {
		t.Fatal(err)
	}
	zoneKey := "com.cloudflare.api.account.zone." + zone
	found := false
	for _, p := range policies {
		if _, ok := p.Resources[zoneKey]; ok {
			found = true
		}
	}
	if !found {
		t.Fatalf("policies do not name the resolved zone %s: %s", zone, a.Policies)
	}
	if n := fake.Calls("GET", "/zones"); n != 1 {
		t.Fatalf("zone lookups = %d, want 1", n)
	}
	events := eventsOf(t, f, "cf-scope-approve")
	if len(events) != 1 || events[0].CF == nil || events[0].CF.Minter != "main" || events[0].Project != "/example" ||
		!strings.Contains(events[0].CF.Scope, "Workers Scripts Write") || !strings.Contains(events[0].CF.Scope, "example.test") ||
		events[0].Passkey == "" {
		t.Fatalf("approve audit: %+v", events)
	}
	if f.b.seal.Unlocked() || f.b.cf.Loaded("main") {
		t.Fatal("the seal or the minter stayed open after the approval")
	}
	// The approved scope now goes to the daily mint, with no new row.
	wantWord(t, cfToken(f), "locked")
	if n := len(f.b.store.Pending()); n != 0 {
		t.Fatalf("%d rows queued after approval", n)
	}
}

func TestScopeApproveUnknownZoneRefused(t *testing.T) {
	f, _, _ := cfScopeFixture(t, `{"minter":"main","zones":{"missing.test":["Workers Routes Write"]}}`)
	wantWord(t, cfToken(f), "not_approved")
	row := cfRows(f)[0]
	begin := f.page("/api/begin", cfSelection(row))
	if begin.Code != 200 {
		t.Fatalf("begin: %d %s", begin.Code, begin.Body.String())
	}
	w := f.finish(f.key(), begin, nil)
	if w.Code == 200 || !strings.Contains(w.Body.String(), "missing.test") {
		t.Fatalf("finish: %d %s", w.Code, w.Body.String())
	}
	if rows := cfRows(f); len(rows) != 1 || rows[0].ID != row.ID {
		t.Fatalf("the row did not stay pending: %+v", rows)
	}
	if n := len(f.b.store.CF().Scopes); n != 0 {
		t.Fatalf("%d approvals stored", n)
	}
	if f.b.cf.Loaded("main") {
		t.Fatal("the minter stayed in memory after a refused approval")
	}
}

// Approval-time resolution checks the groups again: a group the minter no
// longer reports refuses the approval, even after the page showed it.
func TestScopeApproveUnknownGroupRefused(t *testing.T) {
	f, _, _ := cfScopeFixture(t, cfDeployScope)
	wantWord(t, cfToken(f), "not_approved")
	row := cfRows(f)[0]
	begin := f.page("/api/begin", cfSelection(row))
	if begin.Code != 200 {
		t.Fatalf("begin: %d %s", begin.Code, begin.Body.String())
	}
	if err := f.b.store.UpdateCF(func(s *store.CFState) error {
		st := s.Minters["main"]
		var keep []store.CFGroup
		for _, g := range st.Groups {
			if g.Name != cfapi.GroupWorkersRoutesWrite {
				keep = append(keep, g)
			}
		}
		st.Groups = keep
		s.Minters["main"] = st
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	w := f.finish(f.key(), begin, nil)
	if w.Code == 200 || !strings.Contains(w.Body.String(), cfapi.GroupWorkersRoutesWrite) {
		t.Fatalf("finish: %d %s", w.Code, w.Body.String())
	}
	if len(cfRows(f)) != 1 || len(f.b.store.CF().Scopes) != 0 {
		t.Fatal("a refused approval changed state")
	}
}

func TestScopeChanged(t *testing.T) {
	f, _, _ := cfScopeFixture(t, cfDeployScope)
	wantWord(t, cfToken(f), "not_approved")
	first := cfRows(f)[0]
	approveCF(t, f, first)
	// A daily token minted under the first scope, current under the arm:
	// a pass leaves it alone until the scope is replaced.
	f.arm()
	eventually(t, "the arm's cleanup kept the minter", func() bool { return !f.b.cf.Loaded("main") })
	until, epoch, all := f.b.grants.ArmState()
	addCFToken(t, f, store.CFToken{ID: "tok-1", Minter: "main", Project: "/example", Mode: "daily", Expires: until, ArmEpoch: epoch, AllEpoch: all})

	wider := `{"minter":"main","account":["Workers Scripts Write","Workers Editor"],"zones":{"example.test":["Workers Routes Write"]}}`
	setCFManifest(t, f, wider)
	r := cfToken(f)
	wantWord(t, r, "scope_changed")
	if r.Detail != "the manifest's cloudflare entry differs from the approved scope; approval requested" || r.RequestID == "" || r.PageURL == "" {
		t.Fatalf("response %+v", r)
	}
	rows := cfRows(f)
	if len(rows) != 1 || rows[0].ID != r.RequestID || rows[0].Digest != wantDigest(t, wider) {
		t.Fatalf("rows = %+v", rows)
	}
	// The old approval stands until the new one is approved.
	if s := f.b.store.CF().Scopes; len(s) != 1 || s[0].Digest != first.Digest {
		t.Fatalf("scopes = %+v", s)
	}
	if tok := f.b.store.CF().Tokens[0]; tok.Deleting {
		t.Fatal("a pending change marked the live token for deletion")
	}
	approveCF(t, f, rows[0])
	if s := f.b.store.CF().Scopes; len(s) != 1 || s[0].Digest != rows[0].Digest {
		t.Fatalf("scopes after the second approval = %+v", s)
	}
	// The replaced scope's daily token is marked for deletion at once (and
	// the cf worker may already have deleted it).
	if toks := f.b.store.CF().Tokens; len(toks) > 0 && !toks[0].Deleting {
		t.Fatal("the replaced scope's daily token was not marked for deletion")
	}
}

func addCFToken(t *testing.T, f *fixture, tok store.CFToken) {
	t.Helper()
	if err := f.b.store.UpdateCF(func(s *store.CFState) error {
		s.Tokens = append(s.Tokens, tok)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestScopeRemoteKey(t *testing.T) {
	f, _, _ := cfScopeFixture(t, cfDeployScope)
	mapRemote(t, f)
	mf, err := os.Open(f.manifest)
	if err != nil {
		t.Fatal(err)
	}
	defer mf.Close()
	r, _ := f.b.Handle(context.Background(), audit.Caller{UID: os.Getuid()}, rpc.Req{
		Op: "cf-token", ProjectLabel: "/p", Reason: "example reason",
	}, mf)
	wantWord(t, r, "not_approved")
	rows := cfRows(f)
	if len(rows) != 1 || rows[0].Project != "remote:mac-dev:/p" || rows[0].Origin != "mac-dev" ||
		rows[0].DenyKey != "remote:mac-dev:cf:remote:mac-dev:/p" {
		t.Fatalf("rows = %+v", rows)
	}
	// Approved, the scope belongs to the remote project only.
	approveCF(t, f, rows[0])
	if s := f.b.store.CF().Scopes; len(s) != 1 || s[0].Project != "remote:mac-dev:/p" || s[0].Origin != "mac-dev" {
		t.Fatalf("scopes = %+v", s)
	}
}

func TestScopeRevoke(t *testing.T) {
	f, _, _ := cfScopeFixture(t, cfDeployScope)
	wantWord(t, cfToken(f), "not_approved")
	approveCF(t, f, cfRows(f)[0])
	addCFToken(t, f, store.CFToken{ID: "tok-1", Minter: "main", Project: "/example", Mode: "daily"})
	addCFToken(t, f, store.CFToken{ID: "tok-2", Minter: "main", Project: "/other", Mode: "daily"})

	if w := f.page("/api/begin", map[string]any{"cfRevoke": []string{"/nowhere"}}); w.Code != 400 {
		t.Fatalf("revoke of a scope that does not exist: %d %s", w.Code, w.Body.String())
	}
	f.approve(f.key(), map[string]any{"cfRevoke": []string{"/example"}}, nil)
	cf := f.b.store.CF()
	if len(cf.Scopes) != 0 {
		t.Fatalf("scopes after revoke = %+v", cf.Scopes)
	}
	for _, tok := range cf.Tokens {
		if want := tok.Project == "/example"; tok.Deleting != want {
			t.Errorf("token %s: deleting = %v, want %v", tok.ID, tok.Deleting, want)
		}
	}
	events := eventsOf(t, f, "cf-scope-revoke")
	if len(events) != 1 || events[0].Project != "/example" || events[0].CF == nil || events[0].CF.Minter != "main" || events[0].Passkey == "" {
		t.Fatalf("revoke audit: %+v", events)
	}
	// With the approval gone, the next request queues again.
	wantWord(t, cfToken(f), "not_approved")
}

func TestScopeDenyCooldown(t *testing.T) {
	f, _, _ := cfScopeFixture(t, cfDeployScope)
	wantWord(t, cfToken(f), "not_approved")
	row := cfRows(f)[0]
	if w := f.page("/api/deny", map[string]any{"ids": []string{row.ID}}); w.Code != 200 {
		t.Fatalf("deny: %d %s", w.Code, w.Body.String())
	}
	r := cfToken(f)
	wantWord(t, r, "not_approved")
	if r.RequestID != "" || len(f.b.store.Pending()) != 0 {
		t.Fatalf("a denied scope was queued again during its cooldown: %+v", r)
	}
}

// The broker checks a signed payload itself, whatever the page built: a
// Cloudflare row approved without its decision, or with a decision that does
// not match the row, changes nothing.
func TestScopeApplyChecksDecision(t *testing.T) {
	f, _, _ := cfScopeFixture(t, cfDeployScope)
	wantWord(t, cfToken(f), "not_approved")
	row := cfRows(f)[0]
	key := f.key()
	good := approve.CFDecision{ID: row.ID, Kind: "scope", Project: row.Project, Minter: "main", Digest: row.Digest, Mode: "daily"}
	for name, p := range map[string]approve.Payload{
		"no decision":    {Action: "approve", Pending: []string{row.ID}},
		"other digest":   {Action: "approve", Pending: []string{row.ID}, CF: []approve.CFDecision{func() approve.CFDecision { d := good; d.Digest = strings.Repeat("0", 64); return d }()}},
		"other project":  {Action: "approve", Pending: []string{row.ID}, CF: []approve.CFDecision{func() approve.CFDecision { d := good; d.Project = "/elsewhere"; return d }()}},
		"stored mode":    {Action: "approve", Pending: []string{row.ID}, CF: []approve.CFDecision{func() approve.CFDecision { d := good; d.Mode = "stored"; return d }()}},
		"change kind":    {Action: "approve", Pending: []string{row.ID}, CF: []approve.CFDecision{func() approve.CFDecision { d := good; d.Kind = "change"; return d }()}},
		"revoke unknown": {Action: "revoke", CFRevoke: []string{"/nowhere"}},
	} {
		if err := f.b.apply(time.Now(), p, key.pk, nil, ""); err == nil {
			t.Errorf("%s: applied", name)
		}
		if len(cfRows(f)) != 1 || len(f.b.store.CF().Scopes) != 0 {
			t.Fatalf("%s: state changed", name)
		}
	}
	if f.b.cf.Loaded("main") {
		t.Fatal("a refused approval left the minter in memory")
	}
	if err := f.b.apply(time.Now(), approve.Payload{Action: "approve", Pending: []string{row.ID}, CF: []approve.CFDecision{good}}, key.pk, nil, ""); err != nil {
		t.Fatalf("the matching decision: %v", err)
	}
	if len(f.b.store.CF().Scopes) != 1 {
		t.Fatal("the matching decision was not recorded")
	}
}

func TestScopeNeedsReason(t *testing.T) {
	f, _, _ := cfScopeFixture(t, cfDeployScope)
	r := f.send(rpc.Req{Op: "cf-token", ProjectLabel: "/example", Reason: "  "})
	wantWord(t, r, "no_reason")
	if n := len(f.b.store.Pending()); n != 0 {
		t.Fatalf("%d rows queued without a reason", n)
	}
}

// A failed Cloudflare write after the rows are resolved fails only the
// Cloudflare decision: the unlock and the ref approval in the same payload
// still apply and are logged, and every waiter is answered.
func TestScopeCommitWriteFailureFinishesCommit(t *testing.T) {
	f, _, _ := cfScopeFixture(t, cfDeployScope)
	putFile(t, f.manifest, `{"secrets":["`+testRef+`"],"cloudflare":`+cfDeployScope+`}`, 0600)
	refResp := f.request(testRef, 5*time.Second)
	f.waiting(1)
	cfResp := make(chan rpc.Resp, 1)
	go func() { cfResp <- f.send(rpc.Req{Op: "cf-token", Wait: 5 * time.Second}) }()
	var cfRow, refRow store.Pending
	deadline := time.Now().Add(3 * time.Second)
	for cfRow.ID == "" || cfRow.Waiting == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the cf-token request never waited")
		}
		time.Sleep(5 * time.Millisecond)
		for _, p := range f.b.store.Pending() {
			switch p.Kind {
			case store.KindCFScope:
				cfRow = p
			case store.KindRef:
				refRow = p
			}
		}
	}
	old := cfUpdate
	t.Cleanup(func() { cfUpdate = old })
	cfUpdate = func(*store.Store, func(*store.CFState) error) error { return errors.New("disk full") }

	sel := cfSelection(cfRow)
	sel["approve"], sel["arm"] = []string{refRow.ID}, "1h"
	begin := f.page("/api/begin", sel)
	if begin.Code != 200 {
		t.Fatalf("begin: %d %s", begin.Code, begin.Body.String())
	}
	if w := f.finish(f.key(), begin, nil); w.Code == 200 {
		t.Fatalf("finish reported success: %s", w.Body.String())
	}
	select {
	case r := <-cfResp:
		wantWord(t, r, "internal")
	case <-time.After(5 * time.Second):
		t.Fatal("the cf-token waiter was not answered")
	}
	select {
	case r := <-refResp:
		wantValue(t, r)
	case <-time.After(5 * time.Second):
		t.Fatal("the ref waiter was not answered")
	}
	if len(f.b.store.Approvals()) == 0 {
		t.Fatal("the ref approval was not stored")
	}
	if len(eventsOf(t, f, "approve")) != 1 || len(eventsOf(t, f, "unlock")) == 0 {
		t.Fatal("the ref approval or the unlock was not logged")
	}
	if n := len(f.b.store.CF().Scopes); n != 0 {
		t.Fatalf("%d scopes stored", n)
	}
	events := eventsOf(t, f, "cf-scope-approve")
	if len(events) != 1 || events[0].Result != "failed" || events[0].Project != "/example" {
		t.Fatalf("cf-scope-approve audit: %+v", events)
	}
}

// Two scopes for one project in one approval are refused: neither can be
// left to whichever is recorded last.
func TestScopeOnePerProject(t *testing.T) {
	f, _, _ := cfScopeFixture(t, cfDeployScope)
	wantWord(t, cfToken(f), "not_approved")
	setCFManifest(t, f, `{"minter":"main","account":["Workers Scripts Write"]}`)
	wantWord(t, cfToken(f), "not_approved")
	rows := cfRows(f)
	if len(rows) != 2 {
		t.Fatalf("rows = %+v", rows)
	}
	p := approve.Payload{Action: "approve"}
	for _, r := range rows {
		p.Pending = append(p.Pending, r.ID)
		p.CF = append(p.CF, approve.CFDecision{ID: r.ID, Kind: "scope", Project: r.Project, Minter: "main", Digest: r.Digest, Mode: "daily"})
	}
	if err := f.b.apply(time.Now(), p, f.key().pk, nil, ""); err == nil || !strings.Contains(err.Error(), "one Cloudflare scope per project") {
		t.Fatalf("apply: %v", err)
	}
	if len(cfRows(f)) != 2 || len(f.b.store.CF().Scopes) != 0 {
		t.Fatal("a refused approval changed state")
	}
}

// A reload that removes the remote between Handle's mapping and the queue
// refuses the request; nothing is queued for a machine no longer configured.
func TestScopeRemoteRevokedBeforeQueue(t *testing.T) {
	f, _, _ := cfScopeFixture(t, cfDeployScope)
	mapRemote(t, f)
	f.b.mu.Lock()
	entry, ok := f.b.remoteFor(os.Getuid())
	f.b.mu.Unlock()
	if !ok {
		t.Fatal("remote not mapped")
	}
	f.removeRemote()
	p := &manifest.Project{Root: "remote:mac-dev:/p", Cloudflare: json.RawMessage(cfDeployScope)}
	r := f.b.cfTokenOp(context.Background(), audit.Caller{UID: os.Getuid(), Remote: "mac-dev"}, entry, rpc.Req{Op: "cf-token", Reason: "example reason"}, p)
	if r.Word != "unsupported" || r.Detail != "remote machine not configured" {
		t.Fatalf("response %+v", r)
	}
	if n := len(f.b.store.Pending()); n != 0 {
		t.Fatalf("%d rows queued", n)
	}
}

// A wait that runs out while the manifest differs from the approved scope
// answers scope_changed, whichever check notices the deadline.
func TestScopeChangedWaitExpires(t *testing.T) {
	f, _, _ := cfScopeFixture(t, cfDeployScope)
	wantWord(t, cfToken(f), "not_approved")
	approveCF(t, f, cfRows(f)[0])
	setCFManifest(t, f, `{"minter":"main","account":["Workers Scripts Write"]}`)

	// The wait itself expires.
	wantWord(t, f.send(rpc.Req{Op: "cf-token", Wait: 200 * time.Millisecond}), "scope_changed")

	// The row is answered without the scope changing, and the deadline has
	// passed by the time the loop checks again.
	done := make(chan rpc.Resp, 1)
	go func() { done <- f.send(rpc.Req{Op: "cf-token", Wait: time.Second}) }()
	id := f.waiting(1)
	f.b.mu.Lock()
	f.b.answer(id, "", false)
	time.Sleep(1200 * time.Millisecond) // the loop waits on b.mu past its deadline
	f.b.mu.Unlock()
	select {
	case r := <-done:
		wantWord(t, r, "scope_changed")
		if r.Detail != "approval wait expired" {
			t.Fatalf("detail %q", r.Detail)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no answer")
	}
}

// cfApprovedFixture is cfScopeFixture with the deploy scope approved.
func cfApprovedFixture(t *testing.T) (*fixture, *cffake.Server) {
	t.Helper()
	f, fake, _ := cfScopeFixture(t, cfDeployScope)
	wantWord(t, cfToken(f), "not_approved")
	approveCF(t, f, cfRows(f)[0])
	return f, fake
}

func cfPosts(fake *cffake.Server) int {
	return fake.Calls("POST", "/accounts/"+cfTestAccount+"/tokens")
}

// stateText is every file in the broker's state directory, concatenated.
func stateText(t *testing.T, f *fixture) string {
	t.Helper()
	var all []byte
	err := filepath.WalkDir(filepath.Join(f.dir, "state"), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(p)
		all = append(all, data...)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(all)
}

func TestCFTokenServed(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	f, fake := cfApprovedFixture(t)
	f.arm()
	r := cfToken(f)
	if !r.OK || len(r.Out) != 0 {
		t.Fatalf("cf-token: %+v", r)
	}
	tok := r.Values["CLOUDFLARE_API_TOKEN"]
	if tok == "" || r.Values["CLOUDFLARE_ACCOUNT_ID"] != cfTestAccount || len(r.Values) != 2 {
		t.Fatalf("values: %d entries, account %q", len(r.Values), r.Values["CLOUDFLARE_ACCOUNT_ID"])
	}
	live := fake.Live()
	if len(live) != 1 || live[0].Name != "opgate host-a example daily "+time.Now().UTC().Format("2006-01-02") {
		t.Fatalf("live = %+v", live)
	}
	recs := f.b.store.CF().Tokens
	if len(recs) != 1 || recs[0].ID != live[0].ID || recs[0].Mode != "daily" || recs[0].Project != "/example" {
		t.Fatalf("records = %+v", recs)
	}
	// A second call is served the same token, with no second mint.
	if again := cfToken(f); !again.OK || again.Values["CLOUDFLARE_API_TOKEN"] != tok || cfPosts(fake) != 1 {
		t.Fatalf("second call: ok=%v, %d mints", again.OK, cfPosts(fake))
	}
	serves := eventsOf(t, f, "cf-serve")
	if len(serves) != 2 || serves[0].CF == nil || serves[0].CF.TokenID != live[0].ID || serves[0].Project != "/example" ||
		serves[0].CF.Minter != "main" || serves[0].Caller == nil {
		t.Fatalf("cf-serve events: %+v", serves)
	}
	// Each cf event names the scope and the expiry, like cf-mint does.
	if c := serves[0].CF; !strings.Contains(c.Scope, "Workers Scripts Write") || !strings.Contains(c.Scope, "example.test") ||
		c.Mode != "daily" || c.Expires.IsZero() {
		t.Fatalf("cf-serve fields: %+v", *c)
	}
	if mints := eventsOf(t, f, "cf-mint"); len(mints) != 1 || mints[0].CF.TokenID != live[0].ID {
		t.Fatalf("cf-mint events: %+v", mints)
	}
	// The value reaches the caller's response and nothing else.
	for what, text := range map[string]string{"audit log": auditText(t, f), "state files": stateText(t, f), "process log": logs.String()} {
		if strings.Contains(text, tok) {
			t.Errorf("the token value is in the %s", what)
		}
	}
}

func TestCFTokenLockedWithoutArm(t *testing.T) {
	f, fake := cfApprovedFixture(t)
	r := cfToken(f)
	wantWord(t, r, "locked")
	if r.Detail != "daily arm is off" || len(r.Values) != 0 || cfPosts(fake) != 0 {
		t.Fatalf("response %+v, %d mints", r, cfPosts(fake))
	}
	// The first refusal is the request that queued the scope.
	if refused := eventsOfAll(t, f, "cf-refused"); len(refused) != 2 || refused[0].Word != "not_approved" || refused[1].Word != "locked" {
		t.Fatalf("cf-refused events: %+v", refused)
	}
	// Locking the arm after a mint stops serving at once.
	f.arm()
	wantOK(t, cfToken(f))
	f.b.mu.Lock()
	if err := f.b.lock(grants.Tier("arm"), nil); err != nil {
		t.Fatal(err)
	}
	f.b.mu.Unlock()
	wantWord(t, cfToken(f), "locked")
}

func TestCFTokenRemoteCaller(t *testing.T) {
	f, fake, _ := cfScopeFixture(t, cfDeployScope)
	mapRemote(t, f)
	call := func() rpc.Resp {
		mf, err := os.Open(f.manifest)
		if err != nil {
			t.Fatal(err)
		}
		defer mf.Close()
		r, _ := f.b.Handle(context.Background(), audit.Caller{UID: os.Getuid()}, rpc.Req{
			Op: "cf-token", ProjectLabel: "/p", Reason: "example reason",
		}, mf)
		return r
	}
	wantWord(t, call(), "not_approved")
	approveCF(t, f, cfRows(f)[0])
	f.arm()
	r := call()
	if !r.OK || r.Values["CLOUDFLARE_ACCOUNT_ID"] != cfTestAccount || r.Values["CLOUDFLARE_API_TOKEN"] == "" {
		t.Fatalf("remote cf-token: ok=%v word=%s detail=%s", r.OK, r.Word, r.Detail)
	}
	recs := f.b.store.CF().Tokens
	if len(recs) != 1 || recs[0].Origin != "mac-dev" || recs[0].Project != "remote:mac-dev:/p" {
		t.Fatalf("records = %+v", recs)
	}
	if live := fake.Live(); len(live) != 1 || !strings.HasPrefix(live[0].Name, "opgate host-a mac-dev:p daily ") {
		t.Fatalf("live = %+v", live)
	}
}

// Task 5 carry: a remote removed after Handle mapped it is refused at the
// serve, before anything is minted.
func TestCFTokenRemoteRevokedAtServe(t *testing.T) {
	f, fake, _ := cfScopeFixture(t, cfDeployScope)
	mapRemote(t, f)
	mf, err := os.Open(f.manifest)
	if err != nil {
		t.Fatal(err)
	}
	defer mf.Close()
	if r, _ := f.b.Handle(context.Background(), audit.Caller{UID: os.Getuid()}, rpc.Req{
		Op: "cf-token", ProjectLabel: "/p", Reason: "example reason",
	}, mf); r.Word != "not_approved" {
		t.Fatalf("queue: %+v", r)
	}
	approveCF(t, f, cfRows(f)[0])
	f.arm()
	f.b.mu.Lock()
	entry, ok := f.b.remoteFor(os.Getuid())
	f.b.mu.Unlock()
	if !ok {
		t.Fatal("remote not mapped")
	}
	f.removeRemote()
	p := &manifest.Project{Root: "remote:mac-dev:/p", Cloudflare: json.RawMessage(cfDeployScope)}
	r := f.b.cfTokenOp(context.Background(), audit.Caller{UID: os.Getuid(), Remote: "mac-dev"}, entry, rpc.Req{Op: "cf-token", Reason: "example reason"}, p)
	if r.Word != "unsupported" || r.Detail != "remote machine not configured" || r.OK {
		t.Fatalf("response %+v", r)
	}
	if n := cfPosts(fake); n != 0 {
		t.Fatalf("%d mints for a removed remote", n)
	}
}

func wantOK(t *testing.T, r rpc.Resp) {
	t.Helper()
	if !r.OK {
		t.Fatalf("want OK, got %s: %s", r.Word, r.Detail)
	}
}

type loggedEvent struct {
	Type, Word, Result, Tier, Detail string
}

// eventsOfAll reads every event of typ from the audit log, refusals
// included (eventsOf sees only decisions and serves).
func eventsOfAll(t *testing.T, f *fixture, typ string) []loggedEvent {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(f.dir, "audit", "*"))
	var out []loggedEvent
	for _, p := range files {
		// decisions and serves files hold copies of audit.jsonl lines.
		if base := filepath.Base(p); strings.HasPrefix(base, "decisions") || strings.HasPrefix(base, "serves") {
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range bytes.Split(data, []byte("\n")) {
			var e loggedEvent
			if json.Unmarshal(line, &e) == nil && e.Type == typ {
				out = append(out, e)
			}
		}
	}
	return out
}

// A remote removed while its mint is in flight is not served the token.
func TestCFTokenRemoteRevokedDuringMint(t *testing.T) {
	f, fake, _ := cfScopeFixture(t, cfDeployScope)
	mapRemote(t, f)
	call := func() rpc.Resp {
		mf, err := os.Open(f.manifest)
		if err != nil {
			t.Fatal(err)
		}
		defer mf.Close()
		r, _ := f.b.Handle(context.Background(), audit.Caller{UID: os.Getuid()}, rpc.Req{
			Op: "cf-token", ProjectLabel: "/p", Reason: "example reason",
		}, mf)
		return r
	}
	wantWord(t, call(), "not_approved")
	approveCF(t, f, cfRows(f)[0])
	f.arm()
	fake.SetCreateHook(func() { f.removeRemote() })
	r := call()
	if r.OK || r.Word != "unsupported" || r.Detail != "remote machine not configured" || len(r.Values) != 0 {
		t.Fatalf("response ok=%v word=%s detail=%s values=%d", r.OK, r.Word, r.Detail, len(r.Values))
	}
	if n := cfPosts(fake); n != 1 {
		t.Fatalf("%d mints, want the one in flight", n)
	}
}

// eventually polls cond for up to five seconds.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func lockOp(f *fixture, what ...string) rpc.Resp { return f.send(rpc.Req{Op: "lock", Args: what}) }

// mintedFixture is cfApprovedFixture, armed, with one daily token served.
func mintedFixture(t *testing.T) (*fixture, *cffake.Server, string) {
	t.Helper()
	f, fake := cfApprovedFixture(t)
	f.arm()
	r := cfToken(f)
	wantOK(t, r)
	live := fake.Live()
	if len(live) != 1 {
		t.Fatalf("live = %+v", live)
	}
	return f, fake, live[0].ID
}

func wantCFDeleted(t *testing.T, f *fixture, fake *cffake.Server, id string) {
	t.Helper()
	eventually(t, "the token was not deleted at Cloudflare", func() bool { return len(fake.Live()) == 0 })
	eventually(t, "the record stayed", func() bool { return len(f.b.store.CF().Tokens) == 0 })
	eventually(t, "no cf-delete for "+id, func() bool {
		for _, e := range eventsOf(t, f, "cf-delete") {
			if e.CF != nil && e.CF.TokenID == id && e.Result == "ok" {
				return true
			}
		}
		return false
	})
}

// Lock arm deletes the daily token with no pass run by hand: the lock
// kicks the cf worker (ruling F15).
func TestLockArmDeletesDaily(t *testing.T) {
	f, fake, id := mintedFixture(t)
	wantOK(t, lockOp(f, "arm"))
	wantCFDeleted(t, f, fake, id)
	eventually(t, "the minter stayed in memory", func() bool { return !f.b.cf.Loaded("main") })
}

func TestLockAllDeletes(t *testing.T) {
	f, fake, id := mintedFixture(t)
	wantOK(t, lockOp(f))
	wantCFDeleted(t, f, fake, id)
}

// lock cf deletes every daily token before it answers and leaves the arm on;
// the project mints again only after the next arm epoch.
func TestLockCF(t *testing.T) {
	f, fake, id := mintedFixture(t)
	wantOK(t, lockOp(f, "cf"))
	if live := fake.Live(); len(live) != 0 {
		t.Fatalf("live after lock cf: %+v", live)
	}
	wantCFDeleted(t, f, fake, id)
	if !f.b.grants.Armed() {
		t.Fatal("lock cf ended the daily arm")
	}
	wantWord(t, cfToken(f), "locked")
	if cfPosts(fake) != 1 {
		t.Fatal("lock cf did not stop the next mint")
	}
	var found bool
	for _, e := range eventsOf(t, f, "lock") {
		if e.Tier == "cf" && e.Caller != nil {
			found = true
		}
	}
	if !found {
		t.Fatal("no lock event with tier cf")
	}
	// Lock arm and re-arm: a new epoch mints again.
	wantOK(t, lockOp(f, "arm"))
	f.arm()
	wantOK(t, cfToken(f))
}

// The lock cf deletes run without b.mu: a slow Cloudflare must not stall
// other clients.
func TestLockCFRunsWithoutBrokerLock(t *testing.T) {
	f, _, _ := mintedFixture(t)
	g := &gatedDelete{Client: f.b.cfAPI, b: f.b}
	f.b.cfAPI = g
	wantOK(t, lockOp(f, "cf"))
	if !g.called || !g.muWasFree {
		t.Fatalf("delete called %v, b.mu free %v", g.called, g.muWasFree)
	}
}

type gatedDelete struct {
	cfapi.Client
	b                 *broker
	called, muWasFree bool
}

func (g *gatedDelete) Delete(ctx context.Context, m cfapi.Minter, id string) error {
	g.called = true
	if g.b.mu.TryLock() {
		g.muWasFree = true
		g.b.mu.Unlock()
	}
	return g.Client.Delete(ctx, m, id)
}

func TestLockCFWithoutCloudflare(t *testing.T) {
	f := newFixture(t)
	wantWord(t, lockOp(f, "cf"), "not_found")
}

// restartCF restarts the broker over the same state and points the new
// broker's Cloudflare client at fake.
func restartCF(f *fixture, fake *cffake.Server) {
	f.stop()
	f.start()
	f.b.cfAPI = cfapi.NewHTTP(fake.URL(), nil)
}

func createRawCF(t *testing.T, fake *cffake.Server, minter, name string) string {
	t.Helper()
	tok, err := cfapi.NewHTTP(fake.URL(), nil).Create(context.Background(),
		cfapi.Minter{Name: "main", Kind: cfapi.KindAccount, AccountID: cfTestAccount, Token: []byte(minter)},
		cfapi.TokenSpec{Name: name, ExpiresOn: time.Now().Add(time.Hour), Policies: fake.Live()[0].Policies})
	if err != nil {
		t.Fatal(err)
	}
	return tok.ID
}

func TestCleanupAtStartup(t *testing.T) {
	f, fake, id := mintedFixture(t)
	minter := string(sealedMinter(t, f))
	orphan := createRawCF(t, fake, minter, "opgate host-a x daily 2026-12-08")
	stored := createRawCF(t, fake, minter, "opgate host-a x stored 2026-12-08")
	restartCF(f, fake)
	if len(f.b.store.CF().Tokens) != 1 {
		t.Fatal("the record did not survive the restart")
	}
	f.b.cfStartupCleanup()
	// The record and the orphan go; the stored-mode token stays.
	eventually(t, "cleanup kept tokens it should delete", func() bool {
		live := fake.Live()
		return len(live) == 1 && live[0].ID == stored && len(f.b.store.CF().Tokens) == 0
	})
	eventually(t, "no cf-delete events for the record and the orphan", func() bool {
		deleted := map[string]bool{}
		for _, e := range eventsOf(t, f, "cf-delete") {
			if e.CF != nil && e.Result == "ok" {
				deleted[e.CF.TokenID] = true
			}
		}
		return deleted[id] && deleted[orphan] && len(deleted) == 2
	})
	eventually(t, "the seal or the minter stayed open after cleanup", func() bool {
		f.b.mu.Lock()
		defer f.b.mu.Unlock()
		return !f.b.seal.Unlocked() && !f.b.cf.Loaded("main")
	})
}

// sealedMinter reads the enrolled minter back, for a test that needs to
// create tokens out of band.
func sealedMinter(t *testing.T, f *fixture) []byte {
	t.Helper()
	f.b.mu.Lock()
	defer f.b.mu.Unlock()
	if err := f.b.seal.Unlock(nil, ""); err != nil {
		t.Fatal(err)
	}
	defer f.b.seal.Lock()
	v, err := f.b.seal.Get(cfmint.SealName("main"))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// Under require_prf the seal cannot open at startup: the leftovers stay
// until the next approval opens it.
func TestCleanupDeferredUnderPRF(t *testing.T) {
	f, fake, id := mintedFixture(t)
	key := f.key()
	prf := bytes.Repeat([]byte{0x44}, 32)
	prfOnly(t, f, key, prf)
	restartCF(f, fake)
	f.b.cfStartupCleanup()
	time.Sleep(100 * time.Millisecond)
	if len(fake.Live()) != 1 || len(f.b.store.CF().Tokens) != 1 || f.b.seal.Unlocked() {
		t.Fatal("cleanup ran, or the seal opened, without an approval under require_prf")
	}
	if n := f.b.cf.AwaitingCleanup(); n != 1 {
		t.Fatalf("AwaitingCleanup = %d", n)
	}
	f.approve(key, map[string]any{"arm": "1h"}, prf)
	wantCFDeleted(t, f, fake, id)
}

// statusAs sends "status" as the remote caller mapRemote set up (the test
// process's UID, mapped to a remote by the daemon's UID).
func statusAs(t *testing.T, f *fixture) rpc.Resp {
	t.Helper()
	mf, err := os.Open(f.manifest)
	if err != nil {
		t.Fatal(err)
	}
	defer mf.Close()
	r, _ := f.b.Handle(context.Background(), audit.Caller{UID: os.Getuid()}, rpc.Req{Op: "status"}, mf)
	return r
}

// A caller sees its own origin's tokens, never another's; a broker with no
// minter reports nothing.
func TestStatusCFOrigin(t *testing.T) {
	f := newFixture(t)
	if r := f.send(rpc.Req{Op: "status"}); r.CFConfigured || len(r.CF) != 0 {
		t.Fatalf("no minter configured: %+v", r)
	}
	// A [cloudflare] section with no minter is the same as none: no status
	// line, and "lock cf" is an unknown target that sets no lock.
	putFile(t, f.items, "[cloudflare]\nhost_label = \"host-a\"\n", 0600)
	f.stop()
	f.start()
	if r := f.send(rpc.Req{Op: "status"}); r.CFConfigured || len(r.CF) != 0 {
		t.Fatalf("section without minters: %+v", r)
	}
	f.arm()
	wantWord(t, lockOp(f, "cf"), "not_found")
	if n := len(eventsOf(t, f, "lock")) + len(eventsOfAll(t, f, "lock-noop")); n != 0 {
		t.Fatalf("%d lock events for lock cf with no minter", n)
	}
	f, _, _ = cfFixture(t)
	if r := f.send(rpc.Req{Op: "status"}); !r.CFConfigured || len(r.CF) != 0 {
		t.Fatalf("configured, no tokens: %+v", r)
	}
	f.arm()
	_, epoch, all := f.b.grants.ArmState()
	exp := time.Now().Add(time.Hour).Truncate(time.Second)
	for _, tok := range []store.CFToken{
		{ID: "t-local", Minter: "main", Project: "/example", Mode: "daily", ArmEpoch: epoch, AllEpoch: all, Expires: exp},
		{ID: "t-change", Minter: "main", Project: "/example", Change: "chg-1", Mode: "change", AllEpoch: all, Expires: exp},
		{ID: "t-remote", Minter: "main", Project: "remote:mac-dev:/p", Origin: "mac-dev", Mode: "daily", ArmEpoch: epoch, AllEpoch: all, Expires: exp},
		// Replaced and awaiting deletion: not live.
		{ID: "t-old", Minter: "main", Project: "/old", Mode: "daily", ArmEpoch: epoch, AllEpoch: all, Expires: exp, GraceUntil: exp},
		{ID: "t-del", Minter: "main", Project: "/del", Mode: "daily", ArmEpoch: epoch, AllEpoch: all, Expires: exp, Deleting: true},
	} {
		addCFToken(t, f, tok)
	}
	local := f.send(rpc.Req{Op: "status"})
	if len(local.CF) != 2 || local.CF[0].Kind != "daily" || local.CF[0].Project != "/example" || local.CF[1].Kind != "change" || local.CF[1].Change != "chg-1" ||
		!local.CF[0].Expires.Equal(exp) {
		t.Fatalf("local status: %+v", local.CF)
	}
	mapRemote(t, f)
	remote := statusAs(t, f)
	if !remote.CFConfigured || len(remote.CF) != 1 || remote.CF[0].Project != "/p" {
		t.Fatalf("remote status: %+v", remote.CF)
	}
}

// An armed lock cf is a real lock even with no token to delete: it stops
// the next mint, so it is logged as a lock, not a no-op.
func TestLockCFArmedNoTokensLogsLock(t *testing.T) {
	f, _ := cfApprovedFixture(t)
	f.arm()
	wantOK(t, lockOp(f, "cf"))
	if n := len(eventsOf(t, f, "lock")); n != 1 {
		t.Fatalf("%d lock events, want 1", n)
	}
	if n := len(eventsOfAll(t, f, "lock-noop")); n != 0 {
		t.Fatalf("%d lock-noop events", n)
	}
	wantWord(t, cfToken(f), "locked")
}

// The page's Lock deletes the one token it names, leaves the others, and
// runs while another goroutine holds b.mu (ruling F14).
func TestPageLockCFRecord(t *testing.T) {
	f, fake, id := mintedFixture(t)
	addCFToken(t, f, store.CFToken{ID: "other", Minter: "main", Project: "/other", Mode: "daily",
		Expires: time.Now().Add(time.Hour)})
	f.b.mu.Lock()
	err := f.b.cfPageLock(id)
	f.b.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if live := fake.Live(); len(live) != 0 {
		t.Fatalf("live after page lock: %+v", live)
	}
	recs := f.b.store.CF().Tokens
	if len(recs) != 1 || recs[0].ID != "other" {
		t.Fatalf("records = %+v", recs)
	}
	var ce *cfmint.Error
	if err := f.b.cfPageLock("missing"); !errors.As(err, &ce) || ce.Word != "not_found" {
		t.Fatalf("unknown record: %v", err)
	}
}

// A lock cf whose delete Cloudflare refuses is logged as a failed lock,
// like the page's failed web-lock, and still answers with an error.
func TestLockCFFailureLoggedFailed(t *testing.T) {
	f, fake, _ := mintedFixture(t)
	fake.FailNextMethod("DELETE", 20, 500)
	if r := lockOp(f, "cf"); r.OK {
		t.Fatalf("lock cf with failing deletes answered ok: %+v", r)
	}
	var found bool
	for _, e := range eventsOfAll(t, f, "lock") {
		if e.Tier == "cf" {
			found = true
			if e.Result != "failed" || e.Detail == "" {
				t.Fatalf("lock event: result %q detail %q", e.Result, e.Detail)
			}
		}
	}
	if !found {
		t.Fatal("no lock event with tier cf")
	}
}

// cfItems is cfFixture's items.toml with main's account and the minters
// given; other is the user minter.
func cfItems(mainAccount string, withMain, withOther bool) string {
	out := "[cloudflare]\nhost_label = \"host-a\"\n"
	if withMain {
		out += "[cloudflare.minter.main]\nkind = \"account\"\nlabel = \"Cloudflare: main\"\naccount_id = \"" + mainAccount + "\"\n"
	}
	if withOther {
		out += "[cloudflare.minter.other]\nkind = \"user\"\nlabel = \"Cloudflare: user\"\n"
	}
	return out
}

func reloadCF(f *fixture) error {
	return f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil })
}

// A reload may not take away or re-point a minter that a token record, an
// approval, a change or a stored item still names: those are deleted
// through it. The broker keeps the old config.
func TestReloadRefusesMinterInUse(t *testing.T) {
	f, fake, id := mintedFixture(t)
	for name, items := range map[string]string{
		"removed":         cfItems(cfTestAccount, false, true),
		"account changed": cfItems(cfOtherAccount, true, true),
	} {
		putFile(t, f.items, items, 0600)
		err := reloadCF(f)
		if err == nil || !strings.Contains(err.Error(), `"main"`) || !strings.Contains(err.Error(), "revoke or lock") {
			t.Fatalf("%s: reload = %v", name, err)
		}
		f.b.mu.Lock()
		mc := f.b.items.Cloudflare.Minters["main"]
		f.b.mu.Unlock()
		if mc.AccountID != cfTestAccount || f.b.cfCfg.Load().Minters["main"].AccountID != cfTestAccount {
			t.Fatalf("%s: the new config was taken: %+v", name, mc)
		}
	}
	// The token is still served and deleted through the old minter.
	wantOK(t, cfToken(f))
	wantOK(t, lockOp(f, "cf"))
	wantCFDeleted(t, f, fake, id)
	// With the token gone the approval still names main: still refused.
	putFile(t, f.items, cfItems(cfTestAccount, false, true), 0600)
	if err := reloadCF(f); err == nil {
		t.Fatal("reload removed a minter an approval names")
	}
}

func TestReloadRemovesUnusedMinter(t *testing.T) {
	f, _, _ := cfFixture(t)
	putFile(t, f.items, cfItems(cfTestAccount, true, false), 0600)
	if err := reloadCF(f); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.b.cfCfg.Load().Minters["other"]; ok {
		t.Fatal("the removed minter is still configured")
	}
}

// A locked per-change request with no token strands nothing: it does not
// hold its minter in the config until its Until. An unlocked one does.
func TestReloadRemovesMinterOfLockedChange(t *testing.T) {
	f, _, _ := cfFixture(t)
	addChange := func(locked bool) {
		if err := f.b.store.UpdateCF(func(s *store.CFState) error {
			s.Changes = []store.CFChange{{ID: "example-change", Project: "/example", Minter: "other",
				ApprovedAt: time.Now(), Until: time.Now().Add(12 * time.Hour), Locked: locked}}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	addChange(false)
	putFile(t, f.items, cfItems(cfTestAccount, true, false), 0600)
	if err := reloadCF(f); err == nil || !strings.Contains(err.Error(), "change") {
		t.Fatalf("reload with an unlocked change = %v", err)
	}
	addChange(true)
	if err := reloadCF(f); err != nil {
		t.Fatalf("reload with a locked, token-less change = %v", err)
	}
	if _, ok := f.b.cfCfg.Load().Minters["other"]; ok {
		t.Fatal("the removed minter is still configured")
	}
}

// pageStateBody is the page's /api/state as the owner's node sees it.
func pageStateBody(t *testing.T, f *fixture) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "https://"+testHost+"/api/state", nil)
	req.RemoteAddr = "100.64.0.9:41000"
	w := httptest.NewRecorder()
	f.b.page.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("state: %d %s", w.Code, w.Body.String())
	}
	return w.Body.String()
}

type missingMinterState struct {
	CFMissingMinters []struct {
		Minter, Problem, Uses string
		Tokens                int
	} `json:"cfMissingMinters"`
}

func missingMinters(t *testing.T, f *fixture) missingMinterState {
	t.Helper()
	var st missingMinterState
	if err := json.Unmarshal([]byte(pageStateBody(t, f)), &st); err != nil {
		t.Fatal(err)
	}
	return st
}

// minterMissingEvents is every cf-minter-missing event, by minter.
func minterMissingEvents(t *testing.T, f *fixture) map[string]audit.Event {
	t.Helper()
	out := map[string]audit.Event{}
	for _, e := range eventsOf(t, f, "cf-minter-missing") {
		if e.CF == nil {
			t.Fatalf("cf-minter-missing without a minter: %+v", e)
		}
		out[e.CF.Minter] = e
	}
	return out
}

// A broker that starts with a config missing a minter its records name
// keeps the records, logs the minter once and shows it on the page, even
// with no [cloudflare] section left at all.
func TestStartupFlagsRemovedMinter(t *testing.T) {
	for name, items := range map[string]string{
		"minter removed":  cfItems(cfTestAccount, false, true),
		"section removed": "",
	} {
		t.Run(name, func(t *testing.T) {
			f, fake, id := mintedFixture(t)
			putFile(t, f.items, items, 0600)
			restartCF(f, fake)
			f.b.cfFlagMinters()
			f.b.cfStartupCleanup()
			events := minterMissingEvents(t, f)
			e, ok := events["main"]
			if !ok || len(events) != 1 || e.Result != "flagged" || !strings.Contains(e.Detail, "1 token") || !strings.Contains(e.Detail, "1 approved scope") {
				t.Fatalf("cf-minter-missing events: %+v", events)
			}
			st := missingMinters(t, f)
			if len(st.CFMissingMinters) != 1 || st.CFMissingMinters[0].Minter != "main" || st.CFMissingMinters[0].Problem != "missing" {
				t.Fatalf("page: %+v", st)
			}
			time.Sleep(100 * time.Millisecond)
			cf := f.b.store.CF()
			if len(cf.Tokens) != 1 || cf.Tokens[0].ID != id || len(cf.Scopes) != 1 || len(fake.Live()) != 1 {
				t.Fatalf("records or the token went: tokens %d scopes %d live %d", len(cf.Tokens), len(cf.Scopes), len(fake.Live()))
			}
			if strings.Contains(e.Detail, cfTestAccount) {
				t.Fatal("the account ID reached the audit detail")
			}
		})
	}
}

// A broker that starts with an account minter moved to another account
// sends no delete for the tokens made in the old one: the new account would
// answer not found, which counts as deleted, and the records would go.
func TestStartupFlagsRepointedMinter(t *testing.T) {
	f, fake, id := mintedFixture(t)
	putFile(t, f.items, cfItems(cfOtherAccount, true, true), 0600)
	restartCF(f, fake)
	f.b.cfFlagMinters()
	f.b.cfStartupCleanup()
	events := minterMissingEvents(t, f)
	if e, ok := events["main"]; !ok || len(events) != 1 || !strings.Contains(e.Detail, "another kind or account") {
		t.Fatalf("cf-minter-missing events: %+v", events)
	}
	st := missingMinters(t, f)
	if len(st.CFMissingMinters) != 1 || st.CFMissingMinters[0].Problem != "changed" || st.CFMissingMinters[0].Tokens != 1 {
		t.Fatalf("page: %+v", st)
	}
	// The pass and a lock both try the delete; neither reaches Cloudflare.
	eventually(t, "the minter was not loaded for cleanup", func() bool { return f.b.cf.Loaded("main") })
	time.Sleep(100 * time.Millisecond)
	_ = lockOp(f, "cf")
	if n := fake.Calls("DELETE", "/"); n != 0 {
		t.Fatalf("%d deletes reached Cloudflare", n)
	}
	cf := f.b.store.CF()
	if len(cf.Tokens) != 1 || cf.Tokens[0].ID != id || len(cf.Scopes) != 1 || len(fake.Live()) != 1 {
		t.Fatalf("records or the token went: tokens %d scopes %d live %d", len(cf.Tokens), len(cf.Scopes), len(fake.Live()))
	}
}

func TestStartupCleanConfigFlagsNothing(t *testing.T) {
	f, fake, id := mintedFixture(t)
	restartCF(f, fake)
	f.b.cfFlagMinters()
	f.b.cfStartupCleanup()
	wantCFDeleted(t, f, fake, id)
	if events := minterMissingEvents(t, f); len(events) != 0 {
		t.Fatalf("cf-minter-missing events: %+v", events)
	}
	if st := missingMinters(t, f); len(st.CFMissingMinters) != 0 {
		t.Fatalf("page: %+v", st)
	}
}

// An approval made for one account never mints in another: a daily token
// for an approval whose account is not the minter's now is refused.
func TestDailyMintRefusedAfterAccountChange(t *testing.T) {
	f, fake := cfApprovedFixture(t)
	if err := f.b.store.UpdateCF(func(s *store.CFState) error { s.Scopes[0].AccountID = "old-account"; return nil }); err != nil {
		t.Fatal(err)
	}
	f.arm()
	r := cfToken(f)
	wantWord(t, r, "mint_failed")
	if !strings.Contains(r.Detail, "main") || !strings.Contains(r.Detail, "account changed") || !strings.Contains(r.Detail, "approve it again") {
		t.Fatalf("detail %q", r.Detail)
	}
	if n := fake.Calls("POST", "/"); n != 0 {
		t.Fatalf("%d creates reached Cloudflare", n)
	}
}

// movedStart mints a daily token, restarts the broker with items (which
// keeps the records but changes main), and runs the startup steps.
func movedStart(t *testing.T, items string, edit func(*store.CFState)) (*fixture, *cffake.Server, string) {
	t.Helper()
	f, fake, id := mintedFixture(t)
	if edit != nil {
		if err := f.b.store.UpdateCF(func(s *store.CFState) error { edit(s); return nil }); err != nil {
			t.Fatal(err)
		}
	}
	putFile(t, f.items, items, 0600)
	restartCF(f, fake)
	f.b.cfFlagMinters()
	f.b.cfStartupCleanup()
	return f, fake, id
}

// After a start with main moved to another account, reloading with the
// account its records were made in is allowed, and their deletes go out.
func TestReloadRestoresMovedMinter(t *testing.T) {
	f, fake, id := movedStart(t, cfItems(cfOtherAccount, true, true), nil)
	eventually(t, "the minter was not loaded for cleanup", func() bool { return f.b.cf.Loaded("main") })
	putFile(t, f.items, cfItems(cfTestAccount, true, true), 0600)
	if err := reloadCF(f); err != nil {
		t.Fatalf("reload restoring the account = %v", err)
	}
	if st := missingMinters(t, f); len(st.CFMissingMinters) != 0 {
		t.Fatalf("page still flags: %+v", st)
	}
	// The startup check's failed delete is waiting for its retry; the
	// owner's lock retries it at once.
	if err := f.b.cfPageLock(""); err != nil {
		t.Fatalf("page lock = %v", err)
	}
	wantCFDeleted(t, f, fake, id)
}

// Moving a minter on reload is still refused while records name the
// account it has now.
func TestReloadRefusesMoveAwayFromRecords(t *testing.T) {
	f, _, _ := mintedFixture(t)
	putFile(t, f.items, cfItems(cfOtherAccount, true, true), 0600)
	if err := reloadCF(f); err == nil {
		t.Fatal("reload moved a minter its token was made in")
	}
}

// A record whose minter is gone, or now reaches another account, is
// dropped without a delete once Cloudflare has ended it at its expiry.
func TestEndedRecordDroppedWithoutDelete(t *testing.T) {
	past := func(s *store.CFState) { s.Tokens[0].Expires = time.Now().Add(-cfmint.DropMargin - time.Minute) }
	for name, items := range map[string]string{
		"minter removed":  cfItems(cfTestAccount, false, true),
		"section removed": "",
		"account moved":   cfItems(cfOtherAccount, true, true),
	} {
		t.Run(name, func(t *testing.T) {
			f, fake, id := movedStart(t, items, past)
			f.b.cf.Reconcile(context.Background())
			eventually(t, "the ended record stayed", func() bool { return len(f.b.store.CF().Tokens) == 0 })
			var dropped bool
			for _, e := range eventsOf(t, f, "cf-delete") {
				if e.CF != nil && e.CF.TokenID == id && e.Result == "dropped" {
					dropped = true
				}
			}
			if !dropped {
				t.Fatal("no dropped cf-delete event")
			}
			if n := fake.Calls("DELETE", "/"); n != 0 {
				t.Fatalf("%d deletes reached Cloudflare", n)
			}
		})
	}
}

// A minter whose kind changed at startup is flagged, and its tokens are not
// deleted through the user-token path.
func TestStartupFlagsKindChange(t *testing.T) {
	items := "[cloudflare]\nhost_label = \"host-a\"\n[cloudflare.minter.main]\nkind = \"user\"\nlabel = \"Cloudflare: main\"\n"
	f, fake, id := movedStart(t, items, nil)
	if e, ok := minterMissingEvents(t, f)["main"]; !ok || !strings.Contains(e.Detail, "1 token") {
		t.Fatalf("events: %+v", minterMissingEvents(t, f))
	}
	eventually(t, "the minter was not loaded for cleanup", func() bool { return f.b.cf.Loaded("main") })
	time.Sleep(100 * time.Millisecond)
	_ = lockOp(f, "cf")
	if n := fake.Calls("DELETE", "/"); n != 0 {
		t.Fatalf("%d deletes reached Cloudflare", n)
	}
	if cf := f.b.store.CF(); len(cf.Tokens) != 1 || cf.Tokens[0].ID != id {
		t.Fatalf("tokens: %+v", cf.Tokens)
	}
}

// A record from before MinterKind and Account gets them at startup from
// its approval, so the guard holds after the approval is revoked.
func TestStartupBackfillsLegacyToken(t *testing.T) {
	legacy := func(s *store.CFState) { s.Tokens[0].MinterKind, s.Tokens[0].Account = "", "" }
	f, fake, id := movedStart(t, cfItems(cfOtherAccount, true, true), legacy)
	tok := f.b.store.CF().Tokens[0]
	if tok.ID != id || tok.MinterKind != "account" || tok.Account != cfTestAccount {
		t.Fatalf("not backfilled: kind %q, account set %v", tok.MinterKind, tok.Account != "")
	}
	if err := f.b.store.UpdateCF(func(s *store.CFState) error { s.Scopes = nil; return nil }); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the minter was not loaded for cleanup", func() bool { return f.b.cf.Loaded("main") })
	_ = lockOp(f, "cf")
	if n := fake.Calls("DELETE", "/"); n != 0 {
		t.Fatalf("%d deletes reached Cloudflare", n)
	}
	if len(f.b.store.CF().Tokens) != 1 {
		t.Fatal("the record went")
	}
}

// While the daily arm is on, the first "lock cf" stops daily mints until the
// next arm and is a decision. Repeats change nothing, so they are rate-limited
// lock-noop events and never reach decisions.jsonl.
func TestLockCFRepeatsWhileArmedAreNoops(t *testing.T) {
	f, _, _ := cfFixture(t)
	f.arm()
	cfLocks := func() int {
		n := 0
		for _, e := range eventsOf(t, f, "lock") {
			if e.Tier == "cf" {
				n++
			}
		}
		return n
	}
	before := cfLocks()
	for range 200 {
		wantOK(t, lockOp(f, "cf"))
	}
	if got := cfLocks() - before; got != 1 {
		t.Fatalf("200 lock cf calls while armed wrote %d lock decisions, want 1", got)
	}
	if len(eventsOfAll(t, f, "lock-noop")) == 0 {
		t.Fatal("repeated locks left no lock-noop record")
	}
	// A new arm starts mints again, so the next lock cf is a decision again.
	wantOK(t, lockOp(f, "arm"))
	f.arm()
	wantOK(t, lockOp(f, "cf"))
	if got := cfLocks() - before; got != 2 {
		t.Fatalf("lock cf after a new arm: %d lock decisions in all, want 2", got)
	}
}

// A lock whose deletes fail ends the tokens and is a decision; repeats only
// retry the deletes, answer the same error and stay out of decisions.jsonl.
func TestLockCFFailedRepeatsAreNoops(t *testing.T) {
	f, fake, _ := mintedFixture(t)
	fake.FailNextMethod("DELETE", 1000, 500)
	cfLocks := func() int {
		n := 0
		for _, e := range eventsOf(t, f, "lock") {
			if e.Tier == "cf" {
				n++
			}
		}
		return n
	}
	before, deletes := cfLocks(), len(eventsOf(t, f, "cf-delete"))
	wantWord(t, lockOp(f, "cf"), "unavailable")
	calls := fake.Calls("DELETE", "")
	for range 19 {
		r := lockOp(f, "cf")
		wantWord(t, r, "unavailable")
		if !strings.Contains(r.Detail, "1 Cloudflare token") {
			t.Fatalf("repeat lock detail %q", r.Detail)
		}
	}
	if got := cfLocks() - before; got != 1 {
		t.Fatalf("20 failing lock cf calls wrote %d lock decisions, want 1", got)
	}
	// The pass retries a failed delete on its own schedule; a repeated lock
	// neither calls Cloudflare again nor records another failed delete.
	if got := len(eventsOf(t, f, "cf-delete")) - deletes; got != 1 {
		t.Fatalf("20 failing lock cf calls recorded %d cf-delete events, want 1", got)
	}
	if got := fake.Calls("DELETE", ""); got != calls {
		t.Fatalf("repeat locks made %d more DELETE calls", got-calls)
	}
}

// The owner's page lock, like shutdown, retries a delete that failed less
// than a minute ago; an agent's lock cf leaves it to the pass.
func TestOwnerLockRetriesFailedDeleteAtOnce(t *testing.T) {
	f, fake, id := mintedFixture(t)
	fake.FailNextMethod("DELETE", 1, 500)
	wantWord(t, lockOp(f, "cf"), "unavailable")
	calls := fake.Calls("DELETE", "")
	wantWord(t, lockOp(f, "cf"), "unavailable")
	if fake.Calls("DELETE", "") != calls {
		t.Fatal("a repeated lock cf retried the delete at once")
	}
	if err := f.b.cfPageLock(""); err != nil {
		t.Fatalf("page lock = %v", err)
	}
	wantCFDeleted(t, f, fake, id)
}

// After a restart under require_prf the minter is not in memory, so a token
// served before the restart cannot be deleted until the seal opens. lock cf
// and the page's lock say so, with the count, instead of answering ok.
func TestLockCFAfterRestartReportsWaitingTokens(t *testing.T) {
	f, fake, _ := mintedFixture(t)
	prfOnly(t, f, f.key(), bytes.Repeat([]byte{0x44}, 32))
	restartCF(f, fake)
	f.b.cfStartupCleanup()
	r := lockOp(f, "cf")
	wantWord(t, r, "unavailable")
	if !strings.Contains(r.Detail, "1 Cloudflare token") || !strings.Contains(r.Detail, "seal") {
		t.Fatalf("lock cf detail %q", r.Detail)
	}
	if err := f.b.cfPageLock(""); err == nil {
		t.Fatal("page lock answered ok with a token still live at Cloudflare")
	}
	if len(fake.Live()) != 1 {
		t.Fatalf("live tokens %d", len(fake.Live()))
	}
	for _, e := range eventsOf(t, f, "lock") {
		if e.Tier == "cf" && e.Result == "ok" {
			t.Fatalf("lock recorded as ok: %+v", e)
		}
	}
	if st := f.send(rpc.Req{Op: "status"}); st.CFCleanup != 1 {
		t.Fatalf("status cleanup count %d", st.CFCleanup)
	}
}

// lock all deletes the daily and per-change tokens before it answers, as
// lock cf does.
func TestLockAllDeletesCFTokensBeforeAnswering(t *testing.T) {
	f, fake, _ := mintedFixture(t)
	wantOK(t, lockOp(f))
	if n := len(fake.Live()); n != 0 {
		t.Fatalf("%d tokens still live when lock all answered", n)
	}
}

// A Cloudflare token leaves only with its cf-serve record written, as a
// secret or a signature does. The minted token stays recorded, so the next
// request after the log recovers is served it without a new mint.
func TestCFServeNeedsAuditRecord(t *testing.T) {
	f, fake := cfApprovedFixture(t)
	f.arm()
	real := f.b.auditWriter()
	f.b.mu.Lock()
	f.b.setWriteAudit(func(e audit.Event) error {
		if e.Type == "cf-serve" {
			return errors.New("example: disk full")
		}
		return real(e)
	})
	f.b.mu.Unlock()
	r := cfToken(f)
	if r.OK || len(r.Values) != 0 {
		t.Fatalf("token served without its audit record: ok=%v values=%d", r.OK, len(r.Values))
	}
	wantWord(t, r, "internal")
	f.b.mu.Lock()
	f.b.setWriteAudit(real)
	f.b.mu.Unlock()
	wantOK(t, cfToken(f))
	if n := len(fake.Live()); n != 1 {
		t.Fatalf("%d live tokens after the retry, want the first one reused", n)
	}
}
