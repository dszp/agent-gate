package daemon

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/approve"
	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/ghapi"
	"github.com/dszp/agent-gate/broker/internal/ghapi/ghfake"
	"github.com/dszp/agent-gate/broker/internal/ghmint"
	"github.com/dszp/agent-gate/broker/internal/ghscope"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/store"
)

const (
	ghClientID     = "Iv1.0000000000example"
	ghInstID       = 12345678
	ghAccount      = "example-org"
	ghOtherAccount = "example-user"
	ghRepo         = "example-repo"
	// Every token the fake issues starts with this; no audit or state file
	// may ever hold it.
	ghTokenPrefix = "ghs_fake_"

	ghProjectScope = `{"minter":"personal","repositories":["example-repo"],"permissions":{"contents":"write","pull_requests":"write"}}`
	ghChangeScope  = `{"repositories":["example-repo"],"permissions":{"contents":"write","workflows":"write"}}`

	ghItems = `[github.minter.personal]
label = "GitHub: example org"
client_id = "` + ghClientID + `"
installation_id = 12345678
account = "` + ghAccount + `"
account_type = "Organization"
[github.minter.other]
label = "GitHub: example user"
client_id = "Iv1.0000000000other"
installation_id = 87654321
account = "` + ghOtherAccount + `"
account_type = "User"
`
)

var (
	ghKeyOnce sync.Once
	ghKey     *rsa.PrivateKey
)

// ghTestKey is one RSA app key for the whole package: generating one is slow.
func ghTestKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	ghKeyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		ghKey = k
	})
	return ghKey
}

func ghPKCS1(t *testing.T) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(ghTestKey(t))})
}

func ghPKCS8(t *testing.T) []byte {
	der, err := x509.MarshalPKCS8PrivateKey(ghTestKey(t))
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// ghFixture is a fixture whose items.toml configures GitHub minters
// "personal" (an organization) and "other" (a user), with the GitHub client
// pointed at a fake that knows the personal minter's app.
func ghFixture(t *testing.T) (*fixture, *ghfake.Server) {
	t.Helper()
	return ghFixtureRepos(t)
}

// ghFixtureRepos is ghFixture whose installation also grants extra
// repositories.
func ghFixtureRepos(t *testing.T, extra ...string) (*fixture, *ghfake.Server) {
	t.Helper()
	f := newFixture(t)
	putFile(t, f.items, ghItems, 0600)
	f.stop()
	f.start()
	fake := ghfake.New(t)
	fake.AddApp(ghClientID, &ghTestKey(t).PublicKey, ghapi.Installation{ID: ghInstID, Account: ghAccount, AccountType: "Organization",
		Permissions:         map[string]string{"contents": "write", "pull_requests": "write", "issues": "write", "workflows": "write", "metadata": "read"},
		RepositorySelection: "selected"}, append([]string{ghRepo, "other-repo", "new-repo"}, extra...)...)
	f.b.ghAPI = ghapi.NewHTTP(fake.URL(), nil)
	return f, fake
}

// ghEnrol seals the personal minter's key and the revocation key pair, as
// an enrolment does, and verifies the minter.
func ghEnrol(t *testing.T, f *fixture) {
	t.Helper()
	f.b.mu.Lock()
	defer f.b.mu.Unlock()
	if err := f.b.seal.Unlock(nil, ""); err != nil {
		t.Fatal(err)
	}
	defer f.b.seal.Lock()
	if err := f.b.seal.Put(ghmint.SealName("personal"), ghPKCS1(t)); err != nil {
		t.Fatal(err)
	}
	if err := f.b.ensureGHRevokeKey(); err != nil {
		t.Fatal(err)
	}
	if st, err := f.b.gh.Verify(context.Background(), "personal"); err != nil || !st.OK {
		t.Fatalf("verify: %+v %v", st, err)
	}
}

// ghScopeFixture is ghFixture with the personal minter enrolled and a
// manifest whose github entry is scope.
func ghScopeFixture(t *testing.T, scope string) (*fixture, *ghfake.Server) {
	t.Helper()
	f, fake := ghFixture(t)
	ghEnrol(t, f)
	setGHManifest(t, f, scope)
	return f, fake
}

func setGHManifest(t *testing.T, f *fixture, scope string) {
	t.Helper()
	putFile(t, f.manifest, `{"github":`+scope+`}`, 0600)
}

func ghToken(f *fixture, args ...string) rpc.Resp {
	return f.send(rpc.Req{Op: "gh-token", Args: args})
}

func ghRows(f *fixture, kind string) []store.Pending {
	var out []store.Pending
	for _, p := range f.b.store.Pending() {
		if p.Kind == kind {
			out = append(out, p)
		}
	}
	return out
}

// ghDecision is the decision the page would sign for row, with the window
// requested.
func ghDecision(row store.Pending) approve.GHDecision {
	d := approve.GHDecision{ID: row.ID, Kind: "scope", Project: row.Project, Minter: row.GHMinter, Digest: row.Digest}
	if row.Kind == store.KindGHChange {
		d.Kind, d.Window = "change", row.GHWindow
	}
	return d
}

// ghApply submits an approval of decisions, as the page does once the
// passkey has signed it, and returns the broker's answer.
func ghApply(f *fixture, key softwareKey, prf []byte, ds ...approve.GHDecision) error {
	p := approve.Payload{Action: "approve", GH: ds}
	for _, d := range ds {
		p.Pending = append(p.Pending, d.ID)
	}
	if err := p.Validate(); err != nil {
		return err
	}
	return f.b.apply(time.Now(), p, key.pk, prf, "macos")
}

func ghApprove(t *testing.T, f *fixture, rows ...store.Pending) {
	t.Helper()
	var ds []approve.GHDecision
	for _, r := range rows {
		ds = append(ds, ghDecision(r))
	}
	if err := ghApply(f, f.key(), nil, ds...); err != nil {
		t.Fatalf("approve: %v", err)
	}
}

func ghWantDigest(t *testing.T, scope string) string {
	t.Helper()
	s, err := ghscope.Parse([]byte(scope))
	if err != nil {
		t.Fatal(err)
	}
	return s.Digest()
}

// ghApprovedFixture has the project scope approved and the arm on.
func ghApprovedFixture(t *testing.T) (*fixture, *ghfake.Server) {
	t.Helper()
	f, fake := ghScopeFixture(t, ghProjectScope)
	wantWord(t, ghToken(f), "not_approved")
	ghApprove(t, f, ghRows(f, store.KindGHScope)[0])
	f.arm()
	return f, fake
}

func ghWantToken(t *testing.T, r rpc.Resp) string {
	t.Helper()
	if !r.OK || !strings.HasPrefix(r.Values["token"], ghTokenPrefix) {
		t.Fatalf("no token served: %+v", r)
	}
	if r.Values["account"] != ghAccount {
		t.Fatalf("account = %q", r.Values["account"])
	}
	if _, err := time.Parse(time.RFC3339, r.Values["expires_at"]); err != nil {
		t.Fatalf("expires_at = %q: %v", r.Values["expires_at"], err)
	}
	return r.Values["token"]
}

func ghPosts(fake *ghfake.Server) int {
	n := 0
	for _, c := range fake.Calls() {
		if strings.HasPrefix(c, "POST /app/installations/") {
			n++
		}
	}
	return n
}

// ghNoLeak checks that no audit or state file holds a token value.
func ghNoLeak(t *testing.T, f *fixture) {
	t.Helper()
	if strings.Contains(auditText(t, f), ghTokenPrefix) {
		t.Fatal("a token value reached the audit log")
	}
	if strings.Contains(stateText(t, f), ghTokenPrefix) {
		t.Fatal("a token value reached the state files")
	}
}

func TestGHScopeQueuedThenServed(t *testing.T) {
	f, fake := ghScopeFixture(t, ghProjectScope)
	r := ghToken(f)
	wantWord(t, r, "not_approved")
	if r.RequestID == "" || r.GHFallback != "quit" {
		t.Fatalf("no request ID or fallback: %+v", r)
	}
	rows := ghRows(f, store.KindGHScope)
	if len(rows) != 1 || rows[0].ID != r.RequestID || rows[0].GHMinter != "personal" || rows[0].Digest != ghWantDigest(t, ghProjectScope) ||
		rows[0].Project != "/example" || !rows[0].Sensitive {
		t.Fatalf("pending: %+v", rows)
	}
	if refused := eventsOfAll(t, f, "gh-refused"); len(refused) != 1 || refused[0].Word != "not_approved" {
		t.Fatalf("refusal audit: %+v", refused)
	}
	ghApprove(t, f, rows[0])
	if len(f.b.store.GH().Scopes) != 1 || len(ghRows(f, store.KindGHScope)) != 0 {
		t.Fatalf("approval not recorded: %+v", f.b.store.GH().Scopes)
	}
	// Approved but disarmed: locked, and nothing minted.
	wantWord(t, ghToken(f), "locked")
	f.arm()
	tok := ghWantToken(t, ghToken(f))
	if again := ghWantToken(t, ghToken(f)); again != tok || ghPosts(fake) != 1 {
		t.Fatalf("the cached token was not reused (%d mints)", ghPosts(fake))
	}
	for _, typ := range []string{"gh-scope-approve", "gh-mint", "gh-serve"} {
		ev := eventsOf(t, f, typ)
		if len(ev) == 0 || ev[0].GH == nil || ev[0].GH.Minter != "personal" {
			t.Fatalf("%s audit: %+v", typ, ev)
		}
	}
	st := f.send(rpc.Req{Op: "status"})
	if len(st.GHMinters) == 0 {
		t.Fatalf("status names no GitHub minters: %+v", st)
	}
	for name, account := range st.GHMinters {
		if mc, ok := f.b.ghMinter(name); !ok || account == "" || account != mc.Account {
			t.Fatalf("minter %s account %q", name, account)
		}
	}
	if !st.GHConfigured || len(st.GH) != 1 || st.GH[0].Kind != "daily" || st.GH[0].Project != "/example" || st.GH[0].Until.IsZero() {
		t.Fatalf("status: %+v", st.GH)
	}
	ghNoLeak(t, f)
}

func TestGHScopeDeniedNotQueued(t *testing.T) {
	for _, scope := range []string{
		`{"minter":"personal","repositories":["example-repo"],"permissions":{"workflows":"write"}}`,
		`{"minter":"personal","repositories":["example-repo"],"permissions":{"administration":"write"}}`,
		`{"minter":"personal","repositories":["example-repo"],"permissions":{"repository_hooks":"read"}}`,
	} {
		f, _ := ghScopeFixture(t, scope)
		wantWord(t, ghToken(f), "scope_denied")
		if rows := ghRows(f, store.KindGHScope); len(rows) != 0 {
			t.Fatalf("%s: a denied scope was queued", scope)
		}
	}
}

func TestGHScopeNeedsMinterAndReason(t *testing.T) {
	f, _ := ghScopeFixture(t, `{"repositories":["example-repo"],"permissions":{"contents":"read"}}`)
	wantWord(t, ghToken(f), "bad_request")
	setGHManifest(t, f, `{"minter":"nope","repositories":["example-repo"],"permissions":{"contents":"read"}}`)
	wantWord(t, ghToken(f), "not_found")
	setGHManifest(t, f, ghProjectScope)
	r := f.send(rpc.Req{Op: "gh-token", ProjectLabel: "/example"})
	wantWord(t, r, "no_reason")
	if len(ghRows(f, store.KindGHScope)) != 0 {
		t.Fatal("queued without a reason")
	}
}

func TestGHScopeChanged(t *testing.T) {
	f, _ := ghApprovedFixture(t)
	ghWantToken(t, ghToken(f))
	wider := `{"minter":"personal","repositories":["example-repo"],"permissions":{"contents":"write","pull_requests":"write","issues":"write"}}`
	setGHManifest(t, f, wider)
	r := ghToken(f)
	wantWord(t, r, "scope_changed")
	rows := ghRows(f, store.KindGHScope)
	if r.RequestID == "" || len(rows) != 1 || rows[0].Digest != ghWantDigest(t, wider) {
		t.Fatalf("no request for the new scope: %+v %+v", r, rows)
	}
	// The approved scope stays until a new one replaces it.
	setGHManifest(t, f, ghProjectScope)
	ghWantToken(t, ghToken(f))
	// Approving the wider scope ends the daily token minted for the old one.
	setGHManifest(t, f, wider)
	before := f.b.store.GH().Tokens
	ghApprove(t, f, rows[0])
	eventually(t, "the old scope's token outlived the new approval", func() bool {
		return !slices.ContainsFunc(f.b.store.GH().Tokens, func(x store.GHToken) bool { return x.ID == before[0].ID })
	})
	ghWantToken(t, ghToken(f))
}

func TestGHTokenRepoChecks(t *testing.T) {
	f, fake := ghApprovedFixture(t)
	for _, repo := range []string{
		"someone-else/example-repo",   // wrong owner
		ghAccount + "/not-covered",    // not in the scope
		ghOtherAccount + "/" + ghRepo, // another minter's account
		"example-repo",                // not owner/repo
	} {
		r := ghToken(f, "repo", repo)
		if r.OK || r.Values["token"] != "" || r.GHFallback != "quit" {
			t.Fatalf("%s: %+v", repo, r)
		}
	}
	if n := ghPosts(fake); n != 0 {
		t.Fatalf("%d tokens minted for refused repositories", n)
	}
	// GitHub names are case-insensitive.
	ghWantToken(t, ghToken(f, "repo", "Example-Org/Example-Repo"))
}

func TestGHFallbackOnRefusal(t *testing.T) {
	f, _ := ghFixture(t)
	putFile(t, f.items, strings.Replace(ghItems, "[github.minter.personal]", "[github]\nhelper_fallback = \"askpass\"\n[github.minter.personal]", 1), 0600)
	if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	setGHManifest(t, f, ghProjectScope)
	if r := ghToken(f, "repo", ghAccount+"/"+ghRepo); r.OK || r.GHFallback != "askpass" {
		t.Fatalf("refusal: %+v", r)
	}
	if st := f.send(rpc.Req{Op: "status"}); st.GHFallback != "askpass" {
		t.Fatalf("status fallback = %q", st.GHFallback)
	}
}

// ghMinted is ghApprovedFixture with a daily token served and a per-change
// token for the same project served too.
func ghMinted(t *testing.T) (f *fixture, fake *ghfake.Server, daily, change, changeID string) {
	t.Helper()
	f, fake = ghApprovedFixture(t)
	daily = ghWantToken(t, ghToken(f))
	changeID = ghRequestApproved(t, f)
	change = ghWantToken(t, ghToken(f, "change", changeID))
	return f, fake, daily, change, changeID
}

func live(fake *ghfake.Server, tok string) bool { return slices.Contains(fake.Live(), tok) }

func TestGHLockGh(t *testing.T) {
	f, fake, daily, change, id := ghMinted(t)
	if r := lockOp(f, "gh"); !r.OK {
		t.Fatalf("lock gh: %+v", r)
	}
	// Revoked before the answer, not on a later pass.
	if live(fake, daily) || live(fake, change) || len(f.b.store.GH().Tokens) != 0 {
		t.Fatalf("tokens survive lock gh: %v", fake.Live())
	}
	wantWord(t, ghToken(f), "locked")
	wantWord(t, ghToken(f, "change", id), "locked")
	if ev := eventsOf(t, f, "lock"); len(ev) != 1 || ev[0].Tier != "gh" {
		t.Fatalf("lock audit: %+v", ev)
	}
	// The grants are untouched: the arm is still on.
	if f.b.grants.Snapshot().Arm.IsZero() {
		t.Fatal("lock gh ended the arm")
	}
	ghNoLeak(t, f)
}

func TestGHLockAllIncludesGh(t *testing.T) {
	f, fake, daily, change, id := ghMinted(t)
	if r := lockOp(f, "all"); !r.OK {
		t.Fatalf("lock all: %+v", r)
	}
	if live(fake, daily) || live(fake, change) {
		t.Fatalf("tokens survive lock all: %v", fake.Live())
	}
	wantWord(t, ghToken(f, "change", id), "locked")
}

func TestGHLockArmRevokesDaily(t *testing.T) {
	f, fake, daily, change, id := ghMinted(t)
	if r := lockOp(f, "arm"); !r.OK {
		t.Fatalf("lock arm: %+v", r)
	}
	eventually(t, "the daily token survived lock arm", func() bool { return !live(fake, daily) })
	if !live(fake, change) {
		t.Fatal("lock arm revoked the per-change token")
	}
	if got := ghWantToken(t, ghToken(f, "change", id)); got != change {
		t.Fatal("the change token was not served again after lock arm")
	}
	wantWord(t, ghToken(f), "locked")
}

func TestGHShutdownRevokes(t *testing.T) {
	f, fake, daily, change, _ := ghMinted(t)
	f.b.ghShutdown()
	if live(fake, daily) || live(fake, change) || len(f.b.store.GH().Tokens) != 0 {
		t.Fatalf("tokens survive shutdown: %v", fake.Live())
	}
	wantWord(t, ghToken(f), "unavailable")
}

func restartGH(f *fixture, fake *ghfake.Server) {
	f.stop()
	f.start()
	f.b.ghAPI = ghapi.NewHTTP(fake.URL(), nil)
}

// With the machine wrap, the seal opens at startup to revoke what a crashed
// run left, and closes again.
func TestGHStartupCleanup(t *testing.T) {
	f, fake := ghApprovedFixture(t)
	tok := ghWantToken(t, ghToken(f))
	restartGH(f, fake) // a crash: no clean stop revoked it
	if !live(fake, tok) || len(f.b.store.GH().Tokens) != 1 {
		t.Fatal("the crash left nothing to clean up")
	}
	f.b.ghStartupCleanup()
	eventually(t, "the earlier run's token was not revoked at startup", func() bool {
		return !live(fake, tok) && len(f.b.store.GH().Tokens) == 0
	})
	eventually(t, "the seal stayed open after cleanup", func() bool {
		f.b.mu.Lock()
		defer f.b.mu.Unlock()
		return !f.b.seal.Unlocked()
	})
}

// Under require_prf the seal cannot open at startup: the earlier run's
// token stays until the next approval opens it.
func TestGHRestartRequirePRFCleanup(t *testing.T) {
	f, fake := ghApprovedFixture(t)
	tok := ghWantToken(t, ghToken(f))
	key := f.key()
	prf := bytes.Repeat([]byte{0x55}, 32)
	prfOnly(t, f, key, prf)
	restartGH(f, fake)
	f.b.ghStartupCleanup()
	time.Sleep(100 * time.Millisecond)
	if !live(fake, tok) || len(f.b.store.GH().Tokens) != 1 || f.b.seal.Unlocked() {
		t.Fatal("cleanup ran, or the seal opened, without an approval under require_prf")
	}
	f.approve(key, map[string]any{"arm": "1h"}, prf)
	eventually(t, "the earlier run's token was not revoked when the seal opened", func() bool {
		return !live(fake, tok) && len(f.b.store.GH().Tokens) == 0
	})
	ghNoLeak(t, f)
}

func requestGHEnroll(t *testing.T, f *fixture, name string) []string {
	t.Helper()
	r := f.adminRPC(0, AdminRequest{Op: "request", Payload: approve.Payload{Action: "admin", Admin: "enroll-gh-minter " + name}})
	parts := strings.Fields(r.Out)
	if r.Code != 0 || len(parts) != 2 {
		t.Fatalf("request: %+v", r)
	}
	return parts
}

func enrollGH(t *testing.T, f *fixture, name string, pemKey []byte) AdminResponse {
	t.Helper()
	parts := requestGHEnroll(t, f, name)
	f.approve(f.key(), map[string]any{"approve": []string{parts[0]}}, nil)
	return f.adminRPC(0, AdminRequest{Op: "enroll-gh-minter", Args: []string{name}, RequestID: parts[0], Token: parts[1], Input: pemKey})
}

// pemBody is a run of the key's base64 text, for leak checks.
func pemBody(k []byte) string {
	lines := strings.Split(string(k), "\n")
	return lines[len(lines)/2]
}

func TestEnrollGHMinterPEM(t *testing.T) {
	f, _ := ghFixture(t)
	pkcs1, pkcs8 := ghPKCS1(t), ghPKCS8(t)
	r := enrollGH(t, f, "personal", pkcs1)
	if r.Code != 0 || !strings.Contains(r.Out, "minter saved") || !strings.Contains(r.Out, "status: verified") {
		t.Fatalf("PKCS#1 enrolment: %+v", r)
	}
	if !f.b.seal.Has(ghmint.SealName("personal")) || !f.b.seal.Has(ghmint.RevokeKeyName) {
		t.Fatal("the key or the revocation key was not sealed")
	}
	pub, err := f.b.seal.GetAlways(ghmint.RevokePubName)
	if err != nil || len(pub) == 0 {
		t.Fatalf("revocation public key: %v", err)
	}
	if st := f.b.store.GH().Minters["personal"]; !st.OK || st.Account != ghAccount {
		t.Fatalf("status: %+v", st)
	}
	if f.b.seal.Unlocked() || f.b.gh.Held("personal") {
		t.Fatal("the seal or the key stayed open after the enrolment")
	}
	// A second enrolment, PKCS#8 this time, keeps the revocation key pair:
	// records already written must stay readable.
	r2 := enrollGH(t, f, "personal", pkcs8)
	if r2.Code != 0 || !strings.Contains(r2.Out, "status: verified") {
		t.Fatalf("PKCS#8 enrolment: %+v", r2)
	}
	if again, _ := f.b.seal.GetAlways(ghmint.RevokePubName); !bytes.Equal(again, pub) {
		t.Fatal("a second enrolment replaced the revocation key pair")
	}

	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, _ := x509.MarshalPKCS8PrivateKey(ec)
	ecPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER})
	refused := map[string][]byte{
		"EC key":  ecPEM,
		"garbage": []byte("not a key at all\n"),
		"NUL":     append(slices.Clone(pkcs1), 0),
		"two":     append(slices.Clone(pkcs1), pkcs8...),
		"empty":   nil,
	}
	for name, in := range refused {
		parts := requestGHEnroll(t, f, "personal")
		f.approve(f.key(), map[string]any{"approve": []string{parts[0]}}, nil)
		r := f.adminRPC(0, AdminRequest{Op: "enroll-gh-minter", Args: []string{"personal"}, RequestID: parts[0], Token: parts[1], Input: in})
		if r.Code != 64 {
			t.Fatalf("%s: %+v", name, r)
		}
		for _, k := range [][]byte{ecPEM, pkcs1, pkcs8} {
			if strings.Contains(r.Out+r.Detail, pemBody(k)) {
				t.Fatalf("%s: the response echoes key text", name)
			}
		}
	}
	unknown := enrollGH(t, f, "nope", pkcs1)
	if unknown.Code != 64 || f.b.seal.Has(ghmint.SealName("nope")) {
		t.Fatalf("unknown minter: %+v", unknown)
	}
	text := auditText(t, f)
	for _, k := range [][]byte{ecPEM, pkcs1, pkcs8} {
		if strings.Contains(text, pemBody(k)) || strings.Contains(r.Out+r.Detail+r2.Out+r2.Detail, pemBody(k)) {
			t.Fatal("key text reached the audit log or a response")
		}
	}
	if strings.Contains(text, "PRIVATE KEY") {
		t.Fatal("a PEM header reached the audit log")
	}
	if ev := eventsOf(t, f, "gh-minter-verify"); len(ev) != 2 || ev[0].GH == nil || ev[0].GH.Minter != "personal" {
		t.Fatalf("verify audit: %+v", ev)
	}
}

// A minter whose verification fails is saved all the same, and the reason
// is the status the enrolment reports.
func TestEnrollGHMinterVerifyFailureStillSaves(t *testing.T) {
	f, _ := ghFixture(t)
	f.b.ghAPI = ghapi.NewHTTP(ghfake.New(t).URL(), nil) // a GitHub that does not know the app
	r := enrollGH(t, f, "personal", ghPKCS1(t))
	if r.Code != 0 || !strings.Contains(r.Out, "minter saved") || !strings.Contains(r.Out, "status: not verified") {
		t.Fatalf("enroll: %+v", r)
	}
	if !f.b.seal.Has(ghmint.SealName("personal")) {
		t.Fatal("the key was not saved")
	}
}

func TestArmVerifiesGHMinters(t *testing.T) {
	f, fake := ghFixture(t)
	ghEnrol(t, f)
	if err := f.b.store.UpdateGH(func(s *store.GHState) error { delete(s.Minters, "personal"); return nil }); err != nil {
		t.Fatal(err)
	}
	f.arm()
	eventually(t, "the minter was not verified at arm", func() bool { return f.b.store.GH().Minters["personal"].OK })
	eventually(t, "the key stayed in memory after the arm verification", func() bool { return !f.b.gh.Held("personal") })
	if _, ok := f.b.store.GH().Minters["other"]; ok {
		t.Fatal("a minter that is not enrolled was verified")
	}
	_ = fake
}

func TestReloadRefusesRepointLiveMinter(t *testing.T) {
	f, _ := ghApprovedFixture(t)
	ghWantToken(t, ghToken(f))
	reload := func(items string) error {
		putFile(t, f.items, items, 0600)
		return f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil })
	}
	for name, items := range map[string]string{
		"installation": strings.Replace(ghItems, "installation_id = 12345678", "installation_id = 12345679", 1),
		"client":       strings.Replace(ghItems, `client_id = "`+ghClientID+`"`, `client_id = "Iv1.0000000000moved"`, 1),
		"account":      strings.Replace(ghItems, `account = "`+ghAccount+`"`, `account = "example-moved"`, 1),
		"removed":      ghItems[strings.Index(ghItems, "[github.minter.other]"):],
	} {
		if err := reload(items); err == nil || !strings.Contains(err.Error(), "personal") {
			t.Fatalf("%s: reload = %v, want refused", name, err)
		}
	}
	if got := f.b.items.GitHub.Minters["personal"].InstallationID; got != ghInstID {
		t.Fatal("a refused reload changed the config")
	}
	// The label is not where tokens go: changing it is allowed, and so is
	// the account's case, since GitHub logins ignore it.
	if err := reload(strings.Replace(strings.Replace(ghItems, "GitHub: example org", "GitHub: renamed", 1), `account = "`+ghAccount+`"`, `account = "Example-Org"`, 1)); err != nil {
		t.Fatalf("relabel: %v", err)
	}
	if r := lockOp(f, "gh"); !r.OK {
		t.Fatalf("lock gh: %+v", r)
	}
	if err := reload(ghItems[strings.Index(ghItems, "[github.minter.other]"):]); err != nil {
		t.Fatalf("removing a minter with no live token: %v", err)
	}
}

func TestGHRevokeScope(t *testing.T) {
	f, fake := ghApprovedFixture(t)
	tok := ghWantToken(t, ghToken(f))
	p := approve.Payload{Action: "revoke", GHRevoke: []string{"/example"}}
	if err := f.b.apply(time.Now(), p, f.key().pk, nil, ""); err != nil {
		t.Fatal(err)
	}
	if len(f.b.store.GH().Scopes) != 0 {
		t.Fatal("the scope was not revoked")
	}
	eventually(t, "the revoked scope's token stayed live", func() bool { return !live(fake, tok) })
	if ev := eventsOf(t, f, "gh-scope-revoke"); len(ev) != 1 || ev[0].Project != "/example" {
		t.Fatalf("revoke audit: %+v", ev)
	}
	// A stale revoke is refused.
	if err := f.b.apply(time.Now(), p, f.key().pk, nil, ""); err == nil {
		t.Fatal("a revoke of a scope that is gone was accepted")
	}
}

// A GitHub row is approved only through its decision, which carries the
// digest the owner saw: a bare approve of its ID is refused, as is a
// decision whose digest or project differs from the row.
func TestGHApplyChecksDecision(t *testing.T) {
	f, _ := ghScopeFixture(t, ghProjectScope)
	wantWord(t, ghToken(f), "not_approved")
	row := ghRows(f, store.KindGHScope)[0]
	bare := approve.Payload{Action: "approve", Pending: []string{row.ID}}
	if err := f.b.apply(time.Now(), bare, f.key().pk, nil, ""); err == nil {
		t.Fatal("a GitHub row was approved without its decision")
	}
	for name, edit := range map[string]func(*approve.GHDecision){
		"digest":  func(d *approve.GHDecision) { d.Digest = strings.Repeat("0", 64) },
		"project": func(d *approve.GHDecision) { d.Project = "/elsewhere" },
		"minter":  func(d *approve.GHDecision) { d.Minter = "other" },
		"kind":    func(d *approve.GHDecision) { d.Kind, d.Window = "change", time.Hour },
	} {
		d := ghDecision(row)
		edit(&d)
		if err := ghApply(f, f.key(), nil, d); err == nil {
			t.Fatalf("%s: a decision that differs from its row was accepted", name)
		}
	}
	if len(f.b.store.GH().Scopes) != 0 || len(ghRows(f, store.KindGHScope)) != 1 {
		t.Fatal("a refused approval changed state")
	}
}

func TestGHStatusOrigin(t *testing.T) {
	f, _ := ghApprovedFixture(t)
	ghWantToken(t, ghToken(f))
	mapRemote(t, f)
	r, _ := f.b.Handle(context.Background(), audit.Caller{UID: os.Getuid()}, rpc.Req{Op: "status"}, nil)
	if !r.GHConfigured || len(r.GH) != 0 {
		t.Fatalf("a remote caller sees this host's tokens: %+v", r.GH)
	}
}

// The page's Lock: one change, then one token, then everything.
func TestGHPageLock(t *testing.T) {
	f, fake, daily, change, id := ghMinted(t)
	if err := f.b.ghPageLockChange(id); err != nil {
		t.Fatal(err)
	}
	if live(fake, change) || !live(fake, daily) {
		t.Fatalf("lock of the change: %v", fake.Live())
	}
	if err := f.b.ghPageLock(f.b.gh.Snapshot().Tokens[0].ID); err != nil {
		t.Fatal(err)
	}
	if live(fake, daily) {
		t.Fatalf("lock of the token: %v", fake.Live())
	}
	if err := f.b.ghPageLock(""); err != nil {
		t.Fatal(err)
	}
}
