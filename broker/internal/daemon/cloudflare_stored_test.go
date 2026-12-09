package daemon

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/approve"
	"github.com/dszp/agent-gate/broker/internal/cfapi/cffake"
	"github.com/dszp/agent-gate/broker/internal/store"
)

const storedItemID = "ssssssssssssssssssssssssss"

// useRecordingOp installs testdata/fake-op as the broker's op binary and
// returns the path of the log it writes.
func useRecordingOp(t *testing.T, f *fixture) string {
	t.Helper()
	src, err := os.ReadFile(filepath.Join("testdata", "fake-op"))
	if err != nil {
		t.Fatal(err)
	}
	putFile(t, f.b.cfg.OpBin, string(src), 0700)
	return filepath.Join(f.dir, "state", "ophome", "fake-op.log")
}

func storedSelection(row store.Pending, vault string, days int) map[string]any {
	return map[string]any{"cf": map[string]any{row.ID: map[string]any{"mode": "stored", "digest": row.Digest, "vault": vault, "days": days}}}
}

// storedApproved is cfScopeFixture with the deploy scope approved in stored
// mode into the fixture's project vault, and the item written. No daily arm
// is on at any point.
func storedApproved(t *testing.T) (*fixture, *cffake.Server, string) {
	t.Helper()
	f, fake, _ := cfScopeFixture(t, cfDeployScope)
	logPath := useRecordingOp(t, f)
	wantWord(t, cfToken(f), "not_approved")
	f.approve(f.key(), storedSelection(cfRows(f)[0], testVault, 30), nil)
	eventually(t, "the stored item was not written", func() bool {
		a, ok := f.b.cfApprovalLocked("/example")
		return ok && a.StoredItem != ""
	})
	return f, fake, logPath
}

func (b *broker) cfApprovalLocked(project string) (store.CFScopeApproval, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.cfApproval(project)
}

func TestStoredWithoutArm(t *testing.T) {
	f, fake, _ := storedApproved(t)
	if f.b.grants.Armed() {
		t.Fatal("the test armed the broker")
	}
	f.b.mu.Lock()
	unlocked := f.b.seal.Unlocked()
	f.b.mu.Unlock()
	if unlocked {
		t.Fatal("the seal stayed open after the approval")
	}
	live := fake.Live()
	if len(live) != 1 || live[0].Name != "opgate host-a example stored "+time.Now().UTC().Format("2006-01-02") {
		t.Fatalf("live = %+v", live)
	}
	a, _ := f.b.cfApprovalLocked("/example")
	if a.Mode != "stored" || a.Vault != testVault || a.Lifetime != 30*24*time.Hour || a.StoredItem != storedItemID || a.StoredError != "" {
		t.Fatalf("approval = %+v", a)
	}
	if want := a.ApprovedAt.Add(a.Lifetime); live[0].ExpiresOn.Unix() != want.Unix() {
		t.Fatalf("expires %v, want %v", live[0].ExpiresOn, want)
	}
	toks := f.b.store.CF().Tokens
	if len(toks) != 1 || toks[0].ID != live[0].ID || toks[0].Mode != "stored" {
		t.Fatalf("records = %+v", toks)
	}
	eventually(t, "the minter is still held after the stored mint", func() bool { return !f.b.cf.Held("main") })
	approves := eventsOf(t, f, "cf-scope-approve")
	if len(approves) != 1 || approves[0].CF.Mode != "stored" || approves[0].CF.Vault != testVault {
		t.Fatalf("cf-scope-approve = %+v", approves)
	}
	mints := eventsOf(t, f, "cf-mint")
	if len(mints) != 1 || mints[0].Result != "ok" || mints[0].CF.TokenID != live[0].ID || mints[0].CF.Vault != testVault ||
		mints[0].CF.Item != storedItemID || mints[0].CF.Expires.IsZero() {
		t.Fatalf("cf-mint = %+v", mints)
	}
	// A lock all leaves the stored token alone.
	wantOK(t, lockOp(f, "all"))
	if len(fake.Live()) != 1 {
		t.Fatal("lock all deleted the stored token")
	}
}

// The token reaches op only inside the item template on stdin: never its
// argv, and never the audit log or the state files.
func TestStoredNoArgvSecret(t *testing.T) {
	f, _, logPath := storedApproved(t)
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	var argv []string
	var tmpl struct {
		Title    string   `json:"title"`
		Category string   `json:"category"`
		Tags     []string `json:"tags"`
		Fields   []struct {
			ID, Type, Purpose, Value string
		} `json:"fields"`
	}
	for _, line := range strings.Split(string(data), "\n") {
		switch {
		case strings.HasPrefix(line, "ARGV "):
			argv = append(argv, line)
		case strings.HasPrefix(line, "STDIN "):
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "STDIN ")), &tmpl); err != nil {
				t.Fatalf("template: %v", err)
			}
		}
	}
	if len(argv) != 1 || argv[0] != "ARGV [item] [create] [--vault="+testVault+"] [--format=json] [-]" {
		t.Fatalf("op calls = %q", argv)
	}
	value, notes := "", ""
	for _, fl := range tmpl.Fields {
		switch fl.ID {
		case "credential":
			value = fl.Value
		case "notesPlain":
			notes = fl.Value
		}
	}
	if tmpl.Category != "API_CREDENTIAL" || tmpl.Title != "Cloudflare token: example" || strings.Join(tmpl.Tags, ",") != "opgate,cloudflare" ||
		notes != "project: /example\nminter: main" || len(value) < 20 {
		t.Fatalf("template = %+v", tmpl)
	}
	// The fake's own log, under the state directory's ophome, holds the
	// template it was given; the broker's state is everything else.
	state := strings.ReplaceAll(stateText(t, f), string(data), "")
	for what, text := range map[string]string{"op argv": strings.Join(argv, "\n"), "audit log": auditText(t, f), "state files": state} {
		if strings.Contains(text, value) {
			t.Errorf("the token value is in the %s", what)
		}
		if strings.Contains(text, "project-token") {
			t.Errorf("the service-account token is in the %s", what)
		}
	}
}

func TestCFTokenStoredUnsupported(t *testing.T) {
	f, fake, _ := storedApproved(t)
	f.arm()
	r := cfToken(f)
	wantWord(t, r, "unsupported")
	if r.Detail != "stored mode: list the token's ref in secrets and use opgate run" || len(r.Values) != 0 {
		t.Fatalf("cf-token = %+v", r)
	}
	if len(fake.Live()) != 1 {
		t.Fatalf("cf-token minted: %+v", fake.Live())
	}
}

// Only a project vault takes a stored token: a sensitive, shared or unknown
// vault is refused at approval, and nothing is recorded.
func TestStoredVaultMustBeProject(t *testing.T) {
	f, fake, _ := cfScopeFixture(t, cfDeployScope)
	useRecordingOp(t, f)
	wantWord(t, cfToken(f), "not_approved")
	row := cfRows(f)[0]
	const sharedVault = "dddddddddddddddddddddddddd"
	f.b.mu.Lock()
	f.b.writeRoutes[sharedVault] = map[string][]store.TokenRef{"shared": {{Account: "example", Set: "shared"}}}
	f.b.mu.Unlock()
	try := func(vault string, lifetime time.Duration) error {
		d := approve.CFDecision{ID: row.ID, Kind: "scope", Project: row.Project, Minter: row.CFMinter, Digest: row.Digest,
			Mode: "stored", Vault: vault, Lifetime: lifetime}
		return f.b.apply(time.Now(), approve.Payload{Action: "approve", Pending: []string{row.ID}, CF: []approve.CFDecision{d}}, f.key().pk, nil, "")
	}
	for name, vault := range map[string]string{"sensitive": testSensitive, "shared": sharedVault, "unknown": "eeeeeeeeeeeeeeeeeeeeeeeeee", "none": ""} {
		if err := try(vault, 30*24*time.Hour); err == nil || !strings.Contains(err.Error(), "project vault") {
			t.Errorf("%s vault: err = %v", name, err)
		}
	}
	for _, lifetime := range []time.Duration{0, 12 * time.Hour, 366 * 24 * time.Hour, 36 * time.Hour} {
		if err := try(testVault, lifetime); err == nil {
			t.Errorf("lifetime %v accepted", lifetime)
		}
	}
	if len(f.b.store.CF().Scopes) != 0 || len(cfRows(f)) != 1 || len(fake.Live()) != 0 {
		t.Fatalf("a refused approval left state: %+v", f.b.store.CF())
	}
	// A daily decision names no vault and no lifetime.
	d := approve.CFDecision{ID: row.ID, Kind: "scope", Project: row.Project, Minter: row.CFMinter, Digest: row.Digest, Mode: "daily", Vault: testVault}
	if err := f.b.apply(time.Now(), approve.Payload{Action: "approve", Pending: []string{row.ID}, CF: []approve.CFDecision{d}}, f.key().pk, nil, ""); err == nil {
		t.Error("a daily decision with a vault was accepted")
	}
}
