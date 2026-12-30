package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// ghLogged is an audit line with its GitHub fields.
type ghLogged struct {
	Type, Word, Result, Detail string
	GH                         *audit.GH `json:"gh"`
}

// ghEventsAll reads every event of typ from the audit log, refusals
// included, with its GitHub fields.
func ghEventsAll(t *testing.T, f *fixture, typ string) []ghLogged {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(f.dir, "audit", "*"))
	var out []ghLogged
	for _, p := range files {
		if base := filepath.Base(p); strings.HasPrefix(base, "decisions") || strings.HasPrefix(base, "serves") {
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range bytes.Split(data, []byte("\n")) {
			var e ghLogged
			if json.Unmarshal(line, &e) == nil && e.Type == typ {
				out = append(out, e)
			}
		}
	}
	return out
}

// After a crash, a restart with GitHub no longer configured still revokes
// the earlier run's tokens: cleanup goes by the records, not the config.
func TestGHCleanupWithGitHubUnconfigured(t *testing.T) {
	f, fake := ghApprovedFixture(t)
	tok := ghWantToken(t, ghToken(f))
	putFile(t, f.items, "", 0600)
	restartGH(f, fake) // a crash, then a start with no [github]
	if f.b.ghCfg.Load().Active() || !live(fake, tok) {
		t.Fatal("setup: GitHub still configured, or the token already gone")
	}
	f.b.ghStartupCleanup()
	eventually(t, "the token outlived a restart with GitHub unconfigured", func() bool {
		return !live(fake, tok) && len(f.b.store.GH().Tokens) == 0
	})
	// Status reports nothing configured.
	if st := f.send(rpc.Req{Op: "status"}); st.GHConfigured {
		t.Fatal("status says GitHub is configured")
	}
	ghNoLeak(t, f)
}

// Under require_prf, the approval that next opens the seal revokes the
// earlier run's tokens though GitHub is no longer configured; shutdown
// revokes from memory whatever the config says.
func TestGHPRFCleanupWithGitHubUnconfigured(t *testing.T) {
	f, fake := ghApprovedFixture(t)
	tok := ghWantToken(t, ghToken(f))
	key := f.key()
	prf := bytes.Repeat([]byte{0x55}, 32)
	prfOnly(t, f, key, prf)
	putFile(t, f.items, "", 0600)
	restartGH(f, fake)
	f.b.ghStartupCleanup()
	if !live(fake, tok) {
		t.Fatal("cleanup ran without an approval under require_prf")
	}
	f.approve(key, map[string]any{"arm": "1h"}, prf)
	eventually(t, "the earlier run's token was not revoked when the seal opened", func() bool {
		return !live(fake, tok) && len(f.b.store.GH().Tokens) == 0
	})
}

// Every refusal that got as far as a resolved request names its minter,
// change and complete scope in the audit log.
func TestGHRefusalAuditMetadata(t *testing.T) {
	f, _ := ghScopeFixture(t, ghProjectScope)
	wantWord(t, ghToken(f), "not_approved")
	ref := ghEventsAll(t, f, "gh-refused")
	// A requested scope is refused with its summary only (github_fix2_test.go).
	if len(ref) != 1 || ref[0].GH == nil || ref[0].GH.Minter != "personal" || ref[0].GH.Mode != "daily" ||
		ref[0].GH.Scope == "" || ref[0].GH.Repositories != nil {
		t.Fatalf("scope refusal audit: %+v", ref)
	}
	id := ghRequestApproved(t, f)
	wantWord(t, ghToken(f, "repo", ghAccount+"/not-covered", "change", id), "not_approved")
	if r := f.send(rpc.Req{Op: "gh-request", Args: []string{"personal", "99"}, Stdin: []byte(ghChangeScope)}); r.OK {
		t.Fatal("a 99-hour change was queued")
	}
	// Another project naming the change learns nothing, and neither does the log.
	f.send(rpc.Req{Op: "gh-token", Args: []string{"change", id}, ProjectLabel: "/elsewhere", Reason: "example reason"})
	ref = ghEventsAll(t, f, "gh-refused")
	var changeRef, requestRef, otherRef *ghLogged
	for i, e := range ref {
		switch {
		case e.Word == "not_approved" && e.GH != nil && e.GH.Change == id:
			changeRef = &ref[i]
		case e.Word == rpc.WordBadRequest:
			requestRef = &ref[i]
		case e.Word == "not_found":
			otherRef = &ref[i]
		}
	}
	if changeRef == nil || changeRef.GH.Minter != "personal" || changeRef.GH.Permissions["workflows"] != "write" {
		t.Fatalf("change refusal audit: %+v", ref)
	}
	if requestRef == nil || requestRef.GH == nil || requestRef.GH.Minter != "personal" || requestRef.GH.Mode != "change" ||
		!strings.Contains(requestRef.GH.Scope, "example-repo") || requestRef.GH.Repositories != nil {
		t.Fatalf("request refusal audit: %+v", requestRef)
	}
	if otherRef == nil || otherRef.GH != nil {
		t.Fatalf("a refusal to another project names the change: %+v", otherRef)
	}
}

// A scope too long for the display summary is still audited in full on
// every event: approval, mint, serve, revoke, and a crash recovery's revoke.
func TestGHAuditFullScopeBeyondSummary(t *testing.T) {
	var repos []string
	for i := range 30 {
		repos = append(repos, fmt.Sprintf("example-repository-%02d", i))
	}
	f, fake := ghFixtureRepos(t, repos...)
	ghEnrol(t, f)
	scope, _ := json.Marshal(map[string]any{"minter": "personal", "repositories": repos,
		"permissions": map[string]string{"contents": "write", "pull_requests": "write"}})
	setGHManifest(t, f, string(scope))
	wantWord(t, ghToken(f), "not_approved")
	ghApprove(t, f, ghRows(f, store.KindGHScope)[0])
	f.arm()
	tok := ghWantToken(t, ghToken(f))
	if rec := f.b.store.GH().Tokens[0]; !strings.HasSuffix(rec.Scope, "…") && len(rec.Scope) < 300 {
		t.Fatalf("setup: the summary was not cut (%d bytes)", len(rec.Scope))
	}
	restartGH(f, fake) // crash
	f.b.ghStartupCleanup()
	eventually(t, "the token was not recovered", func() bool { return !live(fake, tok) })
	wantPerms := map[string]string{"contents": "write", "pull_requests": "write"}
	for _, typ := range []string{"gh-scope-approve", "gh-mint", "gh-serve", "gh-revoke"} {
		ev := eventsOf(t, f, typ)
		if len(ev) == 0 {
			t.Fatalf("no %s event", typ)
		}
		for _, e := range ev {
			if e.GH == nil || !slices.Equal(e.GH.Repositories, repos) || !maps.Equal(e.GH.Permissions, wantPerms) {
				t.Fatalf("%s event lacks the complete scope: %+v", typ, e.GH)
			}
		}
	}
}

// A gh-serve record that cannot be written stops the token: the caller is
// answered internal, and the minted token stays recorded for the next
// request once the log recovers.
func TestGHServeNeedsAuditRecord(t *testing.T) {
	f, fake := ghApprovedFixture(t)
	real := f.b.auditWriter()
	f.b.setWriteAudit(func(e audit.Event) error {
		if e.Type == "gh-serve" {
			return errors.New("example: disk full")
		}
		return real(e)
	})
	r := ghToken(f)
	wantWord(t, r, "internal")
	if r.OK || len(r.Values) != 0 {
		t.Fatal("a token was served without its audit record")
	}
	f.b.setWriteAudit(real)
	ghWantToken(t, ghToken(f))
	if n := ghPosts(fake); n != 1 {
		t.Fatalf("%d mints, want the recorded token reused", n)
	}
	ghNoLeak(t, f)
}

// An approval and a change are bound to the installation the minter
// pointed at when they were approved. Re-pointing the minter (allowed with
// no live token) mints nothing from either until they are approved again.
func TestGHRepointedMinterNeedsNewApproval(t *testing.T) {
	f, fake := ghApprovedFixture(t)
	id := ghRequestApproved(t, f)
	if a, _ := f.b.ghApproval("/example"); a.Identity.InstallationID != ghInstID || a.Identity.ClientID != ghClientID {
		t.Fatalf("approval identity: %+v", a.Identity)
	}
	moved := strings.Replace(ghItems, "installation_id = 12345678", "installation_id = 12345679", 1)
	putFile(t, f.items, moved, 0600)
	if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
		t.Fatalf("re-point with no live token: %v", err)
	}
	r := ghToken(f)
	wantWord(t, r, "scope_changed")
	if r.RequestID == "" {
		t.Fatal("no new request for the re-pointed minter")
	}
	wantWord(t, ghToken(f, "change", id), "locked")
	if n := ghPosts(fake); n != 0 {
		t.Fatalf("%d tokens minted through a re-pointed minter", n)
	}
}

// A remote the config withdraws loses its GitHub tokens and changes, so a
// remote later defined under the same name inherits none of them.
func TestGHWithdrawnRemoteEndsTokens(t *testing.T) {
	f, fake := ghFixture(t)
	ghEnrol(t, f)
	mapRemote(t, f)
	uid := os.Getuid()
	r := ghCallAs(t, f, uid, rpc.Req{Op: "gh-request", Args: []string{"personal", "1"}, Stdin: []byte(`{"repositories":["new-repo"],"permissions":{"contents":"read"}}`)}, false)
	wantWord(t, r, "not_approved")
	ghApprove(t, f, ghRows(f, store.KindGHChange)[0])
	got := ghCallAs(t, f, uid, rpc.Req{Op: "gh-token", Args: []string{"change", r.RequestID}}, false)
	if !got.OK {
		t.Fatalf("remote change token: %+v", got)
	}
	tok := got.Values["token"]
	cfg, err := os.ReadFile(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Re-define the remote: another label is another remote.
	putFile(t, f.cfg, strings.Replace(string(cfg), `label = "Mac (Xcode)"`, `label = "Another Mac"`, 1), 0600)
	if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if c := f.b.store.GH().Changes; len(c) != 1 || !c[0].Locked {
		t.Fatalf("the withdrawn remote's change was not locked: %+v", c)
	}
	eventually(t, "the withdrawn remote's token stayed live", func() bool { return !live(fake, tok) && len(f.b.store.GH().Tokens) == 0 })
	wantWord(t, ghCallAs(t, f, uid, rpc.Req{Op: "gh-token", Args: []string{"change", r.RequestID}}, false), "locked")
}
