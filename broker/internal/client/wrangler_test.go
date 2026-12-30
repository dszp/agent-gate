package client

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dszp/agent-gate/broker/internal/cfscope"
)

const tomlCfg = `name = "api"
main = "src/index.ts"
routes = [
  { pattern = "example.com/*", zone_name = "example.com" },
  "stage.example.net/*",
]

[[kv_namespaces]]
binding = "CACHE"
id = "x"

[[d1_databases]]
binding = "DB"
database_name = "app"

[[d1_databases]]
binding = "DB2"
database_id = "00000000-0000-0000-0000-000000000001"

[env.staging]
name = "api-stage"
`

const jsoncCfg = `{
  // the worker
  "name": "api", /* block */
  "note": "// not a comment, nor /* this */",
  "routes": [
    {"pattern": "example.com/*", "zone_name": "example.com"},
    "stage.example.net/*", // trailing comma follows
  ],
  "r2_buckets": [{"binding": "FILES",},],
  "queues": {"producers": [{"binding": "JOBS"}], "consumers": [{"queue": "jobs"}]},
  "env": {"staging": {"routes": ["x.example.org/*"]}},
}`

func draftIn(t *testing.T, files map[string]string, args ...string) cfRun {
	t.Helper()
	dir := t.TempDir()
	for n, c := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out, errb bytes.Buffer
	var r cfRun
	r.code = Run(append([]string{"cf", "draft"}, args...), Env{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, Cwd: dir,
		Getenv: func(string) string { return "" },
	})
	r.stdout, r.stderr = out.String(), errb.String()
	return r
}

// In a linked worktree without a manifest the project is the main checkout,
// but the draft still describes the wrangler config of the tree being worked in.
func TestDraftLinkedWorktreeReadsOwnConfig(t *testing.T) {
	main, wt := t.TempDir(), t.TempDir()
	admin := filepath.Join(main, ".git", "worktrees", "wt")
	for path, body := range map[string]string{
		filepath.Join(admin, "commondir"):            "../..\n",
		filepath.Join(admin, "gitdir"):               filepath.Join(wt, ".git") + "\n",
		filepath.Join(wt, ".git"):                    "gitdir: " + admin + "\n",
		filepath.Join(main, ".agents", "vault.json"): `{"secrets":[]}`,
		filepath.Join(main, "wrangler.toml"):         "name = \"main-checkout\"\n",
		filepath.Join(wt, "wrangler.toml"):           "name = \"worktree\"\n[[r2_buckets]]\nbinding = \"B\"\n",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out, errb bytes.Buffer
	code := Run([]string{"cf", "draft", "--minter", "main"}, Env{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, Cwd: wt,
		Getenv: func(string) string { return "" },
	})
	if code != 0 || !strings.Contains(errb.String(), "r2_buckets B") {
		t.Errorf("code %d, stderr %s", code, errb.String())
	}
}

func TestDraftTOML(t *testing.T) {
	r := draftIn(t, map[string]string{"wrangler.toml": tomlCfg})
	if r.code != 0 {
		t.Fatalf("code %d: %s", r.code, r.stderr)
	}
	for _, w := range []string{`"minter": "main"`, `"account": [`, `"Workers Scripts Write"`, `"example.com": [`, `"example.net": [`} {
		if !strings.Contains(r.stdout, w) {
			t.Errorf("stdout lacks %s:\n%s", w, r.stdout)
		}
	}
	for _, w := range []string{"binding kv_namespaces CACHE:", "binding d1_databases DB: has no database_id", "binding d1_databases DB2: not needed to deploy", `"stage.example.net/*"`} {
		if !strings.Contains(r.stderr, w) {
			t.Errorf("stderr lacks %s:\n%s", w, r.stderr)
		}
	}
	if strings.Contains(r.stdout, `"workers"`) || strings.Contains(r.stderr, "DB2: has no database_id") || !strings.Contains(r.stderr, "D1 Read") {
		t.Errorf("workers key or wrong D1 notes:\n%s\n%s", r.stdout, r.stderr)
	}
	if strings.Contains(r.stdout, "binding") {
		t.Errorf("notes leaked to stdout:\n%s", r.stdout)
	}
}

func TestDraftJSONC(t *testing.T) {
	r := draftIn(t, map[string]string{"wrangler.jsonc": jsoncCfg})
	if r.code != 0 {
		t.Fatalf("code %d: %s", r.code, r.stderr)
	}
	for _, w := range []string{`"Workers Scripts Write"`, `"example.com": [`, `"example.net": [`} {
		if !strings.Contains(r.stdout, w) {
			t.Errorf("stdout lacks %s:\n%s", w, r.stdout)
		}
	}
	for _, w := range []string{"binding r2_buckets FILES:", "binding queues JOBS:"} {
		if !strings.Contains(r.stderr, w) {
			t.Errorf("stderr lacks %s:\n%s", w, r.stderr)
		}
	}
}

func TestDraftJSONCStringsKeepComments(t *testing.T) {
	got, err := stripJSONC([]byte(`{"a": "x // y /* z */", "b": [1,], // c
}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"a": "x // y /* z */", "b": [1]  
}`; strings.Join(strings.Fields(string(got)), "") != strings.Join(strings.Fields(want), "") {
		t.Fatalf("got %q", got)
	}
}

func TestDraftEnv(t *testing.T) {
	r := draftIn(t, map[string]string{"wrangler.toml": tomlCfg}, "--env", "staging")
	if r.code != 0 || !strings.Contains(r.stdout, `"Workers Scripts Write"`) || strings.Contains(r.stdout, `"workers"`) {
		t.Fatalf("code %d:\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	r = draftIn(t, map[string]string{"wrangler.jsonc": jsoncCfg}, "--env", "staging", "--minter", "host-a")
	if r.code != 0 || !strings.Contains(r.stdout, `"Workers Scripts Write"`) || !strings.Contains(r.stdout, `"example.org"`) ||
		strings.Contains(r.stdout, `"example.com"`) || !strings.Contains(r.stdout, `"minter": "host-a"`) {
		t.Fatalf("code %d:\n%s\n%s", r.code, r.stdout, r.stderr)
	}
}

func TestDraftRoutesZone(t *testing.T) {
	r := draftIn(t, map[string]string{"wrangler.toml": "name = \"api\"\nroute = \"www.example.com/*\"\n"})
	if r.code != 0 || !strings.Contains(r.stdout, `"example.com"`) || !strings.Contains(r.stderr, "zone_name") {
		t.Fatalf("code %d:\n%s\n%s", r.code, r.stdout, r.stderr)
	}
}

func TestDraftBindingsNotes(t *testing.T) {
	r := draftIn(t, map[string]string{"wrangler.toml": tomlCfg})
	want := "binding kv_namespaces CACHE: not needed to deploy; add its permission group only if the agent reads or writes it directly"
	if !strings.Contains(r.stderr, want) {
		t.Fatalf("stderr:\n%s", r.stderr)
	}
}

// The file read is the first that exists; its route zone shows which.
func TestDraftFilePrecedence(t *testing.T) {
	r := draftIn(t, map[string]string{
		"wrangler.jsonc": `{"route": {"pattern": "a.test/*", "zone_name": "a.test"}}`,
		"wrangler.json":  `{"route": {"pattern": "b.test/*", "zone_name": "b.test"}}`,
		"wrangler.toml":  "route = { pattern = \"c.test/*\", zone_name = \"c.test\" }\n",
	})
	if !strings.Contains(r.stdout, "a.test") {
		t.Fatalf("%s", r.stdout)
	}
	r = draftIn(t, map[string]string{"wrangler.json": `{"route": {"pattern": "b.test/*", "zone_name": "b.test"}}`, "wrangler.toml": "route = { pattern = \"c.test/*\", zone_name = \"c.test\" }\n"})
	if !strings.Contains(r.stdout, "b.test") {
		t.Fatalf("%s", r.stdout)
	}
}

func TestDraftNoConfig(t *testing.T) {
	r := draftIn(t, nil)
	if r.code == 0 || !strings.Contains(r.stderr, "not_found") ||
		!strings.Contains(r.stderr, "no wrangler.toml, wrangler.json or wrangler.jsonc") || r.stdout != "" {
		t.Fatalf("code %d:\n%s\n%s", r.code, r.stdout, r.stderr)
	}
}

// A config with no name or route still drafts the account grant.
func TestDraftBareConfig(t *testing.T) {
	r := draftIn(t, map[string]string{"wrangler.toml": `main = "x.ts"`})
	if r.code != 0 || !strings.Contains(r.stdout, `"Workers Scripts Write"`) || strings.Contains(r.stdout, "zones") {
		t.Fatalf("code %d:\n%s\n%s", r.code, r.stdout, r.stderr)
	}
}

func TestDraftBadConfig(t *testing.T) {
	r := draftIn(t, map[string]string{"wrangler.jsonc": `{"name": `})
	if r.code == 0 || !strings.Contains(r.stderr, "bad_request") {
		t.Fatalf("code %d:\n%s", r.code, r.stderr)
	}
}

func TestDraftRoundTrip(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"toml": {"wrangler.toml": tomlCfg}, "jsonc": {"wrangler.jsonc": jsoncCfg},
	} {
		r := draftIn(t, files)
		if _, err := cfscope.Parse([]byte(r.stdout)); err != nil {
			t.Errorf("%s: output does not parse: %v\n%s", name, err, r.stdout)
		}
	}
}

func TestDraftSendsNoRequest(t *testing.T) {
	// No socket is configured; a draft that tried the daemon would fail.
	if r := draftIn(t, map[string]string{"wrangler.toml": tomlCfg}); r.code != 0 {
		t.Fatalf("code %d: %s", r.code, r.stderr)
	}
}

func TestDraftUsage(t *testing.T) {
	for _, args := range [][]string{{"extra"}, {"--env"}, {"--bogus"}} {
		r := draftIn(t, map[string]string{"wrangler.toml": tomlCfg}, args...)
		if r.code == 0 || r.stdout != "" {
			t.Errorf("%v: code %d stdout %q", args, r.code, r.stdout)
		}
	}
}
