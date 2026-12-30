package client

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/ghscope"
	"github.com/dszp/agent-gate/broker/internal/grants"
	"github.com/dszp/agent-gate/broker/internal/rpc"
)

var ghServed = rpc.Resp{OK: true, Values: map[string]string{
	"token": "ghs-example", "expires_at": "2030-01-01T00:00:00Z", "account": "example-org",
}}

func TestGHRunEnv(t *testing.T) {
	r := runCF(t, ghServed, []string{"KEEP=1", "PATH=/bin:/usr/bin"}, "gh", "run", "--wait", "5s", "--", "sh", "-c", "true")
	if r.code != 0 || !r.execed || !slices.Equal(r.argv, []string{"sh", "-c", "true"}) {
		t.Fatalf("got %+v", r)
	}
	for _, want := range []string{"GH_TOKEN=ghs-example", "GITHUB_TOKEN=ghs-example", "KEEP=1"} {
		if !slices.Contains(r.env, want) {
			t.Errorf("env lacks %s", want)
		}
	}
	q := r.reqs[0]
	if len(r.reqs) != 1 || q.Op != "gh-token" || len(q.Args) != 0 || q.Reason != "deploy the worker" || q.Wait != 5*time.Second || q.ProjectLabel == "" {
		t.Fatalf("reqs = %+v", r.reqs)
	}
	if strings.Contains(r.stdout+r.stderr, "ghs-example") {
		t.Fatal("gh run printed the token")
	}
}

func TestGHRunDropsInherited(t *testing.T) {
	r := runCF(t, ghServed, []string{"GH_TOKEN=stale", "GITHUB_TOKEN=old", "GH_TOKEN=stale2", "PATH=/bin:/usr/bin"}, "gh", "run", "--", "sh")
	count := map[string]int{}
	for _, kv := range r.env {
		k, v, _ := strings.Cut(kv, "=")
		count[k]++
		if (k == "GH_TOKEN" || k == "GITHUB_TOKEN") && v != "ghs-example" {
			t.Errorf("%s = %q", k, v)
		}
	}
	if count["GH_TOKEN"] != 1 || count["GITHUB_TOKEN"] != 1 {
		t.Fatalf("counts %v", count)
	}
}

func TestGHTokenAndChange(t *testing.T) {
	r := runCF(t, ghServed, nil, "gh", "token")
	if r.code != 0 || r.stdout != "ghs-example\n" || r.stderr != "" || len(r.reqs[0].Args) != 0 {
		t.Fatalf("got %+v", r)
	}
	r = runCF(t, ghServed, nil, "gh", "token", "--change", "abc")
	if r.code != 0 || !slices.Equal(r.reqs[0].Args, []string{"change", "abc"}) {
		t.Fatalf("change: %+v", r)
	}
	r = runCF(t, rpc.Resp{OK: true}, []string{"PATH=/bin:/usr/bin"}, "gh", "run", "--", "sh")
	if r.code != rpc.ExitCode("internal") || r.execed {
		t.Fatalf("no token: %+v", r)
	}
	r = runCF(t, rpc.Resp{Word: "scope_unsupported", Detail: "not installed"}, nil, "gh", "token")
	if r.code != 81 || r.stdout != "" {
		t.Fatalf("refusal: %+v", r)
	}
}

func TestGHUsage(t *testing.T) {
	for _, args := range [][]string{
		{"gh"}, {"gh", "bogus"}, {"gh", "run", "sh"}, {"gh", "run", "--"}, {"gh", "token", "extra"},
		{"gh", "token", "--change", ""}, {"gh", "request", "-i", "-"}, {"gh", "draft", "x"}, {"gh", "git-credential"},
	} {
		r := runCF(t, ghServed, []string{"PATH=/bin:/usr/bin"}, args...)
		if r.code != rpc.ExitCode("unsupported") || r.execed || len(r.reqs) != 0 {
			t.Errorf("%q: %+v", args, r)
		}
	}
}

func TestGHRequest(t *testing.T) {
	const scope = `{"repositories":["example-repo"],"permissions":{"contents":"read"}}`
	queued := rpc.Resp{Word: "not_approved", RequestID: "req-1", PageURL: "https://opgate.example/r/req-1"}
	// Inside a project.
	r := runCFIn(t, queued, scope, nil, "gh", "request", "--minter", "main", "--hours", "3", "-i", "-")
	if r.code != 0 || r.stdout != "req-1\n" || !strings.Contains(r.stderr, "GitHub change requested as req-1") ||
		!strings.Contains(r.stderr, "opgate gh run --change req-1") {
		t.Fatalf("got %+v", r)
	}
	q := r.reqs[0]
	if q.Op != "gh-request" || !slices.Equal(q.Args, []string{"main", "3"}) || string(q.Stdin) != scope || q.ProjectLabel == "" || q.Reason == "" {
		t.Fatalf("req = %+v", q)
	}
	// Outside one: no manifest, no project label.
	h := &recordHandler{resp: queued}
	res := do(t, serve(t, h), t.TempDir(), map[string]string{"OPGATE_REASON": "clone"}, scope, "gh", "request", "--minter", "main", "-i", "-")
	if res.code != 0 || res.stdout != "req-1\n" || h.hadFD || h.last().ProjectLabel != "" {
		t.Fatalf("outside: %+v req %+v", res, h.last())
	}
}

func TestStatusGitHubLine(t *testing.T) {
	now := time.Now()
	status := func(r rpc.Resp) string {
		r.OK, r.Status = true, &grants.Status{}
		res := do(t, serve(t, &recordHandler{resp: r}), t.TempDir(), nil, "", "status")
		if res.code != 0 {
			t.Fatalf("status: %+v", res)
		}
		return res.stdout
	}
	if out := status(rpc.Resp{}); strings.Contains(out, "GitHub") {
		t.Errorf("unconfigured: %q", out)
	}
	if out := status(rpc.Resp{GHConfigured: true}); !strings.Contains(out, "GitHub: off\n") {
		t.Errorf("off: %q", out)
	}
	end := now.Add(time.Minute)
	out := status(rpc.Resp{GHConfigured: true, GH: []rpc.GHStatus{
		{Kind: "daily", Project: "/example", Expires: now.Add(time.Hour), Until: end},
		{Kind: "change", Project: "/example", Change: "req-1", Expires: now.Add(time.Hour), Until: end},
	}})
	for _, want := range []string{"GitHub: 2 tokens\n", "  /example until ", "  req-1 until ", end.Local().Format("15:04")} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q: %q", want, out)
		}
	}
}

// repo writes a checkout whose .git/config is cfg.
func repo(t *testing.T, cfg string) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Mkdir(filepath.Join(d, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, ".git", "config"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return d
}

func remote(name, url string) string { return "[remote \"" + name + "\"]\n\turl = " + url + "\n" }

var draftMinters = rpc.Resp{OK: true, GHConfigured: true, GHMinters: map[string]string{
	"personal": "Example-User", "org": "example-org",
}}

func draft(t *testing.T, cwd string) result {
	t.Helper()
	return do(t, serve(t, &recordHandler{resp: draftMinters}), cwd, nil, "", "gh", "draft")
}

func checkDraft(t *testing.T, r result, minter string, repos ...string) {
	t.Helper()
	var got struct {
		GitHub json.RawMessage `json:"github"`
	}
	if r.code != 0 || json.Unmarshal([]byte(r.stdout), &got) != nil {
		t.Errorf("draft: %+v", r)
		return
	}
	s, err := ghscope.Parse(got.GitHub)
	if err != nil || s.Minter != minter || !slices.Equal(s.Repositories, repos) ||
		len(s.Permissions) != 2 || s.Permissions["contents"] != "write" || s.Permissions["pull_requests"] != "write" {
		t.Errorf("draft = %+v, %v; want %s %v", s, err, minter, repos)
	}
}

func TestDraftRemotes(t *testing.T) {
	const https = "https://github.com/example-org/example-repo.git"
	for name, c := range map[string]struct {
		cfg    string
		minter string
		repos  []string
		notes  []string
	}{
		"https .git":  {remote("origin", https), "org", []string{"example-repo"}, nil},
		"https bare":  {remote("origin", "https://github.com/example-org/example-repo"), "org", []string{"example-repo"}, nil},
		"scp":         {remote("origin", "git@github.com:example-org/example-repo.git"), "org", []string{"example-repo"}, []string{"switch", https}},
		"scp bare":    {remote("origin", "git@github.com:example-org/example-repo"), "org", []string{"example-repo"}, []string{https}},
		"ssh":         {remote("origin", "ssh://git@github.com/example-org/example-repo"), "org", []string{"example-repo"}, []string{https}},
		"owner case":  {remote("origin", "https://GitHub.com/EXAMPLE-USER/example-repo"), "personal", []string{"example-repo"}, nil},
		"userinfo":    {remote("origin", "https://x-access-token:ghs-leak@github.com/example-org/example-repo"), "org", []string{"example-repo"}, nil},
		"quoted":      {"[Remote \"origin\"]\n\tURL = \"" + https + "\" # main\n\tfetch = x\n[branch \"main\"]\n\turl = https://github.com/example-org/other\n", "org", []string{"example-repo"}, nil},
		"two repos":   {remote("fork", "https://github.com/example-org/second") + remote("origin", https), "org", []string{"example-repo", "second"}, nil},
		"other owner": {remote("origin", https) + remote("up", "https://github.com/someone-else/example-repo"), "org", []string{"example-repo"}, []string{"up", "someone-else", "matches no GitHub minter"}},
		"two minters": {remote("up", "https://github.com/example-user/mine") + remote("origin", https), "org", []string{"example-repo"}, []string{"up", "personal"}},
		"other host":  {remote("origin", https) + remote("lab", "git@git.example.test:example-org/x.git"), "org", []string{"example-repo"}, []string{"lab", "not a github.com"}},
	} {
		t.Run(name, func(t *testing.T) {
			r := draft(t, repo(t, c.cfg))
			checkDraft(t, r, c.minter, c.repos...)
			for _, n := range c.notes {
				if !strings.Contains(r.err, n) {
					t.Errorf("stderr lacks %q: %q", n, r.err)
				}
			}
			if c.notes == nil && r.err != "" {
				t.Errorf("stderr: %q", r.err)
			}
			if strings.Contains(r.stdout+r.err, "ghs-leak") {
				t.Error("printed a credential from a remote URL")
			}
		})
	}
}

func TestDraftRefusals(t *testing.T) {
	r := draft(t, repo(t, remote("origin", "https://github.com/someone-else/x")))
	if r.code != rpc.ExitCode("not_found") || r.stdout != "" || !strings.Contains(r.err, "matches no GitHub minter") {
		t.Errorf("unmatched: %+v", r)
	}
	r = draft(t, repo(t, ""))
	if r.code != rpc.ExitCode("not_found") {
		t.Errorf("no remotes: %+v", r)
	}
	r = draft(t, t.TempDir())
	if r.code != rpc.ExitCode("not_found") {
		t.Errorf("no repository: %+v", r)
	}
	r = do(t, serve(t, &recordHandler{resp: rpc.Resp{OK: true}}), repo(t, remote("origin", "https://github.com/example-org/x")), nil, "", "gh", "draft")
	if r.code != rpc.ExitCode("not_found") || !strings.Contains(r.err, "not configured") {
		t.Errorf("unconfigured: %+v", r)
	}
}

// An entry holds at most 500 repositories: a larger draft would be refused
// by the daemon, so none is printed.
func TestDraftRepositoryLimit(t *testing.T) {
	cfg := func(n int) string {
		var b strings.Builder
		for i := range n {
			b.WriteString(remote(fmt.Sprintf("r%d", i), fmt.Sprintf("https://github.com/example-org/repo-%d", i)))
		}
		return b.String()
	}
	var want []string
	for i := range 500 {
		want = append(want, fmt.Sprintf("repo-%d", i))
	}
	checkDraft(t, draft(t, repo(t, cfg(500))), "org", want...)
	r := draft(t, repo(t, cfg(501)))
	if r.code != rpc.ExitCode("bad_request") || r.stdout != "" || !strings.Contains(r.err, "501 repositories") ||
		!strings.Contains(r.err, "at most 500") || !strings.Contains(r.err, "by hand") {
		t.Errorf("501: code %d stdout %d bytes stderr %q", r.code, len(r.stdout), r.err)
	}
}

// A .git that cannot be examined is an error, never a reason to draft from
// an enclosing repository.
func TestDraftUnreadableGitEntry(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root is not refused")
	}
	sub := filepath.Join(repo(t, remote("origin", "https://github.com/example-org/outer")), "sub")
	if err := os.Mkdir(sub, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(sub, 0o700) })
	r := draft(t, sub)
	if r.code == 0 || r.stdout != "" || !strings.Contains(r.err, "permission denied") {
		t.Errorf("got %+v", r)
	}
}

// Draft from a subdirectory, and from a linked worktree, whose remotes live
// in the main checkout's common directory.
func TestDraftSubdirAndWorktree(t *testing.T) {
	main := repo(t, remote("origin", "https://github.com/example-org/example-repo"))
	sub := filepath.Join(main, "a", "b")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	checkDraft(t, draft(t, sub), "org", "example-repo")

	wt := t.TempDir()
	admin := filepath.Join(main, ".git", "worktrees", "wt")
	if err := os.MkdirAll(admin, 0o755); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	for path, text := range map[string]string{
		filepath.Join(wt, ".git"):         "gitdir: " + admin,
		filepath.Join(admin, "commondir"): "../..",
		filepath.Join(admin, "gitdir"):    filepath.Join(wt, ".git"),
	} {
		b.Reset()
		b.WriteString(text + "\n")
		if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	checkDraft(t, draft(t, wt), "org", "example-repo")
}
