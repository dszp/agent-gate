package client

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/rpc"
)

var cfServed = rpc.Resp{OK: true, Values: map[string]string{
	"CLOUDFLARE_API_TOKEN": "cft-example", "CLOUDFLARE_ACCOUNT_ID": "<account-id>",
}}

type cfRun struct {
	code           int
	stdout, stderr string
	execed         bool
	argv, env      []string
	reqs           []rpc.Req
}

// runCF runs the client in process against a handler answering resp, with
// Exec captured instead of replacing the test process.
func runCF(t *testing.T, resp rpc.Resp, environ []string, args ...string) cfRun {
	t.Helper()
	return runCFIn(t, resp, "", environ, args...)
}

// runCFIn is runCF with stdin.
func runCFIn(t *testing.T, resp rpc.Resp, stdin string, environ []string, args ...string) cfRun {
	t.Helper()
	h := &recordHandler{resp: resp}
	sock := serve(t, h)
	var out, errb bytes.Buffer
	var r cfRun
	r.code = Run(args, Env{
		Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errb, Cwd: project(t),
		Getenv: func(k string) string {
			return map[string]string{"OPGATE_SOCKET": sock, "OPGATE_REASON": "deploy the worker"}[k]
		},
		Environ: environ,
		Exec: func(_ string, argv, envv []string) error {
			r.execed, r.argv, r.env = true, argv, envv
			return nil
		},
	})
	r.stdout, r.stderr = out.String(), errb.String()
	h.mu.Lock()
	r.reqs = slices.Clone(h.reqs)
	h.mu.Unlock()
	return r
}

func TestCFRunSetsEnv(t *testing.T) {
	r := runCF(t, cfServed, []string{"CLOUDFLARE_API_TOKEN=stale", "CLOUDFLARE_ACCOUNT_ID=old", "KEEP=1", "PATH=/bin:/usr/bin"},
		"cf", "run", "--wait", "5s", "--", "sh", "-c", "true")
	if r.code != 0 || !r.execed {
		t.Fatalf("code %d execed %v stderr %q", r.code, r.execed, r.stderr)
	}
	if !slices.Equal(r.argv, []string{"sh", "-c", "true"}) {
		t.Fatalf("argv = %q", r.argv)
	}
	count, vals := map[string]int{}, map[string]string{}
	for _, kv := range r.env {
		k, v, _ := strings.Cut(kv, "=")
		count[k]++
		vals[k] = v
	}
	for k, want := range map[string]string{"CLOUDFLARE_API_TOKEN": "cft-example", "CLOUDFLARE_ACCOUNT_ID": "<account-id>", "KEEP": "1"} {
		if count[k] != 1 || vals[k] != want {
			t.Errorf("%s: %d entries, value %q, want one %q", k, count[k], vals[k], want)
		}
	}
	if len(r.reqs) != 1 {
		t.Fatalf("requests = %+v", r.reqs)
	}
	q := r.reqs[0]
	if q.Op != "cf-token" || len(q.Args) != 0 || q.Reason != "deploy the worker" || q.Wait != 5*time.Second || q.ProjectLabel == "" {
		t.Fatalf("req = %+v", q)
	}
	if strings.Contains(r.stdout+r.stderr, "cft-example") {
		t.Fatal("cf run printed the token")
	}
}

func TestCFRunChange(t *testing.T) {
	r := runCF(t, cfServed, []string{"PATH=/bin:/usr/bin"}, "cf", "run", "--change", "abc", "--", "sh")
	if r.code != 0 || len(r.reqs) != 1 || !slices.Equal(r.reqs[0].Args, []string{"change", "abc"}) {
		t.Fatalf("code %d reqs %+v", r.code, r.reqs)
	}
}

// A token the daemon did not send is a failure, never an exec without it.
func TestCFRunMissingValue(t *testing.T) {
	r := runCF(t, rpc.Resp{OK: true, Values: map[string]string{"CLOUDFLARE_ACCOUNT_ID": "<account-id>"}}, []string{"PATH=/bin:/usr/bin"},
		"cf", "run", "--", "sh")
	if r.code != rpc.ExitCode("internal") || r.execed {
		t.Fatalf("code %d execed %v", r.code, r.execed)
	}
}

func TestCFTokenPrints(t *testing.T) {
	r := runCF(t, cfServed, nil, "cf", "token")
	if r.code != 0 || r.stdout != "cft-example\n" || r.stderr != "" || r.execed {
		t.Fatalf("got %+v", r)
	}
	if q := r.reqs[0]; q.Op != "cf-token" || len(q.Args) != 0 || q.Reason != "deploy the worker" {
		t.Fatalf("req = %+v", q)
	}
	r = runCF(t, cfServed, nil, "cf", "token", "--change", "abc")
	if r.code != 0 || !slices.Equal(r.reqs[0].Args, []string{"change", "abc"}) {
		t.Fatalf("change: %+v", r)
	}
	// Failure words come through with their exit codes.
	r = runCF(t, rpc.Resp{Word: "mint_failed", Detail: "Cloudflare returned 502: bad gateway"}, nil, "cf", "token")
	if r.code != 82 || r.stdout != "" || !strings.Contains(r.stderr, "mint_failed: Cloudflare returned 502") {
		t.Fatalf("mint_failed: %+v", r)
	}
}

func TestCFRunUsage(t *testing.T) {
	for _, args := range [][]string{
		{"cf"},
		{"cf", "bogus"},
		{"cf", "run", "sh"},                    // no --
		{"cf", "run"},                          // nothing at all
		{"cf", "run", "--"},                    // no command
		{"cf", "run", "--change", "abc", "sh"}, // flags, then no --
		{"cf", "run", "sh", "--", "x"},         // -- after the command
		{"cf", "token", "extra"},
		{"cf", "token", "--change", ""},
		{"cf", "run", "--change", "", "--", "sh"},
	} {
		r := runCF(t, cfServed, []string{"PATH=/bin:/usr/bin"}, args...)
		if r.code != rpc.ExitCode("unsupported") || r.execed || len(r.reqs) != 0 || !strings.HasPrefix(r.stderr, "opgate: unsupported: ") {
			t.Errorf("%q: code %d execed %v reqs %d stderr %q", args, r.code, r.execed, len(r.reqs), r.stderr)
		}
	}
}

func TestCFRequestClient(t *testing.T) {
	const scope = `{"zones":{"example.test":["DNS Write"]}}`
	queued := rpc.Resp{Word: "not_approved", Detail: "approval requested", RequestID: "req-1", PageURL: "https://opgate.example/r/req-1"}
	file := filepath.Join(t.TempDir(), "scope.json")
	if err := os.WriteFile(file, []byte(scope), 0600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		stdin string
		args  []string
		hours string
	}{
		"file":     {"", []string{"cf", "request", "--minter", "main", "--hours", "3", "-i", file}, "3"},
		"stdin":    {scope, []string{"cf", "request", "--minter", "main", "-i", "-"}, ""},
		"waitless": {scope, []string{"cf", "request", "--minter", "main", "--wait", "5m", "-i", "-"}, ""},
	} {
		r := runCFIn(t, queued, c.stdin, nil, c.args...)
		if r.code != 0 || r.stdout != "req-1\n" {
			t.Fatalf("%s: code %d stdout %q stderr %q", name, r.code, r.stdout, r.stderr)
		}
		if !strings.Contains(r.stderr, "opgate wait req-1") || !strings.Contains(r.stderr, "\nhttps://opgate.example/r/req-1\n") {
			t.Fatalf("%s: stderr %q", name, r.stderr)
		}
		if len(r.reqs) != 1 {
			t.Fatalf("%s: requests %+v", name, r.reqs)
		}
		q := r.reqs[0]
		if q.Op != "cf-request" || !slices.Equal(q.Args, []string{"main", c.hours}) || string(q.Stdin) != scope ||
			q.Reason != "deploy the worker" || q.ProjectLabel == "" || q.Wait != 0 {
			t.Fatalf("%s: req = %+v", name, q)
		}
	}
	// Refusals come through with their words.
	r := runCFIn(t, rpc.Resp{Word: "scope_denied", Detail: "permission group \"API Tokens Write\" is never granted"}, scope, nil,
		"cf", "request", "--minter", "main", "-i", "-")
	if r.code != 80 || r.stdout != "" || !strings.Contains(r.stderr, "scope_denied") {
		t.Fatalf("denied: %+v", r)
	}
	for _, args := range [][]string{
		{"cf", "request", "-i", "-"},                                    // no --minter
		{"cf", "request", "--minter", "main"},                           // no -i
		{"cf", "request", "--minter", "", "-i", "-"},                    // empty minter
		{"cf", "request", "--minter", "main", "--hours", "", "-i", "-"}, // empty hours
		{"cf", "request", "--minter", "main", "-i", "-", "extra"},
		{"cf", "request", "--minter", "main", "-i", filepath.Join(t.TempDir(), "missing.json")},
	} {
		r := runCFIn(t, queued, scope, nil, args...)
		if r.code != rpc.ExitCode("unsupported") || len(r.reqs) != 0 {
			t.Errorf("%q: code %d reqs %d stderr %q", args, r.code, len(r.reqs), r.stderr)
		}
	}
	// A scope over 16 KiB is refused before it is sent.
	big := `{"zones":{"example.test":["` + strings.Repeat("x", 17<<10) + `"]}}`
	if r := runCFIn(t, queued, big, nil, "cf", "request", "--minter", "main", "-i", "-"); r.code != rpc.ExitCode("bad_request") || len(r.reqs) != 0 {
		t.Fatalf("big scope: code %d reqs %d", r.code, len(r.reqs))
	}
}

// scope_changed queues a new request; the client prints its ID and link the
// way not_approved does, and exits 79.
func TestCFRunScopeChangedPrintsItsLink(t *testing.T) {
	changed := rpc.Resp{Word: "scope_changed", Detail: "the manifest's cloudflare entry differs from the approved scope; approval requested",
		RequestID: "req-2", PageURL: "https://opgate.example/r/req-2"}
	r := runCF(t, changed, nil, "cf", "run", "--", "true")
	want := "opgate: scope_changed: the manifest's cloudflare entry differs from the approved scope; approval requested; queued as request req-2\nApprove the request at:\nhttps://opgate.example/r/req-2\n"
	if r.code != rpc.ExitCode("scope_changed") || r.execed || r.stderr != want {
		t.Fatalf("code %d execed %v stderr %q, want %q", r.code, r.execed, r.stderr, want)
	}
	changed.PageURL = ""
	r = runCF(t, changed, nil, "cf", "run", "--", "true")
	if r.code != rpc.ExitCode("scope_changed") || !strings.Contains(r.stderr, "queued as request req-2; approve on the opgate page") {
		t.Fatalf("no page: code %d stderr %q", r.code, r.stderr)
	}
}

// A Cloudflare project command in a linked git worktree with no manifest
// of its own resolves to the main checkout's manifest and project, as every
// project command does (spec, Worktrees).
func TestCFTokenLinkedWorktreeUsesMainCheckout(t *testing.T) {
	main := project(t)
	if err := os.Mkdir(filepath.Join(main, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	wt, _ := filepath.EvalSymlinks(t.TempDir())
	admin := filepath.Join(main, ".git", "worktrees", "wt")
	if err := os.MkdirAll(admin, 0o755); err != nil {
		t.Fatal(err)
	}
	for path, text := range map[string]string{
		filepath.Join(wt, ".git"):         "gitdir: " + admin,
		filepath.Join(admin, "commondir"): "../..",
		filepath.Join(admin, "gitdir"):    filepath.Join(wt, ".git"),
	} {
		if err := os.WriteFile(path, []byte(text+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	h := &recordHandler{resp: cfServed}
	sock := serve(t, h)
	var out, errb bytes.Buffer
	code := Run([]string{"cf", "token"}, Env{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, Cwd: wt,
		Getenv: func(k string) string {
			return map[string]string{"OPGATE_SOCKET": sock, "OPGATE_REASON": "deploy the worker"}[k]
		},
	})
	if code != 0 || out.String() != "cft-example\n" {
		t.Fatalf("code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.reqs) != 1 || h.reqs[0].ProjectLabel != main {
		t.Fatalf("cf-token from the worktree named project %+v, want %s", h.reqs, main)
	}
}
