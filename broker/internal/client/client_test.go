package client

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/grants"
	"github.com/dszp/agent-gate/broker/internal/rpc"
)

type recordHandler struct {
	mu    sync.Mutex
	reqs  []rpc.Req
	fd    []byte
	hadFD bool
	resp  rpc.Resp
}

func (h *recordHandler) Handle(_ context.Context, _ audit.Caller, r rpc.Req, m *os.File) (rpc.Resp, func(bool)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.reqs = append(h.reqs, r)
	if m != nil {
		h.hadFD = true
		b := make([]byte, 256)
		n, _ := m.ReadAt(b, 0)
		h.fd = b[:n]
	}
	return h.resp, nil
}

func (h *recordHandler) last() rpc.Req {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.reqs[len(h.reqs)-1]
}

func sockDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "cl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func serve(t *testing.T, h rpc.Handler) string {
	t.Helper()
	sock := filepath.Join(sockDir(t), "s")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { rpc.Serve(ctx, l, h, rpc.Limits{}); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return sock
}

type result struct {
	code        int
	stdout, err string
}

func do(t *testing.T, sock, cwd string, env map[string]string, stdin string, args ...string) result {
	t.Helper()
	var out, errb bytes.Buffer
	e := Env{
		Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errb, Cwd: cwd,
		Getenv: func(k string) string {
			if k == "OPGATE_SOCKET" {
				return sock
			}
			return env[k]
		},
		Environ: []string{"PATH=" + os.Getenv("PATH")},
	}
	code := Run(args, e)
	return result{code, out.String(), errb.String()}
}

func project(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	os.Mkdir(filepath.Join(d, ".agents"), 0o755)
	os.WriteFile(filepath.Join(d, ".agents", "vault.json"), []byte(`{"secrets":[]}`), 0o600)
	d, _ = filepath.EvalSymlinks(d)
	return d
}

func TestClientUnavailableFast(t *testing.T) {
	start := time.Now()
	r := do(t, filepath.Join(t.TempDir(), "absent.sock"), t.TempDir(), nil, "", "whoami")
	if r.code != 71 || !strings.HasPrefix(r.err, "opgate: unavailable: ") {
		t.Fatalf("got %d %q", r.code, r.err)
	}
	if time.Since(start) > 2500*time.Millisecond {
		t.Fatalf("took %v", time.Since(start))
	}
}

func TestClientUnavailableWhenServerHangs(t *testing.T) {
	sock := filepath.Join(sockDir(t), "s")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close() // accept, never answer
		}
	}()
	old := baseDeadline
	baseDeadline = 300 * time.Millisecond
	defer func() { baseDeadline = old }()
	start := time.Now()
	r := do(t, sock, t.TempDir(), nil, "", "whoami")
	if r.code != 71 || !strings.Contains(r.err, "unavailable") {
		t.Fatalf("got %d %q", r.code, r.err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
}

func TestWaitTimeoutBudget(t *testing.T) {
	if d := deadlineFor(3 * time.Second); d < 33*time.Second {
		t.Fatalf("deadline %v < 33s", d)
	}
	if d := deadlineFor(0); d != 30*time.Second {
		t.Fatalf("deadline %v, want 30s", d)
	}
}

func TestReadSendsRequestAndPrintsOut(t *testing.T) {
	h := &recordHandler{resp: rpc.Resp{OK: true, Out: []byte("s3cret")}}
	sock := serve(t, h)
	proj := project(t)
	r := do(t, sock, proj, map[string]string{"OPGATE_REASON": "deploy"}, "", "read", "--wait", "2s", "--account", "acme", "op://v/i/f")
	if r.code != 0 || r.stdout != "s3cret" {
		t.Fatalf("got %+v", r)
	}
	q := h.last()
	if q.Op != "read" || len(q.Args) != 1 || q.Args[0] != "op://v/i/f" || q.Reason != "deploy" ||
		q.Wait != 2*time.Second || q.Account != "acme" || q.ProjectLabel != proj || q.CwdLabel != proj {
		t.Fatalf("req = %+v", q)
	}
	if !h.hadFD || string(h.fd) != `{"secrets":[]}` {
		t.Fatalf("manifest fd not delivered: %q", h.fd)
	}
}

func TestReasonFallsBackToSesam(t *testing.T) {
	h := &recordHandler{resp: rpc.Resp{OK: true}}
	sock := serve(t, h)
	do(t, sock, t.TempDir(), map[string]string{"SESAM_REASON": "legacy"}, "", "whoami")
	if h.last().Reason != "legacy" {
		t.Fatalf("reason = %q", h.last().Reason)
	}
	if h.hadFD {
		t.Fatal("fd sent without a project")
	}
}

func TestErrorWordsMapToExitCodes(t *testing.T) {
	for word, code := range map[string]int{"denied": 78, "locked": 69, "no_reason": 65, "whatever": 70} {
		h := &recordHandler{resp: rpc.Resp{Word: word, Detail: "why"}}
		r := do(t, serve(t, h), t.TempDir(), nil, "", "check")
		if r.code != code || r.err != "opgate: "+word+": why\n" {
			t.Errorf("%s: got %d %q", word, r.code, r.err)
		}
	}
}

func TestQueuedRequest(t *testing.T) {
	h := &recordHandler{resp: rpc.Resp{Word: "not_approved", RequestID: "r-1"}}
	r := do(t, serve(t, h), t.TempDir(), nil, "", "read", "op://v/i/f")
	if r.code != 77 || r.err != "opgate: not_approved: queued as request r-1; approve on the opgate page\n" {
		t.Fatalf("got %+v", r)
	}
}

func TestInjectTemplateAndOutFile(t *testing.T) {
	h := &recordHandler{resp: rpc.Resp{OK: true, Out: []byte("rendered")}}
	sock := serve(t, h)
	dir := t.TempDir()
	in, out := filepath.Join(dir, "t.tpl"), filepath.Join(dir, "o.txt")
	os.WriteFile(in, []byte("tpl {{ op://v/i/f }}"), 0o600)
	r := do(t, sock, dir, nil, "", "inject", "-i", in, "-o", out)
	if r.code != 0 || r.stdout != "" {
		t.Fatalf("got %+v", r)
	}
	if string(h.last().Stdin) != "tpl {{ op://v/i/f }}" {
		t.Fatalf("stdin = %q", h.last().Stdin)
	}
	b, _ := os.ReadFile(out)
	st, _ := os.Stat(out)
	if string(b) != "rendered" || st.Mode().Perm() != 0o600 {
		t.Fatalf("out file %q %v", b, st.Mode())
	}
	// stdin to stdout
	r = do(t, sock, dir, nil, "from stdin", "inject")
	if r.stdout != "rendered" || string(h.last().Stdin) != "from stdin" {
		t.Fatalf("got %+v stdin=%q", r, h.last().Stdin)
	}
}

func TestItemPassesArgsThrough(t *testing.T) {
	h := &recordHandler{resp: rpc.Resp{OK: true, Out: []byte("{}")}}
	r := do(t, serve(t, h), t.TempDir(), nil, "", "item", "get", "my item", "--vault", "V")
	q := h.last()
	if r.code != 0 || q.Op != "item.get" || strings.Join(q.Args, "|") != "my item|--vault|V" {
		t.Fatalf("got %+v req=%+v", r, q)
	}
}

func TestUsageErrors(t *testing.T) {
	sock := "/nonexistent"
	for _, a := range [][]string{{}, {"bogus"}, {"read"}, {"run"}, {"item"}, {"read", "--nope", "x"}} {
		if r := do(t, sock, t.TempDir(), nil, "", a...); r.code != 64 {
			t.Errorf("%v: code %d %q", a, r.code, r.err)
		}
	}
}

func TestFIFOManifestFailsFast(t *testing.T) {
	d := t.TempDir()
	os.Mkdir(filepath.Join(d, ".agents"), 0o755)
	if err := mkfifo(filepath.Join(d, ".agents", "vault.json")); err != nil {
		t.Fatal(err)
	}
	done := make(chan result, 1)
	go func() { done <- do(t, "/nonexistent", d, nil, "", "read", "op://v/i/f") }()
	select {
	case r := <-done:
		if r.code != 64 {
			t.Fatalf("got %+v", r)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("client hung on a FIFO manifest")
	}
}

func TestParseEnvFile(t *testing.T) {
	refs, plain := parseEnvFile(strings.NewReader("# c\n\nA=op://v/i/f\nexport B=\"op://v/i/g\"\nC=plain\nD='x y'\nbad line\n"))
	if refs["A"] != "op://v/i/f" || refs["B"] != "op://v/i/g" || len(refs) != 2 {
		t.Fatalf("refs = %v", refs)
	}
	if plain["C"] != "plain" || plain["D"] != "x y" || len(plain) != 2 {
		t.Fatalf("plain = %v", plain)
	}
}

// TestRunSetsEnv re-executes the test binary as the client so the real
// syscall.Exec runs; the exec'd child (sh) prints the injected variable.
func TestRunSetsEnv(t *testing.T) {
	h := &recordHandler{resp: rpc.Resp{OK: true, Values: map[string]string{"MYVAR": "hunter2"}}}
	sock := serve(t, h)
	dir := t.TempDir()
	envf := filepath.Join(dir, "e.env")
	os.WriteFile(envf, []byte("MYVAR=op://v/i/f\nPLAIN=ok\n"), 0o600)
	cmd := exec.Command(os.Args[0], "-test.run=TestHelperRun", "--", "run", "--env-file", envf, "--", "sh", "-c", `echo "$MYVAR $PLAIN"`)
	cmd.Env = append(os.Environ(), "GO_WANT_HELPER=1", "OPGATE_SOCKET="+sock)
	cmd.Dir = dir
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("%v stderr=%q", err, errb.String())
	}
	if strings.TrimSpace(out.String()) != "hunter2 ok" {
		t.Fatalf("child saw %q", out.String())
	}
	if q := h.last(); q.Op != "run" || q.Env["MYVAR"] != "op://v/i/f" || len(q.Env) != 1 {
		t.Fatalf("req = %+v", q)
	}
}

func TestHelperRun(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER") != "1" {
		t.Skip("helper")
	}
	args := os.Args
	for i, a := range args {
		if a == "--" {
			args = args[i+1:]
			break
		}
	}
	os.Exit(Main(args))
}

var _ = audit.Caller{}

func TestQueuedMessageOnlyWithoutWait(t *testing.T) {
	h := &recordHandler{resp: rpc.Resp{Word: "not_approved", Detail: "no one approved", RequestID: "r-1"}}
	r := do(t, serve(t, h), t.TempDir(), nil, "", "read", "--wait", "1s", "op://v/i/f")
	if r.code != 77 || r.err != "opgate: not_approved: no one approved\n" {
		t.Fatalf("got %+v", r)
	}
}

func TestOnceImpliesWait(t *testing.T) {
	h := &recordHandler{resp: rpc.Resp{OK: true}}
	do(t, serve(t, h), t.TempDir(), nil, "", "read", "--once", "op://v/i/f")
	if q := h.last(); !q.Once || q.Wait != 10*time.Minute { // sentinel resolved to the server default cap
		t.Fatalf("req = %+v", q)
	}
	if d := deadlineFor(rpc.WaitServerMax); d != 10*time.Minute+30*time.Second {
		t.Fatalf("deadline %v", d)
	}
	// An explicit --wait wins.
	do(t, serve(t, h), t.TempDir(), nil, "", "read", "--once", "--wait", "5s", "op://v/i/f")
	if q := h.last(); q.Wait != 5*time.Second {
		t.Fatalf("req = %+v", q)
	}
}

func TestRequestFlagGone(t *testing.T) {
	if r := do(t, "/nonexistent", t.TempDir(), nil, "", "read", "--request", "x", "op://v/i/f"); r.code != 64 {
		t.Fatalf("got %+v", r)
	}
}

func TestInjectOutTightensExistingFile(t *testing.T) {
	h := &recordHandler{resp: rpc.Resp{OK: true, Out: []byte("rendered")}}
	sock := serve(t, h)
	dir := t.TempDir()
	out := filepath.Join(dir, "o.txt")
	os.WriteFile(out, []byte("old"), 0o644)
	os.Chmod(out, 0o644)
	r := do(t, sock, dir, nil, "tpl", "inject", "-o", out)
	if r.code != 0 {
		t.Fatalf("got %+v", r)
	}
	st, _ := os.Stat(out)
	b, _ := os.ReadFile(out)
	if st.Mode().Perm() != 0o600 || string(b) != "rendered" {
		t.Fatalf("mode %v content %q", st.Mode().Perm(), b)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Fatalf("temp file left behind: %v", ents)
	}
}

func runInProc(t *testing.T, resp rpc.Resp, environ []string, args ...string) (code int, execEnv []string, execed bool) {
	t.Helper()
	sock := serve(t, &recordHandler{resp: resp})
	dir := t.TempDir()
	envf := filepath.Join(dir, "e.env")
	os.WriteFile(envf, []byte("MYVAR=op://v/i/f\nPLAIN=new\n"), 0o600)
	var out, errb bytes.Buffer
	code = Run(append([]string{"run", "--env-file", envf, "--", "sh"}, args...), Env{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, Cwd: dir,
		Getenv:  func(k string) string { return map[string]string{"OPGATE_SOCKET": sock}[k] },
		Environ: environ,
		Exec: func(_ string, _, envv []string) error {
			execed, execEnv = true, envv
			return nil
		},
	})
	return
}

func TestRunDropsShadowingInheritedEnv(t *testing.T) {
	code, env, execed := runInProc(t, rpc.Resp{OK: true, Values: map[string]string{"MYVAR": "new-secret"}},
		[]string{"MYVAR=stale", "PLAIN=old", "KEEP=1", "PATH=/bin"})
	if code != 0 || !execed {
		t.Fatalf("code %d execed %v", code, execed)
	}
	count := map[string]int{}
	vals := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		count[k]++
		vals[k] = v
	}
	for k, want := range map[string]string{"MYVAR": "new-secret", "PLAIN": "new", "KEEP": "1", "PATH": "/bin"} {
		if count[k] != 1 || vals[k] != want {
			t.Errorf("%s: %d entries, value %q, want one %q", k, count[k], vals[k], want)
		}
	}
}

func TestRunFailsWhenValueMissing(t *testing.T) {
	code, _, execed := runInProc(t, rpc.Resp{OK: true, Values: map[string]string{}}, []string{"PATH=/bin"})
	if code != 70 || execed {
		t.Fatalf("code %d execed %v, want 70 and no exec", code, execed)
	}
}

func TestQueuedRequestPrintsItsLink(t *testing.T) {
	h := &recordHandler{resp: rpc.Resp{Word: "not_approved", RequestID: "r-1", PageURL: "https://opgate.example/r/r-1"}}
	r := do(t, serve(t, h), t.TempDir(), nil, "", "read", "op://v/i/f")
	want := "opgate: not_approved: queued as request r-1\nApprove the request at:\nhttps://opgate.example/r/r-1\n"
	if r.code != 77 || r.err != want {
		t.Fatalf("got %d %q, want %q", r.code, r.err, want)
	}
}

func TestLockedPrintsThePage(t *testing.T) {
	for word, want := range map[string]string{
		"locked":    "opgate: locked: not unlocked\nUnlock on the opgate page:\nhttps://opgate.example\n",
		"expired":   "opgate: expired: not unlocked\nUnlock on the opgate page:\nhttps://opgate.example\n",
		"no_reason": "opgate: no_reason: not unlocked\n",
	} {
		h := &recordHandler{resp: rpc.Resp{Word: word, Detail: "not unlocked", PageURL: "https://opgate.example"}}
		if r := do(t, serve(t, h), t.TempDir(), nil, "", "check"); r.err != want {
			t.Errorf("%s: got %q, want %q", word, r.err, want)
		}
	}
}

func TestStatusPrintsThePage(t *testing.T) {
	h := &recordHandler{resp: rpc.Resp{OK: true, Status: &grants.Status{}, PageURL: "https://opgate.example"}}
	r := do(t, serve(t, h), t.TempDir(), nil, "", "status")
	if !strings.HasSuffix(r.stdout, "Page: https://opgate.example\n") {
		t.Fatalf("status = %q", r.stdout)
	}
}

func TestItemTemplateTravelsInTheBody(t *testing.T) {
	tmpl := `{"fields":[{"id":"password","value":"s3cret"}]}`
	file := filepath.Join(t.TempDir(), "item.json")
	if err := os.WriteFile(file, []byte(tmpl), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		stdin string
		args  []string
	}{
		"stdin":          {tmpl, []string{"item", "create", "--vault", "V", "--set", "shared", "-"}},
		"template file":  {"", []string{"item", "create", "--vault", "V", "--set", "shared", "--template", file}},
		"template= file": {"", []string{"item", "edit", "x", "--vault", "V", "--set", "shared", "--template=" + file}},
	} {
		h := &recordHandler{resp: rpc.Resp{OK: true}}
		if r := do(t, serve(t, h), t.TempDir(), nil, c.stdin, c.args...); r.code != 0 {
			t.Fatalf("%s: %+v", name, r)
		}
		req := h.last()
		if string(req.Stdin) != tmpl || !slices.Contains(req.Args, "-") {
			t.Errorf("%s: args %v stdin %q", name, req.Args, req.Stdin)
		}
		for _, a := range req.Args {
			if strings.Contains(a, "s3cret") || strings.Contains(a, "--template") {
				t.Errorf("%s: argument %q carries the template", name, a)
			}
		}
	}
	h := &recordHandler{resp: rpc.Resp{OK: true}}
	if r := do(t, serve(t, h), t.TempDir(), nil, tmpl, "item", "create", "--vault", "V", "--set", "shared", "--template", file, "-"); r.code != 64 {
		t.Fatalf("--template with - = %+v, want refused", r)
	}
}
