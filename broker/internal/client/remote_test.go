package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/relay"
	"github.com/dszp/agent-gate/broker/internal/rpc"
)

// These tests live in the client package, not next to the daemon fixture:
// the fake ssh is the test binary running relay.Run against the same
// rpc.Serve fake broker the other client tests use. The daemon's own relay
// behaviour is covered by internal/daemon/relay_test.go.

const (
	fakeSSHSocket = "OPGATE_TEST_FAKE_SSH_SOCKET" // set: this process is the fake ssh
	fakeSSHArgs   = "OPGATE_TEST_FAKE_SSH_ARGS"   // file the fake ssh records its argv in
	fakeSSHFail   = "OPGATE_TEST_FAKE_SSH_FAIL"   // set: print this to stderr and exit 255
)

// fakeSSH stands in for ssh. It ignores the options and the alias, as the
// real forced command ignores them, and relays stdin to the fake broker.
func fakeSSH() int {
	if p := os.Getenv(fakeSSHArgs); p != "" {
		os.WriteFile(p, []byte(strings.Join(os.Args[1:], "\n")), 0o600)
	}
	if msg := os.Getenv(fakeSSHFail); msg != "" {
		fmt.Fprintln(os.Stderr, msg)
		return 255
	}
	err := relay.Run(context.Background(), os.Stdin, os.Stdout, os.Getenv(fakeSSHSocket), func(*net.UnixConn) error { return nil })
	if err != nil {
		fmt.Fprintln(os.Stderr, "relay:", err)
		return 1
	}
	return 0
}

// shortDir is a directory whose path leaves room for a ControlPath socket.
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "ss")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func envOf(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestSSHArgsDefaultShares(t *testing.T) {
	cache := shortDir(t)
	args, err := sshArgs("opgate-host", envOf(nil), cache)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(cache, "opgate", "ssh")
	for _, want := range []string{"-T", "BatchMode=yes", "ControlMaster=auto", "ControlPersist=10m", "ControlPath=" + dir + "/%C"} {
		if !slices.Contains(args, want) {
			t.Errorf("args %q lack %q", args, want)
		}
	}
	if args[len(args)-1] != "opgate-host" {
		t.Errorf("alias is not last: %q", args)
	}
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("control dir %v, %v", fi, err)
	}
}

func TestSSHArgsTightensExistingDir(t *testing.T) {
	cache := shortDir(t)
	dir := filepath.Join(cache, "opgate", "ssh")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := sshArgs("opgate-host", envOf(nil), cache); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
}

func TestSSHArgsShareOff(t *testing.T) {
	cache := shortDir(t)
	args, err := sshArgs("opgate-host", envOf(map[string]string{"OPGATE_REMOTE_SHARE": "0"}), cache)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"-T", "BatchMode=yes", "ControlMaster=no", "ControlPath=none"} {
		if !slices.Contains(args, want) {
			t.Errorf("args %q lack %q", args, want)
		}
	}
	for _, a := range args {
		if strings.Contains(a, "ControlPersist") || strings.Contains(a, "ControlMaster=auto") {
			t.Errorf("sharing option %q with sharing off", a)
		}
	}
	if _, err := os.Stat(filepath.Join(cache, "opgate")); err == nil {
		t.Error("control directory created with sharing off")
	}
}

func TestSSHArgsPersist(t *testing.T) {
	args, err := sshArgs("opgate-host", envOf(map[string]string{"OPGATE_REMOTE_PERSIST": "30m"}), shortDir(t))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(args, "ControlPersist=30m") || slices.Contains(args, "ControlPersist=10m") {
		t.Fatalf("args %q", args)
	}
	for _, bad := range []string{"soon", "10m,ProxyCommand=x", "-1", "10 m"} {
		if _, err := sshArgs("opgate-host", envOf(map[string]string{"OPGATE_REMOTE_PERSIST": bad}), shortDir(t)); err == nil {
			t.Errorf("persist %q accepted", bad)
		}
	}
}

func TestSSHAliasRejected(t *testing.T) {
	for _, alias := range []string{"-oProxyCommand=x", "-p", "", "two words", "tab\there", "new\nline"} {
		if _, err := sshArgs(alias, envOf(nil), shortDir(t)); err == nil {
			t.Errorf("alias %q accepted", alias)
		}
	}
}

func TestSSHArgsRejectsLongControlPath(t *testing.T) {
	long := filepath.Join(shortDir(t), strings.Repeat("d", 100))
	if _, err := sshArgs("opgate-host", envOf(nil), long); err == nil || !strings.Contains(err.Error(), "OPGATE_REMOTE_SHARE=0") {
		t.Fatalf("err %v", err)
	}
	if _, err := sshArgs("opgate-host", envOf(map[string]string{"OPGATE_REMOTE_SHARE": "0"}), long); err != nil {
		t.Fatalf("sharing off still checks the path: %v", err)
	}
}

// remoteEnv wires a client run to the fake ssh and the fake broker at sock.
func remoteEnv(t *testing.T, sock string, extra map[string]string) (func(string) string, []string) {
	t.Helper()
	cache := shortDir(t)
	old := userCacheDir
	userCacheDir = func() (string, error) { return cache, nil }
	t.Cleanup(func() { userCacheDir = old })
	vars := map[string]string{"OPGATE_REMOTE": "opgate-host", "OPGATE_SSH": os.Args[0], "OPGATE_REMOTE_SHARE": "0",
		// A local socket that must stay untouched: the remote path never dials it.
		"OPGATE_SOCKET": filepath.Join(cache, "no-such.sock")}
	for k, v := range extra {
		vars[k] = v
	}
	environ := append(os.Environ(), fakeSSHSocket+"="+sock)
	for k, v := range extra {
		if strings.HasPrefix(k, "OPGATE_TEST_") {
			environ = append(environ, k+"="+v)
		}
	}
	return envOf(vars), environ
}

func runRemote(t *testing.T, getenv func(string) string, environ []string, cwd string, args ...string) result {
	t.Helper()
	var out, errb bytes.Buffer
	code := Run(args, Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, Cwd: cwd, Getenv: getenv, Environ: environ})
	return result{code, out.String(), errb.String()}
}

func TestRemoteTransport(t *testing.T) {
	argsFile := filepath.Join(shortDir(t), "argv")
	h := &recordHandler{resp: rpc.Resp{OK: true, Out: []byte("s3cret")}}
	sock := serve(t, h)
	getenv, environ := remoteEnv(t, sock, map[string]string{fakeSSHArgs: argsFile, "OPGATE_REASON": "deploy"})

	t.Run("read with manifest", func(t *testing.T) {
		proj := project(t)
		r := runRemote(t, getenv, environ, proj, "read", "op://v/i/f")
		if r.code != 0 || r.stdout != "s3cret" {
			t.Fatalf("got %+v", r)
		}
		q := h.last()
		if q.Op != "read" || q.Args[0] != "op://v/i/f" || q.Reason != "deploy" || q.ProjectLabel != proj {
			t.Fatalf("req %+v", q)
		}
		if !h.hadFD || string(h.fd) != `{"secrets":[]}` {
			t.Fatalf("manifest not delivered through the relay: %q", h.fd)
		}
		argv, _ := os.ReadFile(argsFile)
		got := strings.Split(string(argv), "\n")
		if !slices.Contains(got, "-T") || !slices.Contains(got, "BatchMode=yes") || got[len(got)-1] != "opgate-host" {
			t.Fatalf("ssh argv %q", got)
		}
	})

	t.Run("status without manifest", func(t *testing.T) {
		h.hadFD = false
		r := runRemote(t, getenv, environ, t.TempDir(), "status")
		if r.code != 0 {
			t.Fatalf("got %+v", r)
		}
		if h.last().Op != "status" || h.hadFD {
			t.Fatalf("req %+v, fd %v", h.last(), h.hadFD)
		}
	})

	t.Run("failure word passes through", func(t *testing.T) {
		h.resp = rpc.Resp{Word: "denied", Detail: "approval decision"}
		defer func() { h.resp = rpc.Resp{OK: true, Out: []byte("s3cret")} }()
		r := runRemote(t, getenv, environ, t.TempDir(), "whoami")
		if r.code != rpc.ExitCode("denied") || !strings.Contains(r.err, "denied") {
			t.Fatalf("got %+v", r)
		}
	})
}

func TestRemoteGitSign(t *testing.T) {
	noTTY(t)
	h := &signHandler{sign: rpc.Resp{OK: true, Out: []byte("-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n")}}
	sock := serve(t, h)
	getenv, environ := remoteEnv(t, sock, map[string]string{"OPGATE_REASON": "example reason"})
	dir, pubFile, buf, _ := signFiles(t)
	r := runRemote(t, getenv, environ, dir, "git-sign", "-Y", "sign", "-n", "git", "-f", pubFile, "-U", buf)
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	sig, err := os.ReadFile(buf + ".sig")
	if err != nil || !bytes.Equal(sig, h.sign.Out) {
		t.Fatalf("signature file %q, %v", sig, err)
	}
	if reqs := h.signReqs(); len(reqs) != 1 || string(reqs[0].Stdin) != tagObject {
		t.Fatalf("requests %+v", reqs)
	}
}

// gate holds the handler's answer until released, so two requests are
// provably in flight at once.
type gateHandler struct {
	mu      sync.Mutex
	arrived int
	all     chan struct{}
	want    int
}

func (g *gateHandler) Handle(_ context.Context, _ audit.Caller, r rpc.Req, _ *os.File) (rpc.Resp, func(bool)) {
	g.mu.Lock()
	g.arrived++
	if g.arrived == g.want {
		close(g.all)
	}
	g.mu.Unlock()
	<-g.all
	return rpc.Resp{OK: true, Out: []byte("answer:" + r.Args[0])}, nil
}

func TestTwoRequestsTwoRelays(t *testing.T) {
	g := &gateHandler{all: make(chan struct{}), want: 2}
	sock := serve(t, g)
	getenv, environ := remoteEnv(t, sock, nil)
	cwd := t.TempDir()
	res := make([]result, 2)
	var wg sync.WaitGroup
	for i := range res {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res[i] = runRemote(t, getenv, environ, cwd, "ref-id", fmt.Sprintf("op://v/i/f%d", i))
		}()
	}
	wg.Wait()
	for i, r := range res {
		want := fmt.Sprintf("answer:op://v/i/f%d", i)
		if r.code != 0 || !strings.Contains(r.stdout, want) {
			t.Errorf("call %d: %+v, want %q", i, r, want)
		}
	}
}

func TestRemoteSSHFailureShowsStderr(t *testing.T) {
	sock := serve(t, &recordHandler{resp: rpc.Resp{OK: true}})
	getenv, environ := remoteEnv(t, sock, map[string]string{fakeSSHFail: "Host key verification failed."})
	r := runRemote(t, getenv, environ, t.TempDir(), "whoami")
	if r.code != rpc.ExitCode("unavailable") || !strings.Contains(r.err, "Host key verification failed.") {
		t.Fatalf("got %+v", r)
	}
}

func TestRemoteSSHStderrBounded(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "e")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Write(bytes.Repeat([]byte("x"), 3*maxSSHStderr))
	if got := readStderr(f); len(got) != maxSSHStderr {
		t.Fatalf("kept %d bytes, want %d", len(got), maxSSHStderr)
	}
}

func TestSSHArgsPersistZeroRejected(t *testing.T) {
	for _, bad := range []string{"0", "0m", "00", "0s0m"} {
		if _, err := sshArgs("opgate-host", envOf(map[string]string{"OPGATE_REMOTE_PERSIST": bad}), shortDir(t)); err == nil {
			t.Errorf("persist %q accepted", bad)
		}
	}
}

func TestSSHArgsNoCacheDirTurnsSharingOff(t *testing.T) {
	args, err := sshArgs("opgate-host", envOf(nil), "")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ControlMaster=no", "ControlPath=none"} {
		if !slices.Contains(args, want) {
			t.Errorf("args %q lack %q", args, want)
		}
	}
	// callRemote, too: a failing cache lookup must not fall back to /tmp.
	old := userCacheDir
	userCacheDir = func() (string, error) { return "", errors.New("no home") }
	defer func() { userCacheDir = old }()
	sock := serve(t, &recordHandler{resp: rpc.Resp{OK: true, Out: []byte("x")}})
	getenv, environ := remoteEnv(t, sock, map[string]string{"OPGATE_REMOTE_SHARE": ""})
	userCacheDir = func() (string, error) { return "", errors.New("no home") }
	if r := runRemote(t, getenv, environ, t.TempDir(), "whoami"); r.code != 0 {
		t.Fatalf("got %+v", r)
	}
	if _, err := os.Stat(filepath.Join(os.TempDir(), "opgate", "ssh")); err == nil {
		t.Fatal("control dir created under the temp directory")
	}
}

func TestSSHArgsRefusesSymlinkedControlDir(t *testing.T) {
	cache := shortDir(t)
	target := shortDir(t)
	if err := os.MkdirAll(filepath.Join(cache, "opgate"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(cache, "opgate", "ssh")); err != nil {
		t.Fatal(err)
	}
	_, err := sshArgs("opgate-host", envOf(nil), cache)
	var fl *failure
	if !errors.As(err, &fl) || fl.word != "unavailable" {
		t.Fatalf("err %v", err)
	}
	// The same for the parent.
	cache = shortDir(t)
	if err := os.Symlink(target, filepath.Join(cache, "opgate")); err != nil {
		t.Fatal(err)
	}
	if _, err := sshArgs("opgate-host", envOf(nil), cache); err == nil {
		t.Fatal("symlinked parent accepted")
	}
}

// A control dir of ours with a wide mode is fixed to 0700, not refused.
func TestSSHArgsFixesWideControlDir(t *testing.T) {
	cache := shortDir(t)
	dir := filepath.Join(cache, "opgate", "ssh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := sshArgs("opgate-host", envOf(nil), cache); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
}

// The parent is not ours to tighten: group- or world-writable is refused.
func TestSSHArgsRefusesWritableParent(t *testing.T) {
	cache := shortDir(t)
	parent := filepath.Join(cache, "opgate")
	if err := os.MkdirAll(filepath.Join(parent, "ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o777); err != nil {
		t.Fatal(err)
	}
	_, err := sshArgs("opgate-host", envOf(nil), cache)
	var fl *failure
	if !errors.As(err, &fl) || fl.word != "unavailable" {
		t.Fatalf("err %v", err)
	}
	if fi, _ := os.Stat(parent); fi.Mode().Perm() != 0o777 {
		t.Fatalf("parent chmodded to %v", fi.Mode().Perm())
	}
}

// holdHandler blocks until released and reports whether its context ended,
// which is what the daemon does when the connection drops.
type holdHandler struct {
	started   chan struct{}
	cancelled chan struct{}
	release   chan struct{}
}

func newHoldHandler() *holdHandler {
	return &holdHandler{make(chan struct{}), make(chan struct{}), make(chan struct{})}
}

func (h *holdHandler) Handle(ctx context.Context, _ audit.Caller, _ rpc.Req, _ *os.File) (rpc.Resp, func(bool)) {
	close(h.started)
	select {
	case <-ctx.Done():
		close(h.cancelled)
	case <-h.release:
	}
	return rpc.Resp{OK: true}, nil
}

// The deadline kills ssh and call returns promptly; ssh dying closes the
// relay's stdin, so the broker sees the request withdrawn.
func TestRemoteDeadlineKillsSSHAndCancelsRequest(t *testing.T) {
	old := baseDeadline
	baseDeadline = 500 * time.Millisecond
	defer func() { baseDeadline = old }()
	h := newHoldHandler()
	defer close(h.release)
	sock := serve(t, h)
	getenv, environ := remoteEnv(t, sock, nil)
	start := time.Now()
	r := runRemote(t, getenv, environ, t.TempDir(), "whoami")
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("call took %v", took)
	}
	if r.code != rpc.ExitCode("unavailable") || !strings.Contains(r.err, "timed out") {
		t.Fatalf("got %+v", r)
	}
	select {
	case <-h.started:
	default:
		t.Fatal("request never reached the broker")
	}
	select {
	case <-h.cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("broker did not see the request withdrawn")
	}
}

func TestRemoteManifestTooLargeNeverDials(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "m")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(bytes.Repeat([]byte("x"), relay.MaxManifest+1)); err != nil {
		t.Fatal(err)
	}
	// ssh points at nothing: reaching it would fail with a different word.
	s := &session{Env{Getenv: envOf(map[string]string{"OPGATE_SSH": "/nonexistent/ssh", "OPGATE_REMOTE_SHARE": "0"})}}
	_, err = s.callRemote("opgate-host", []byte("{}\n"), f)
	var fl *failure
	if !errors.As(err, &fl) || fl.word != "unsupported" {
		t.Fatalf("err %v", err)
	}
}
