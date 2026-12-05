package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/rpc"
)

const tagObject = "object 0123456789abcdef0123456789abcdef01234567\ntype commit\ntag v1.2.3\ntagger Example <dev@example.com> 1700000000 +0000\n\nRelease\n"

// signHandler answers status with a page and git-sign with sign.
type signHandler struct {
	mu   sync.Mutex
	reqs []rpc.Req
	sign rpc.Resp
}

func (h *signHandler) Handle(_ context.Context, _ audit.Caller, r rpc.Req, _ *os.File) (rpc.Resp, func(bool)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.reqs = append(h.reqs, r)
	if r.Op == "status" {
		return rpc.Resp{OK: true, PageURL: "https://opgate.example.ts.net"}, nil
	}
	return h.sign, nil
}

func (h *signHandler) signReqs() []rpc.Req {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []rpc.Req
	for _, r := range h.reqs {
		if r.Op == "git-sign" {
			out = append(out, r)
		}
	}
	return out
}

// signFiles writes a public key file and a tag buffer as git would.
func signFiles(t *testing.T) (dir, pubFile, buf, pubLine string) {
	t.Helper()
	dir = t.TempDir()
	raw, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	pubLine = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	pubFile, buf = filepath.Join(dir, "key.pub"), filepath.Join(dir, ".git_signing_buffer_tmp")
	if err := os.WriteFile(pubFile, []byte(pubLine+" dev@example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(buf, []byte(tagObject), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, pubFile, buf, pubLine
}

// fakeTTY stands in for the controlling terminal.
type fakeTTY struct{ bytes.Buffer }

func (*fakeTTY) Close() error { return nil }

func TestGitSignWritesSignature(t *testing.T) {
	tty := &fakeTTY{}
	old := openTTY
	openTTY = func() (io.WriteCloser, error) { return tty, nil }
	defer func() { openTTY = old }()
	h := &signHandler{sign: rpc.Resp{OK: true, Out: []byte("-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n")}}
	sock := serve(t, h)
	dir, pubFile, buf, pubLine := signFiles(t)
	r := do(t, sock, dir, map[string]string{"OPGATE_GIT_SIGN_ITEM": "release-tags", "OPGATE_REASON": "example reason"}, "",
		"git-sign", "-Y", "sign", "-n", "git", "-f", pubFile, "-U", buf)
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	// git hides the program's stderr unless signing fails, so the line also
	// reaches the terminal.
	wantLine := "waiting for approval of tag v1.2.3 on the opgate page:\nhttps://opgate.example.ts.net\n"
	if !strings.Contains(r.err, wantLine) || !strings.Contains(tty.String(), wantLine) {
		t.Fatalf("stderr %q, terminal %q", r.err, tty.String())
	}
	sig, err := os.ReadFile(buf + ".sig")
	if err != nil || !bytes.Equal(sig, h.sign.Out) {
		t.Fatalf("signature file %q, %v", sig, err)
	}
	reqs := h.signReqs()
	if len(reqs) != 1 {
		t.Fatalf("requests %+v", reqs)
	}
	req := reqs[0]
	if !slices.Equal(req.Args, []string{"release-tags", pubLine, "git"}) || string(req.Stdin) != tagObject ||
		req.Wait <= 0 || req.Reason != "example reason" {
		t.Fatalf("request %+v", req)
	}
}

func noTTY(t *testing.T) {
	old := openTTY
	openTTY = func() (io.WriteCloser, error) { return nil, errors.New("no terminal") }
	t.Cleanup(func() { openTTY = old })
}

func TestGitSignDefaultItemAndFailure(t *testing.T) {
	noTTY(t)
	h := &signHandler{sign: rpc.Resp{Word: "denied", Detail: "approval decision", RequestID: "QQQQQQQQQQQQQQQQQQQQQQ"}}
	sock := serve(t, h)
	dir, pubFile, buf, _ := signFiles(t)
	r := do(t, sock, dir, map[string]string{"OPGATE_REASON": "x"}, "", "git-sign", "-Y", "sign", "-n", "git", "-f", pubFile, buf)
	if r.code != rpc.ExitCode("denied") || !strings.Contains(r.err, "opgate wait QQQQQQQQQQQQQQQQQQQQQQ") {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	if _, err := os.Stat(buf + ".sig"); err == nil {
		t.Fatal("signature file written after a refusal")
	}
	if reqs := h.signReqs(); len(reqs) != 1 || reqs[0].Args[0] != "git-sign" {
		t.Fatalf("requests %+v", reqs)
	}
}

func TestGitSignRefusedLocally(t *testing.T) {
	noTTY(t)
	h := &signHandler{sign: rpc.Resp{OK: true}}
	sock := serve(t, h)
	dir, pubFile, buf, _ := signFiles(t)
	priv := filepath.Join(dir, "id")
	if err := os.WriteFile(priv, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big, bytes.Repeat([]byte("x"), rpc.GitSignPayloadMax+1), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := map[string][]string{
		"namespace":   {"-Y", "sign", "-n", "file", "-f", pubFile, buf},
		"no -Y":       {"sign", "-n", "git", "-f", pubFile, buf},
		"no key":      {"-Y", "sign", "-n", "git", buf},
		"no file":     {"-Y", "sign", "-n", "git", "-f", pubFile},
		"two files":   {"-Y", "sign", "-n", "git", "-f", pubFile, buf, buf},
		"option":      {"-Y", "sign", "-n", "git", "-O", "x", "-f", pubFile, buf},
		"private key": {"-Y", "sign", "-n", "git", "-f", priv, buf},
		"oversized":   {"-Y", "sign", "-n", "git", "-f", pubFile, big},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			r := do(t, sock, dir, map[string]string{"OPGATE_REASON": "x"}, "", append([]string{"git-sign"}, args...)...)
			if r.code == 0 {
				t.Fatalf("accepted: %s", r.err)
			}
		})
	}
	if reqs := h.signReqs(); len(reqs) != 0 {
		t.Fatalf("refused invocations reached the broker: %+v", reqs)
	}
}

// Verification needs no secret: it runs the real ssh-keygen unchanged.
func TestGitSignPassesVerifyToSSHKeygen(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not installed")
	}
	for _, op := range []string{"verify", "find-principals", "check-novalidate"} {
		args := []string{"-Y", op, "-n", "git", "-s", "x.sig"}
		var gotPath string
		var gotArgv []string
		var out bytes.Buffer
		code := Run(append([]string{"git-sign"}, args...), Env{
			Stdin: strings.NewReader(""), Stdout: &out, Stderr: &out, Cwd: t.TempDir(),
			Getenv:  func(string) string { return "" },
			Environ: []string{"PATH=" + os.Getenv("PATH")},
			Exec: func(path string, argv, _ []string) error {
				gotPath, gotArgv = path, argv
				return nil
			},
		})
		if code != 0 || gotPath != keygen || !slices.Equal(gotArgv, append([]string{"ssh-keygen"}, args...)) {
			t.Fatalf("%s: exit %d, exec %s %v (%s)", op, code, gotPath, gotArgv, out.String())
		}
	}
}

func TestWithoutUserinfo(t *testing.T) {
	cases := map[string]string{
		"https://user:secret@git.example.com/a/b.git":       "https://git.example.com/a/b.git",
		"https://git.example.com/a/b.git?token=secret#frag": "https://git.example.com/a/b.git",
		"ssh://git@git.example.com/a/b.git":                 "ssh://git.example.com/a/b.git",
		"git@git.example.com:a/b.git":                       "git.example.com:a/b.git",
		"git.example.com:a/b.git":                           "git.example.com:a/b.git",
		"https://git.example.com/a/b.git":                   "https://git.example.com/a/b.git",
		"https://user:sec%zzret@git.example.com/a/b.git":    "",
		"user:secret@git.example.com:a/b.git":               "",
		"git@git.example.com:a/b@c.git":                     "",
		"/srv/git/repo.git":                                 "/srv/git/repo.git",
	}
	for in, want := range cases {
		if got := withoutUserinfo(in); got != want {
			t.Errorf("withoutUserinfo(%q) = %q, want %q", in, got, want)
		}
	}
}

// The signature file must be new: an existing file or a symlink planted at
// <file>.sig is never written through.
func TestGitSignSigFileMustBeNew(t *testing.T) {
	noTTY(t)
	h := &signHandler{sign: rpc.Resp{OK: true, Out: []byte("sig\n")}}
	sock := serve(t, h)
	dir, pubFile, buf, _ := signFiles(t)
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, buf+".sig"); err != nil {
		t.Fatal(err)
	}
	r := do(t, sock, dir, map[string]string{"OPGATE_REASON": "x"}, "", "git-sign", "-Y", "sign", "-n", "git", "-f", pubFile, buf)
	if r.code == 0 {
		t.Fatal("wrote through a symlinked .sig")
	}
	if data, _ := os.ReadFile(target); string(data) != "keep" {
		t.Fatalf("symlink target changed: %q", data)
	}
	os.Remove(buf + ".sig")
	if err := os.WriteFile(buf+".sig", []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := do(t, sock, dir, map[string]string{"OPGATE_REASON": "x"}, "", "git-sign", "-Y", "sign", "-n", "git", "-f", pubFile, buf); r.code == 0 {
		t.Fatal("overwrote an existing .sig")
	}
	os.Remove(buf + ".sig")
	if r := do(t, sock, dir, map[string]string{"OPGATE_REASON": "x"}, "", "git-sign", "-Y", "sign", "-n", "git", "-f", pubFile, buf); r.code != 0 {
		t.Fatalf("fresh .sig: %d %s", r.code, r.err)
	}
	// Mode 0644 before the umask: never more than that.
	if st, err := os.Lstat(buf + ".sig"); err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&^0o644 != 0 {
		t.Fatalf("signature file mode: %v %v", st.Mode(), err)
	}
}
