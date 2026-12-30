package client

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/dszp/agent-gate/broker/internal/rpc"
)

const credIn = "capability[]=authtype\nprotocol=https\nhost=github.com\npath=example-org/example-repo.git\nwwwauth[]=Basic realm=\"x\"\n\n"

func cred(t *testing.T, resp rpc.Resp, env map[string]string, in, op string) (result, []rpc.Req) {
	t.Helper()
	h := &recordHandler{resp: resp}
	r := do(t, serve(t, h), project(t), env, in, "gh", "git-credential", op)
	h.mu.Lock()
	defer h.mu.Unlock()
	return r, slices.Clone(h.reqs)
}

func TestCredentialGet(t *testing.T) {
	r, reqs := cred(t, ghServed, nil, credIn, "get")
	if r.code != 0 || r.stdout != "username=x-access-token\npassword=ghs-example\n" || r.err != "" {
		t.Fatalf("got %+v", r)
	}
	if len(reqs) != 1 || reqs[0].Op != "gh-token" || !slices.Equal(reqs[0].Args, []string{"repo", "example-org/example-repo"}) || reqs[0].ProjectLabel == "" {
		t.Fatalf("reqs = %+v", reqs)
	}
	_, reqs = cred(t, ghServed, map[string]string{"OPGATE_GH_CHANGE": "abc"}, credIn, "get")
	if !slices.Equal(reqs[0].Args, []string{"repo", "example-org/example-repo", "change", "abc"}) {
		t.Fatalf("change: %q", reqs[0].Args)
	}
}

// A repository the grant does not reach gets no token, and git is told to
// stop rather than ask anyone else.
func TestCredentialOtherRepoRefused(t *testing.T) {
	refusal := rpc.Resp{Word: "not_approved", Detail: "the approved GitHub scope does not cover example-org/other",
		GHFallback: "quit", Values: map[string]string{"token": "ghs-must-not-appear"}}
	r, reqs := cred(t, refusal, nil, "protocol=https\nhost=github.com\npath=example-org/other.git\n", "get")
	if r.code != 0 || r.stdout != "quit=true\n" || !strings.Contains(r.err, "not_approved: the approved GitHub scope does not cover") {
		t.Fatalf("got %+v", r)
	}
	if strings.Contains(r.stdout+r.err, "password=") || strings.Contains(r.stdout+r.err, "ghs-must-not-appear") {
		t.Fatalf("leaked: %+v", r)
	}
	if !slices.Equal(reqs[0].Args, []string{"repo", "example-org/other"}) {
		t.Fatalf("args %q", reqs[0].Args)
	}
}

func TestCredentialQueuedShowsRequest(t *testing.T) {
	r, _ := cred(t, rpc.Resp{Word: "not_approved", Detail: "approval requested", RequestID: "req-1", PageURL: "https://opgate.example/r/req-1"}, nil, credIn, "get")
	if r.stdout != "quit=true\n" || !strings.Contains(r.err, "req-1") || !strings.Contains(r.err, "\nhttps://opgate.example/r/req-1\n") {
		t.Fatalf("got %+v", r)
	}
}

func TestCredentialAskpassFallback(t *testing.T) {
	r, _ := cred(t, rpc.Resp{Word: "locked", Detail: "nothing unlocked", GHFallback: "askpass"}, nil, credIn, "get")
	if r.code != 0 || r.stdout != "" || !strings.Contains(r.err, "locked: nothing unlocked") {
		t.Fatalf("got %+v", r)
	}
}

// Without an answer from the daemon the fallback setting is unknown: quit.
func TestCredentialUnavailableQuits(t *testing.T) {
	r := do(t, "/nonexistent/opgate.sock", project(t), nil, credIn, "gh", "git-credential", "get")
	if r.code != 0 || r.stdout != "quit=true\n" || !strings.Contains(r.err, "unavailable") {
		t.Fatalf("got %+v", r)
	}
}

// A token that would add lines to git's input is never passed on.
func TestCredentialBadToken(t *testing.T) {
	for _, tok := range []string{"", "a\nurl=https://example.test"} {
		r, _ := cred(t, rpc.Resp{OK: true, Values: map[string]string{"token": tok}}, nil, credIn, "get")
		if r.stdout != "quit=true\n" {
			t.Errorf("%q: %+v", tok, r)
		}
	}
}

func TestCredentialNoPath(t *testing.T) {
	r, reqs := cred(t, ghServed, nil, "protocol=https\nhost=github.com\n\n", "get")
	if r.code != 0 || r.stdout != "quit=true\n" || !strings.Contains(r.err, "set credential.useHttpPath=true") || len(reqs) != 0 {
		t.Fatalf("got %+v reqs %+v", r, reqs)
	}
}

func TestCredentialWrongHost(t *testing.T) {
	for _, in := range []string{
		"protocol=https\nhost=example.test\npath=o/r\n",
		"protocol=https\nhost=github.com.example.test\npath=o/r\n",
		"protocol=http\nhost=github.com\npath=o/r\n",
		"path=o/r\n",
		"protocol=https\n\nhost=github.com\npath=o/r\n", // a blank line ends the input
	} {
		r, reqs := cred(t, ghServed, nil, in, "get")
		if r.code != 0 || r.stdout != "" || len(reqs) != 0 {
			t.Errorf("%q: %+v reqs %d", in, r, len(reqs))
		}
	}
}

func TestCredentialStoreErase(t *testing.T) {
	// The password is part of the request: it precedes the blank line.
	in := strings.TrimSuffix(credIn, "\n") + "password=ghs-example\n\n"
	for _, op := range []string{"store", "erase", "capability"} {
		h := &recordHandler{resp: ghServed}
		sock := serve(t, h)
		stdin := strings.NewReader(in)
		var out, errb bytes.Buffer
		code := Run([]string{"gh", "git-credential", op}, Env{Stdin: stdin, Stdout: &out, Stderr: &errb, Cwd: project(t),
			Getenv: func(k string) string { return map[string]string{"OPGATE_SOCKET": sock}[k] }})
		h.mu.Lock()
		n := len(h.reqs)
		h.mu.Unlock()
		if code != 0 || out.Len() != 0 || errb.Len() != 0 || n != 0 || stdin.Len() != 0 {
			t.Errorf("%s: code %d stdout %q stderr %q reqs %d unread %d", op, code, out.String(), errb.String(), n, stdin.Len())
		}
	}
}

// Input over the limit is refused whole: the part that fits is never used.
func TestCredentialOversizedInput(t *testing.T) {
	prefix := strings.TrimSuffix(credIn, "\n")
	for name, in := range map[string]string{
		"many short lines": prefix + strings.Repeat("x=y\n", maxCredentialInput/4),
		"one long line":    prefix + "x=" + strings.Repeat("y", maxCredentialInput),
	} {
		r, reqs := cred(t, ghServed, nil, in, "get")
		if r.code != 0 || r.stdout != "quit=true\n" || len(reqs) != 0 || !strings.Contains(r.err, "cannot read git's request") {
			t.Errorf("%s: %+v reqs %d", name, r, len(reqs))
		}
	}
}
