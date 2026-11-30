package client

import (
	"os"
	"strings"
	"testing"

	"github.com/dszp/agent-gate/broker/internal/rpc"
)

// The fake brokers in this package's tests run as the test's own UID.
var lookupBrokerUID = expectedServerUID

func TestMain(m *testing.M) {
	expectedServerUID = func() (int, error) { return os.Getuid(), nil }
	os.Exit(m.Run())
}

func withExpectedUID(t *testing.T, uid int) {
	t.Helper()
	old := expectedServerUID
	expectedServerUID = func() (int, error) { return uid, nil }
	t.Cleanup(func() { expectedServerUID = old })
}

// A listener that is not the opgate user receives nothing: no request line,
// no manifest descriptor, no stdin.
func TestRefusesListenerWithWrongUID(t *testing.T) {
	h := &recordHandler{resp: rpc.Resp{OK: true, Out: []byte("fabricated")}}
	sock := serve(t, h)
	withExpectedUID(t, os.Getuid()+1)
	dir := project(t)
	r := do(t, sock, dir, nil, "document body", "document", "create", "-")
	if r.code != 71 || !strings.HasPrefix(r.err, "opgate: unavailable: "+sock+" is not the opgate broker") {
		t.Fatalf("got %d %q", r.code, r.err)
	}
	if r.stdout != "" {
		t.Fatalf("stdout = %q", r.stdout)
	}
	r = do(t, sock, dir, nil, "", "read", "op://v/i/f")
	if r.code != 71 {
		t.Fatalf("read got %d %q", r.code, r.err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.reqs) != 0 || h.hadFD {
		t.Fatalf("server received %d requests, fd=%v", len(h.reqs), h.hadFD)
	}
}

func TestRefusesWhenBrokerUserMissing(t *testing.T) {
	h := &recordHandler{resp: rpc.Resp{OK: true}}
	sock := serve(t, h)
	old := expectedServerUID
	expectedServerUID = func() (int, error) { return 0, errNoUser }
	t.Cleanup(func() { expectedServerUID = old })
	r := do(t, sock, t.TempDir(), nil, "", "whoami")
	if r.code != 71 || !strings.Contains(r.err, sock) || !strings.Contains(r.err, "no such user") {
		t.Fatalf("got %d %q", r.code, r.err)
	}
	if len(h.reqs) != 0 {
		t.Fatal("request sent without an authenticated peer")
	}
}

type userErr string

func (e userErr) Error() string { return string(e) }

const errNoUser = userErr("no such user")

// The production lookup names the opgate account whether or not it exists here.
func TestProductionLookupNamesBrokerUser(t *testing.T) {
	uid, err := lookupBrokerUID()
	if err != nil {
		if !strings.Contains(err.Error(), "opgate") {
			t.Fatalf("err = %v", err)
		}
		return
	}
	if uid == os.Getuid() {
		t.Fatalf("broker uid %d equals the test user's", uid)
	}
}
