package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/manifest"
	"github.com/dszp/agent-gate/broker/internal/peer"
	"github.com/dszp/agent-gate/broker/internal/relay"
	"github.com/dszp/agent-gate/broker/internal/rpc"
)

// The relay's end-to-end tests live here, not in the relay package, because
// the daemon fixture is package-private. The daemon is the test process, so
// the relay's "broker" check is satisfied by the test's own UID.
func verifySelf(c *net.UnixConn) error { return nil }

// relayRun starts relay.Run on pipes. Closing in ends stdin.
type relayRun struct {
	in   *io.PipeWriter
	out  *bytes.Buffer
	done chan error
}

func (f *fixture) startRelay(header func(io.Writer), req rpc.Req) *relayRun {
	f.t.Helper()
	pr, pw := io.Pipe()
	r := &relayRun{in: pw, out: &bytes.Buffer{}, done: make(chan error, 1)}
	go func() { r.done <- relay.Run(context.Background(), pr, r.out, f.sock, verifySelf) }()
	header(pw)
	line, _ := json.Marshal(req)
	if _, err := pw.Write(append(line, '\n')); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { pw.Close() })
	return r
}

func (r *relayRun) wait(t *testing.T) error {
	t.Helper()
	select {
	case err := <-r.done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not finish")
		return nil
	}
}

func noManifest(w io.Writer) { relay.WriteHeader(w, nil, false) }

func TestRelayEndToEnd(t *testing.T) {
	f := newFixture(t)
	r := f.startRelay(noManifest, rpc.Req{Op: "status"})
	if err := r.wait(t); err != nil {
		t.Fatal(err)
	}
	var resp rpc.Resp
	if err := json.Unmarshal(r.out.Bytes(), &resp); err != nil || !resp.OK {
		t.Fatalf("status through relay: %q, %v", r.out.String(), err)
	}
}

func TestRelayManifestArrivesAsPrivateFile(t *testing.T) {
	f := newFixture(t)
	body, err := os.ReadFile(f.manifest)
	if err != nil {
		t.Fatal(err)
	}
	r := f.startRelay(func(w io.Writer) { relay.WriteHeader(w, body, true) },
		rpc.Req{Op: "read", Args: []string{testRef}, ProjectLabel: "/example", Reason: "example reason"})
	if err := r.wait(t); err != nil {
		t.Fatal(err)
	}
	var resp rpc.Resp
	if err := json.Unmarshal(r.out.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	// An unapproved read is queued only if the daemon accepted the manifest
	// descriptor as a project manifest.
	if resp.OK || resp.RequestID == "" || resp.Word == "unsupported" {
		t.Fatalf("manifest not accepted: %+v", resp)
	}
}

// The descriptor the relay passes must satisfy manifest.LoadFD: a regular
// file owned by the relay's UID, mode 0600, and already unlinked.
func TestRelayManifestFileProperties(t *testing.T) {
	f := newFixture(t)
	body, _ := os.ReadFile(f.manifest)
	got := make(chan error, 1)
	l, err := net.Listen("unix", f.dir+"/spy.sock")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			got <- err
			return
		}
		defer c.Close()
		mf, err := peer.RecvFirst(c.(*net.UnixConn))
		if err != nil {
			got <- err
			return
		}
		defer mf.Close()
		st, _ := mf.Stat()
		sys := st.Sys().(*syscall.Stat_t)
		switch {
		case !st.Mode().IsRegular() || st.Mode().Perm() != 0o600:
			got <- errors.New("mode " + st.Mode().String())
		case int(sys.Uid) != os.Getuid():
			got <- errors.New("owner")
		case sys.Nlink != 0:
			got <- errors.New("file still linked")
		default:
			_, err = manifest.LoadFD(mf, "/example", os.Getuid())
			got <- err
		}
		c.Write([]byte("{\"ok\":true}\n"))
	}()
	pr, pw := io.Pipe()
	defer pw.Close()
	done := make(chan error, 1)
	var out bytes.Buffer
	go func() { done <- relay.Run(context.Background(), pr, &out, f.dir+"/spy.sock", verifySelf) }()
	relay.WriteHeader(pw, body, true)
	pw.Write([]byte("{\"op\":\"status\"}\n"))
	if err := <-got; err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestRelayEOFCancels(t *testing.T) {
	f := newFixture(t)
	pub := f.addGitSign()
	r := f.startRelay(noManifest, gitSignReq("tags", pub, "git", exampleTag))
	f.waiting(1)
	if len(f.gitSignRows()) != 1 {
		t.Fatalf("rows: %+v", f.gitSignRows())
	}
	r.in.Close()
	if err := r.wait(t); !errors.Is(err, relay.ErrCancelled) {
		t.Fatalf("relay returned %v", err)
	}
	f.noGitSignRows()
	if r.out.Len() != 0 {
		t.Fatalf("output after cancel: %q", r.out.String())
	}
}

func TestRelayExtraBytesRefused(t *testing.T) {
	f := newFixture(t)
	pub := f.addGitSign()
	r := f.startRelay(noManifest, gitSignReq("tags", pub, "git", exampleTag))
	f.waiting(1)
	r.in.Write([]byte("x"))
	if err := r.wait(t); !errors.Is(err, relay.ErrExtraInput) {
		t.Fatalf("relay returned %v", err)
	}
	// The daemon connection closed too, so the request is withdrawn.
	f.noGitSignRows()
}

func TestRelayIgnoresOriginalCommand(t *testing.T) {
	t.Setenv("SSH_ORIGINAL_COMMAND", "rm -rf /")
	t.Setenv("OPGATE_SOCKET", "/nonexistent/opgate.sock")
	f := newFixture(t)
	r := f.startRelay(noManifest, rpc.Req{Op: "status"})
	if err := r.wait(t); err != nil {
		t.Fatal(err)
	}
	var resp rpc.Resp
	if err := json.Unmarshal(r.out.Bytes(), &resp); err != nil || !resp.OK {
		t.Fatalf("out %q, %v", r.out.String(), err)
	}
}

func TestRelayRefusesUnverifiedServer(t *testing.T) {
	f := newFixture(t)
	pr, pw := io.Pipe()
	defer pw.Close()
	done := make(chan error, 1)
	var out bytes.Buffer
	go func() {
		done <- relay.Run(context.Background(), pr, &out, f.sock, func(*net.UnixConn) error { return errors.New("wrong uid") })
	}()
	noManifest(pw)
	pw.Write([]byte("{\"op\":\"status\"}\n"))
	if err := <-done; err == nil || out.Len() != 0 {
		t.Fatalf("err %v, out %q", err, out.String())
	}
}
