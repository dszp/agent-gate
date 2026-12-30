package daemon

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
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
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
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
		// Read the request line before replying, as the daemon does: a
		// reply sent first races the relay's write of it (broken pipe).
		if _, err := bufio.NewReader(c).ReadString('\n'); err != nil {
			got <- err
			return
		}
		// Already on the wire, so the directory must be gone: nothing may
		// sit on disk during an approval wait.
		if left, _ := filepath.Glob(filepath.Join(tmp, "opgate-relay-*")); len(left) != 0 {
			got <- fmt.Errorf("temp dir left behind: %v", left)
			c.Write([]byte("{\"ok\":true}\n"))
			return
		}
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
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("spy never received the descriptor")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not finish")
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

// spyServer accepts connections on a fresh socket and reports every byte it
// receives (a descriptor message counts as bytes too).
func spyServer(t *testing.T) (sock string, received func() int) {
	t.Helper()
	sock = filepath.Join(t.TempDir(), "spy.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var mu sync.Mutex
	total := 0
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 4096)
				for {
					n, _, _, _, err := c.(*net.UnixConn).ReadMsgUnix(buf, make([]byte, 64))
					mu.Lock()
					total += n
					mu.Unlock()
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return sock, func() int { mu.Lock(); defer mu.Unlock(); return total }
}

func runWithInput(t *testing.T, sock string, verify func(*net.UnixConn) error, write func(io.Writer)) (string, error) {
	t.Helper()
	pr, pw := io.Pipe()
	t.Cleanup(func() { pw.Close() })
	done := make(chan error, 1)
	var out bytes.Buffer
	go func() { done <- relay.Run(context.Background(), pr, &out, sock, verify) }()
	go write(pw)
	select {
	case err := <-done:
		return out.String(), err
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not finish")
		return "", nil
	}
}

func TestRelayRefusesUnverifiedServer(t *testing.T) {
	sock, received := spyServer(t)
	out, err := runWithInput(t, sock, func(*net.UnixConn) error { return errors.New("wrong uid") }, func(w io.Writer) {
		noManifest(w)
		w.Write([]byte("{\"op\":\"status\"}\n"))
	})
	time.Sleep(50 * time.Millisecond)
	if err == nil || out != "" {
		t.Fatalf("err %v, out %q", err, out)
	}
	if n := received(); n != 0 {
		t.Fatalf("unverified server received %d bytes", n)
	}
}

func TestRelayRefusesOversizeRequestLine(t *testing.T) {
	sock, received := spyServer(t)
	_, err := runWithInput(t, sock, func(*net.UnixConn) error { return nil }, func(w io.Writer) {
		noManifest(w)
		w.Write(bytes.Repeat([]byte("a"), rpc.MaxRequest+1))
	})
	time.Sleep(50 * time.Millisecond)
	if err == nil {
		t.Fatal("oversize request line accepted")
	}
	if n := received(); n != 0 {
		t.Fatalf("daemon received %d bytes", n)
	}
}

// Bytes already buffered behind the request line are refused before the
// daemon is dialled.
func TestRelayRefusesBytesBehindRequestLine(t *testing.T) {
	sock, received := spyServer(t)
	_, err := runWithInput(t, sock, func(*net.UnixConn) error { return nil }, func(w io.Writer) {
		var b bytes.Buffer
		relay.WriteHeader(&b, nil, false)
		b.WriteString("{\"op\":\"status\"}\nx")
		w.Write(b.Bytes())
	})
	time.Sleep(50 * time.Millisecond)
	if !errors.Is(err, relay.ErrExtraInput) {
		t.Fatalf("err %v", err)
	}
	if n := received(); n != 0 {
		t.Fatalf("daemon received %d bytes", n)
	}
}
