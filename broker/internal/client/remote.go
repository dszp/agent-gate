package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/dszp/agent-gate/broker/internal/relay"
	"github.com/dszp/agent-gate/broker/internal/rpc"
)

// The remote transport: with OPGATE_REMOTE=<ssh alias> each request runs
// `ssh <alias>`, whose forced command is `opgate relay` on the broker host,
// and speaks the relay's framed protocol over ssh's stdin and stdout. There is
// no local socket, so verifyServer does not run here; trust in the far end
// comes from ssh's host-key check. Nothing in this file may be linux-only: it
// is what runs on the Mac.

const (
	defaultPersist = "10m"
	// maxSSHStderr bounds the ssh diagnostics kept for an error message.
	maxSSHStderr = 4 << 10
	// sshWaitDelay bounds how long Wait lingers on ssh's pipes after ssh
	// exits. A ControlMaster started by this very call can keep them open.
	sshWaitDelay = 3 * time.Second
	// muxSuffix is what ssh appends to ControlPath while it creates the
	// socket: "." and 16 random characters.
	muxSuffix = 17
	// cHashLen is the length of %C, a hex SHA-1.
	cHashLen = 40
)

// userCacheDir is os.UserCacheDir; a variable so tests can substitute it.
var userCacheDir = os.UserCacheDir

// persistRE is ssh's time format: digits with an optional unit, repeated
// ("90", "10m", "1h30m"). Checked so the value cannot be anything but a time.
var persistRE = regexp.MustCompile(`^([0-9]+[smhdwSMHDW]?)+$`)

// sockPathMax is the longest unix socket path, terminating NUL included.
func sockPathMax() int {
	if runtime.GOOS == "linux" {
		return 108
	}
	return 104 // macOS and the BSDs
}

// sshArgs is the argv after "ssh" for one remote call. The client's -o
// options take precedence over the host entry in ~/.ssh/config.
func sshArgs(alias string, env func(string) string, cacheDir string) ([]string, error) {
	// An alias beginning with "-" would be an ssh option (-oProxyCommand=...)
	// and whitespace has no place in a host name.
	if alias == "" || strings.HasPrefix(alias, "-") || strings.IndexFunc(alias, unicode.IsSpace) >= 0 {
		return nil, fmt.Errorf("OPGATE_REMOTE %q is not an ssh host alias", alias)
	}
	args := []string{"-T", "-o", "BatchMode=yes"}
	if env("OPGATE_REMOTE_SHARE") == "0" {
		return append(args, "-o", "ControlMaster=no", "-o", "ControlPath=none", "--", alias), nil
	}
	persist := defaultPersist
	if p := env("OPGATE_REMOTE_PERSIST"); p != "" {
		if !persistRE.MatchString(p) {
			return nil, fmt.Errorf("OPGATE_REMOTE_PERSIST %q is not a duration such as 10m", p)
		}
		persist = p
	}
	dir := filepath.Join(cacheDir, "opgate", "ssh")
	// macOS limits a unix socket path to 104 bytes. %C keeps the name to 40
	// hex characters, but a long home directory can still overflow, and ssh's
	// own error for that does not name the cause.
	if n := len(dir) + 1 + cHashLen + muxSuffix + 1; n > sockPathMax() {
		return nil, fmt.Errorf("ssh control socket path under %s would be %d bytes, over the %d-byte limit; set OPGATE_REMOTE_SHARE=0", dir, n, sockPathMax())
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("ssh control directory: %w", err)
	}
	// MkdirAll applies the umask and leaves an existing directory alone.
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("ssh control directory: %w", err)
	}
	return append(args,
		"-o", "ControlMaster=auto",
		"-o", "ControlPersist="+persist,
		"-o", "ControlPath="+filepath.Join(dir, "%C"),
		"--", alias), nil
}

// boundedBuf keeps the first maxSSHStderr bytes written and discards the
// rest, still reporting success so ssh never blocks on a full pipe.
type boundedBuf struct{ buf bytes.Buffer }

func (b *boundedBuf) Write(p []byte) (int, error) {
	if room := maxSSHStderr - b.buf.Len(); room > 0 {
		b.buf.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

// callRemote performs one exchange through ssh and the relay.
func (s *session) callRemote(alias string, line []byte, mf *os.File) (rpc.Resp, error) {
	var manifest []byte
	if mf != nil {
		// ReadAt from 0: the descriptor's offset belongs to manifest.Open.
		// Read one byte past the limit so an oversized file is detected
		// rather than silently truncated.
		var err error
		manifest, err = io.ReadAll(io.NewSectionReader(mf, 0, relay.MaxManifest+1))
		if err != nil {
			return rpc.Resp{}, fail("internal", "read manifest: %v", err)
		}
		if len(manifest) > relay.MaxManifest {
			return rpc.Resp{}, fail("unsupported", "manifest is over %d bytes, too large for a remote request", relay.MaxManifest)
		}
	}

	cache, err := userCacheDir()
	if err != nil {
		cache = os.TempDir()
	}
	args, err := sshArgs(alias, s.Getenv, cache)
	if err != nil {
		return rpc.Resp{}, fail("unsupported", "%v", err)
	}
	bin := s.Getenv("OPGATE_SSH")
	if bin == "" {
		if bin, err = exec.LookPath("ssh"); err != nil {
			return rpc.Resp{}, fail("unavailable", "ssh not found on PATH")
		}
	}

	req := rpc.Req{}
	_ = json.Unmarshal(line, &req) // only Wait is needed, to size the deadline
	ctx, cancel := context.WithTimeout(context.Background(), deadlineFor(req.Wait))
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.WaitDelay = sshWaitDelay
	if len(s.Environ) > 0 {
		cmd.Env = s.Environ
	}
	var stderr boundedBuf
	cmd.Stderr = &stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return rpc.Resp{}, fail("internal", "ssh stdin: %v", err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return rpc.Resp{}, fail("internal", "ssh stdout: %v", err)
	}
	if err := cmd.Start(); err != nil {
		return rpc.Resp{}, fail("unavailable", "start ssh: %v", err)
	}

	// The relay gives up if header and request line take over 10s, so they go
	// out at once. stdin then stays open: EOF after the request line cancels
	// the request. It is closed only once the response is in, or on failure.
	var once sync.Once
	closeIn := func() { once.Do(func() { in.Close() }) }
	defer closeIn()
	var resp rpc.Resp
	var rerr error
	func() {
		if err := relay.WriteHeader(in, manifest, mf != nil); err != nil {
			rerr = fmt.Errorf("send: %w", err)
			return
		}
		if _, err := in.Write(line); err != nil {
			rerr = fmt.Errorf("send: %w", err)
			return
		}
		raw, err := bufio.NewReader(io.LimitReader(out, relay.MaxResponse)).ReadBytes('\n')
		if err != nil {
			rerr = fmt.Errorf("no response: %w", err)
			return
		}
		if err := json.Unmarshal(raw, &resp); err != nil {
			rerr = fmt.Errorf("malformed response")
		}
	}()
	closeIn()
	if rerr != nil {
		// A dead ssh is the likelier story than a broken pipe, so wait for it
		// and show what it said: host-key and auth failures arrive on stderr.
		cmd.Process.Kill()
	}
	werr := cmd.Wait()
	if rerr != nil {
		msg := clean(strings.TrimSpace(stderr.buf.String()))
		if ctx.Err() != nil {
			return rpc.Resp{}, fail("unavailable", "ssh %s: timed out after %s", alias, deadlineFor(req.Wait))
		}
		if msg == "" {
			msg = rerr.Error()
			if werr != nil {
				msg += " (" + werr.Error() + ")"
			}
		}
		return rpc.Resp{}, fail("unavailable", "ssh %s: %s", alias, msg)
	}
	return resp, nil
}
