package client

import (
	"bufio"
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
	"syscall"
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
	// sshWaitDelay matters only on the timeout path: when the deadline kills
	// ssh, a child it started (ProxyCommand, a ControlMaster) may still hold
	// stdin or stdout, and Wait gives up on them after this long. On a normal
	// exit there is no copy goroutine to wait for: stdin and stdout are pipes
	// this code owns and stderr is a file.
	sshWaitDelay = 3 * time.Second
	// muxSuffix is what ssh appends to ControlPath while it creates the
	// socket: "." and 16 random characters.
	muxSuffix = 17
	// cHashLen is the length of %C, a hex SHA-1.
	cHashLen = 40
)

// userCacheDir is os.UserCacheDir; a variable so tests can substitute it.
var userCacheDir = os.UserCacheDir

// nonzeroRE finds a nonzero digit. In OpenSSH a ControlPersist of 0 means the
// master never exits, so an all-zero value is refused.
var nonzeroRE = regexp.MustCompile(`[1-9]`)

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
// options take precedence over the host entry in ~/.ssh/config. An empty
// cacheDir (no user cache directory) turns sharing off: a shared temp
// directory would let another local user pre-create the control path.
func sshArgs(alias string, env func(string) string, cacheDir string) ([]string, error) {
	// An alias beginning with "-" would be an ssh option (-oProxyCommand=...)
	// and whitespace has no place in a host name.
	if alias == "" || strings.HasPrefix(alias, "-") || strings.IndexFunc(alias, unicode.IsSpace) >= 0 {
		return nil, fail("unsupported", "OPGATE_REMOTE %q is not an ssh host alias", alias)
	}
	args := []string{"-T", "-o", "BatchMode=yes"}
	if env("OPGATE_REMOTE_SHARE") == "0" || cacheDir == "" {
		return append(args, "-o", "ControlMaster=no", "-o", "ControlPath=none", "--", alias), nil
	}
	persist := defaultPersist
	if p := env("OPGATE_REMOTE_PERSIST"); p != "" {
		if !persistRE.MatchString(p) || !nonzeroRE.MatchString(p) {
			return nil, fail("unsupported", "OPGATE_REMOTE_PERSIST %q is not a nonzero duration such as 10m", p)
		}
		persist = p
	}
	parent := filepath.Join(cacheDir, "opgate")
	dir := filepath.Join(parent, "ssh")
	// macOS limits a unix socket path to 104 bytes. %C keeps the name to 40
	// hex characters, but a long home directory can still overflow, and ssh's
	// own error for that does not name the cause.
	if n := len(dir) + 1 + cHashLen + muxSuffix + 1; n > sockPathMax() {
		return nil, fail("unsupported", "ssh control socket path under %s would be %d bytes, over the %d-byte limit; set OPGATE_REMOTE_SHARE=0", dir, n, sockPathMax())
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fail("unavailable", "ssh control directory: %v", err)
	}
	if err := checkControlDir(parent, false); err != nil {
		return nil, err
	}
	if err := checkControlDir(dir, true); err != nil {
		return nil, err
	}
	return append(args,
		"-o", "ControlMaster=auto",
		"-o", "ControlPersist="+persist,
		"-o", "ControlPath="+filepath.Join(dir, "%C"),
		"--", alias), nil
}

// checkControlDir requires path to be a real directory (Lstat, so a symlink
// fails), owned by this user and not writable by group or others: anyone who
// can write there can plant or replace the control socket. exact is the
// control dir itself, which must be 0700; a wider mode of our own is
// tightened, but a directory owned by someone else is never touched.
func checkControlDir(path string, exact bool) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return fail("unavailable", "ssh control directory: %v", err)
	}
	if !fi.IsDir() {
		return fail("unavailable", "ssh control path %s is not a plain directory (symlink or file); set OPGATE_REMOTE_SHARE=0 or remove it", path)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return fail("unavailable", "ssh control directory %s is not owned by this user; set OPGATE_REMOTE_SHARE=0 or remove it", path)
	}
	if exact && fi.Mode().Perm() != 0o700 {
		if err := os.Chmod(path, 0o700); err != nil {
			return fail("unavailable", "ssh control directory: %v", err)
		}
		if fi, err = os.Lstat(path); err != nil || fi.Mode().Perm() != 0o700 {
			return fail("unavailable", "ssh control directory %s is not mode 0700", path)
		}
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fail("unavailable", "ssh control directory %s is writable by group or others; run chmod go-w on it or set OPGATE_REMOTE_SHARE=0", path)
	}
	return nil
}

// readStderr returns the first maxSSHStderr bytes of ssh's diagnostics.
func readStderr(f *os.File) string {
	if f == nil {
		return ""
	}
	b := make([]byte, maxSSHStderr)
	n, _ := f.ReadAt(b, 0)
	return clean(strings.TrimSpace(string(b[:n])))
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

	// No cache directory means no sharing (sshArgs treats "" that way).
	cache, err := userCacheDir()
	if err != nil {
		cache = ""
	}
	args, err := sshArgs(alias, s.Getenv, cache)
	if err != nil {
		return rpc.Resp{}, err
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
	// Stderr is an unlinked file, not a pipe: with *os.File Go starts no copy
	// goroutine, so Wait cannot linger on a ProxyCommand child holding it.
	// The file is private (O_EXCL, 0600) and holds only ssh's error text.
	// It is not size-capped: a capping writer is not an *os.File, so Go would
	// copy through a pipe and Wait would again hang on such a child (up to
	// sshWaitDelay on every call), and Go cannot set RLIMIT_FSIZE on the
	// child alone. Its size is bounded by the session instead: ssh is killed
	// at deadlineFor(req.Wait), and the file is unlinked, so it is freed when
	// this function closes it. Only maxSSHStderr bytes are ever read back.
	var stderr *os.File
	if f, err := os.CreateTemp("", "opgate-ssh-"); err == nil {
		os.Remove(f.Name())
		defer f.Close()
		stderr = f
		cmd.Stderr = f
	}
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
		msg := readStderr(stderr)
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
