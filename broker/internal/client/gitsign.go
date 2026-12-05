package client

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	"github.com/dszp/agent-gate/broker/internal/rpc"
)

// git-sign is the program git runs for gpg.format = ssh. git calls it as
// ssh-keygen:
//
//	<prog> -Y sign -n git -f <key file> [-U] <file>
//
// and reads the signature from <file>.sig. The broker signs only after the
// owner approves the tag on the page. git also calls the program to verify
// (-Y verify, find-principals, check-novalidate); those need no secret and
// run the real ssh-keygen with the same arguments.

const (
	gitSignUsage = "usage: opgate git-sign -Y sign -n git -f <public key file> [-U] <file>"
	// gitSignItemDefault is the item signed with when OPGATE_GIT_SIGN_ITEM is
	// unset.
	gitSignItemDefault = "git-sign"
	keyFileMax         = 16 << 10
)

func (s *session) gitSign(args []string) error {
	if len(args) < 2 || args[0] != "-Y" {
		return fail("unsupported", "%s", gitSignUsage)
	}
	if args[1] != "sign" {
		return s.sshKeygen(args)
	}
	var namespace, keyFile, file string
	for i := 2; i < len(args); i++ {
		switch a := args[i]; a {
		case "-n", "-f":
			if i+1 >= len(args) {
				return fail("unsupported", "%s", gitSignUsage)
			}
			i++
			if a == "-n" {
				namespace = args[i]
			} else {
				keyFile = args[i]
			}
		case "-U":
			// git adds -U for a key:: signing key to say the private key is
			// in an agent. The broker holds it either way.
		default:
			if strings.HasPrefix(a, "-") || file != "" {
				return fail("unsupported", "%s", gitSignUsage)
			}
			file = a
		}
	}
	if keyFile == "" || file == "" {
		return fail("unsupported", "%s", gitSignUsage)
	}
	if namespace != "git" {
		return fail("unsupported", "opgate git-sign signs only in the git namespace, not %q", namespace)
	}
	pub, err := readPublicKey(keyFile)
	if err != nil {
		return err
	}
	payload, err := readLimited(file, rpc.GitSignPayloadMax)
	if err != nil {
		return err
	}
	item := s.Getenv("OPGATE_GIT_SIGN_ITEM")
	if item == "" {
		item = gitSignItemDefault
	}
	reason := s.Getenv("OPGATE_REASON")
	if reason == "" {
		reason = originURL(s.Cwd)
	}
	// The protocol sends one answer per request, so the waiting line names
	// the page, which a cheap status call returns, rather than the row.
	where := ""
	if st, err := s.call(rpc.Req{Op: "status", CwdLabel: s.Cwd}, nil); err == nil && st.PageURL != "" {
		where = ":\n" + clean(st.PageURL)
	}
	s.waitNotice(fmt.Sprintf("opgate: waiting for approval of tag %s on the opgate page%s\n", clean(tagName(payload)), where))

	req := rpc.Req{Op: "git-sign", Args: []string{item, pub, namespace}, Stdin: payload,
		Wait: rpc.WaitServerMax, Reason: reason, CwdLabel: s.Cwd}
	resp, err := s.call(req, nil)
	if err != nil {
		return err
	}
	if !resp.OK {
		if resp.RequestID != "" {
			fmt.Fprintf(s.Stderr, "opgate: request %s; learn the decision with: opgate wait %s\n", clean(resp.RequestID), clean(resp.RequestID))
		}
		word := resp.Word
		if word == "" {
			word = "internal"
		}
		return &failure{word: word, detail: resp.Detail, page: resp.PageURL}
	}
	return writeSig(file+".sig", resp.Out)
}

// openTTY opens the controlling terminal. A variable so tests can replace it.
var openTTY = func() (io.WriteCloser, error) { return os.OpenFile("/dev/tty", os.O_WRONLY, 0) }

// waitNotice prints the waiting line. git captures the signing program's
// stderr and shows it only if signing fails, so while stderr is not a
// terminal the line also goes to the controlling terminal, when there is one.
func (s *session) waitNotice(line string) {
	fmt.Fprint(s.Stderr, line)
	if f, ok := s.Stderr.(*os.File); ok {
		if _, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS); err == nil {
			return
		}
	}
	if tty, err := openTTY(); err == nil {
		fmt.Fprint(tty, line)
		tty.Close()
	}
}

// writeSig creates the signature file. It must be new and not a symlink:
// git names a fresh temporary buffer, so an existing <file>.sig was put
// there by something else, and writing through it could overwrite any file
// the caller can write. ssh-keygen writes the signature world-readable: it
// is public.
func writeSig(path string, sig []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o644)
	if err != nil {
		return fail("internal", "cannot create signature file: %v", err)
	}
	if _, err = f.Write(sig); err == nil {
		err = f.Close()
	} else {
		f.Close()
	}
	if err != nil {
		os.Remove(path)
		return fail("internal", "cannot write signature: %v", err)
	}
	return nil
}

// sshKeygen hands a verification request to the real ssh-keygen.
func (s *session) sshKeygen(args []string) error {
	path, err := exec.LookPath("ssh-keygen")
	if err != nil {
		return fail("not_found", "ssh-keygen: %v", err)
	}
	if err := s.Exec(path, append([]string{"ssh-keygen"}, args...), s.Environ); err != nil {
		return fail("internal", "cannot exec ssh-keygen: %v", err)
	}
	return nil
}

// readPublicKey returns the one public key in path as an authorized_keys
// line without its comment. git passes the user.signingkey file, or a
// temporary file holding a key:: literal.
func readPublicKey(path string) (string, error) {
	data, err := readLimited(path, keyFileMax)
	if err != nil {
		return "", err
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return "", fail("unsupported", "%s does not hold an OpenSSH public key; set user.signingkey to the .pub file or key::<public key>", path)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), nil
}

func readLimited(path string, max int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fail("not_found", "%v", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, fail("unsupported", "cannot read %s: %v", path, err)
	}
	if len(data) > max {
		return nil, fail(rpc.WordBadRequest, "%s exceeds %d bytes", path, max)
	}
	return data, nil
}

// tagName is the tag line of a tag object, for the waiting line only; the
// broker parses and checks the object itself.
func tagName(payload []byte) string {
	for _, line := range bytes.Split(payload, []byte("\n")) {
		if len(line) == 0 {
			break
		}
		if name, ok := bytes.CutPrefix(line, []byte("tag ")); ok {
			return string(name[:min(len(name), 64)])
		}
	}
	return "(unknown)"
}

// originURL is the repository's origin remote, the default reason. It is a
// claim the page shows as one. Credentials embedded in an https remote are
// dropped: the reason is stored and shown.
func originURL(dir string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "config", "--get", "remote.origin.url")
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return withoutUserinfo(strings.TrimSpace(string(out)))
}

// withoutUserinfo removes credentials from a remote before it becomes a
// reason. It fails closed: a remote it can't take apart that contains "@"
// gives no reason at all. URL remotes lose their user info, query and
// fragment; scp-style user@host:path keeps host:path.
func withoutUserinfo(remote string) string {
	if strings.Contains(remote, "://") {
		u, err := url.Parse(remote)
		if err != nil {
			if strings.Contains(remote, "@") {
				return ""
			}
			return remote
		}
		u.User, u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = nil, "", false, "", ""
		return u.String()
	}
	if m := scpRemote.FindStringSubmatch(remote); m != nil {
		return m[1]
	}
	if strings.Contains(remote, "@") {
		return ""
	}
	return remote
}

// scpRemote is git's scp-like syntax with a user: user@host:path.
var scpRemote = regexp.MustCompile(`^[^@/:]+@([^@/:]+:[^@]*)$`)
