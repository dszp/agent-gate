// Package client is the agent-facing side of opgate: it parses the verbs,
// sends one request over the daemon's Unix socket, and turns the response
// into stdout, a file, a child process environment or an exit status.
//
// Secret values are written only to stdout, to an -o file the caller chose, or
// into a child's environment. They never appear in stderr or error text.
package client

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/dszp/agent-gate/broker/internal/manifest"
	"github.com/dszp/agent-gate/broker/internal/peer"
	"github.com/dszp/agent-gate/broker/internal/rpc"
)

const (
	defaultSocket  = "/run/opgate/opgate.sock"
	connectTimeout = 2 * time.Second
	maxResponse    = 64 << 20
	usage          = "usage: opgate read|inject|run|item|document|whoami|ref-id|status|lock|check|vault-pass ..."
)

// baseDeadline is the overall budget for one exchange; --wait adds to it.
// A variable so tests can shorten it.
var baseDeadline = 30 * time.Second

// deadlineFor is the client's overall deadline for a request that may wait.
func deadlineFor(wait time.Duration) time.Duration {
	if wait < 0 {
		wait = 0
	}
	return baseDeadline + wait
}

// Env is everything Run needs from its surroundings, so tests can supply it.
type Env struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	Getenv         func(string) string
	Environ        []string
	Cwd            string
	// Exec replaces the process (run verb). Defaults to syscall.Exec.
	Exec func(argv0 string, argv, envv []string) error
}

// Main runs the client against the real process environment.
func Main(args []string) int {
	cwd, _ := os.Getwd()
	return Run(args, Env{
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr,
		Getenv: os.Getenv, Environ: os.Environ(), Cwd: cwd,
	})
}

type opts struct {
	wait    time.Duration
	once    bool
	request string
	account string
}

type failure struct {
	word, detail string
}

func (f *failure) Error() string { return f.word + ": " + f.detail }

func fail(word, format string, a ...any) *failure {
	return &failure{word, fmt.Sprintf(format, a...)}
}

type session struct {
	Env
	// secrets maps queued request IDs to their redemption secrets. It lives
	// only in this process: never written to disk, never printed.
	secrets map[string]string
}

// Run executes one client invocation and returns the process exit status.
func Run(args []string, e Env) int {
	if e.Exec == nil {
		e.Exec = syscall.Exec
	}
	s := &session{Env: e, secrets: map[string]string{}}
	if err := s.dispatch(args); err != nil {
		var x exitStatus
		if errors.As(err, &x) {
			return int(x)
		}
		var f *failure
		if !errors.As(err, &f) {
			f = fail("internal", "%v", err)
		}
		return s.printFailure(f)
	}
	return 0
}

// exitStatus lets a verb finish with a status that is not a failure word.
type exitStatus int

func (x exitStatus) Error() string { return fmt.Sprintf("exit %d", int(x)) }

func (s *session) printFailure(f *failure) int {
	fmt.Fprintf(s.Stderr, "opgate: %s: %s\n", f.word, clean(f.detail))
	return rpc.ExitCode(f.word)
}

// clean makes server-supplied text safe to print to a terminal.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}

func (s *session) flagSet(name string, o *opts) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.DurationVar(&o.wait, "wait", 0, "")
	fs.BoolVar(&o.once, "once", false, "")
	fs.StringVar(&o.request, "request", "", "")
	fs.StringVar(&o.account, "account", "", "")
	return fs
}

func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	if err := fs.Parse(args); err != nil {
		return nil, fail("unsupported", "%s: %v", fs.Name(), err)
	}
	return fs.Args(), nil
}

func (s *session) dispatch(args []string) error {
	if len(args) == 0 {
		return fail("unsupported", "%s", usage)
	}
	verb, rest := args[0], args[1:]
	var o opts
	fs := s.flagSet(verb, &o)
	req := rpc.Req{Op: verb}
	needProject := false

	switch verb {
	case "read":
		pos, err := parse(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return fail("unsupported", "usage: opgate read [flags] <ref>")
		}
		req.Args, needProject = pos, true
		return s.simple(req, o, needProject, s.printOut)

	case "ref-id":
		pos, err := parse(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return fail("unsupported", "usage: opgate ref-id [flags] <ref>")
		}
		req.Args = pos
		return s.simple(req, o, false, s.printOut)

	case "whoami", "status", "check", "vault-pass":
		pos, err := parse(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 0 {
			return fail("unsupported", "usage: opgate %s [flags]", verb)
		}
		return s.simple(req, o, false, s.printOut)

	case "lock":
		pos, err := parse(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) > 1 {
			return fail("unsupported", "usage: opgate lock [flags] [what]")
		}
		req.Args = pos
		return s.simple(req, o, false, s.printOut)

	case "item", "document":
		pos, err := parse(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) == 0 {
			return fail("unsupported", "usage: opgate %s [flags] <subcommand> [args...]", verb)
		}
		req.Op, req.Args = verb+"."+pos[0], pos[1:]
		return s.simple(req, o, true, s.printOut)

	case "inject":
		var in, out string
		fs.StringVar(&in, "i", "", "")
		fs.StringVar(&out, "o", "", "")
		pos, err := parse(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 0 {
			return fail("unsupported", "usage: opgate inject [flags] [-i file] [-o file]")
		}
		var tpl []byte
		if in != "" {
			tpl, err = os.ReadFile(in)
		} else {
			tpl, err = io.ReadAll(io.LimitReader(s.Stdin, rpc.MaxRequest))
		}
		if err != nil {
			return fail("unsupported", "cannot read template: %v", err)
		}
		req.Stdin = tpl
		return s.simple(req, o, true, func(r rpc.Resp) error { return s.writeOut(r.Out, out) })

	case "run":
		var files []string
		fs.Func("env-file", "", func(v string) error { files = append(files, v); return nil })
		pos, err := parse(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) == 0 {
			return fail("unsupported", "usage: opgate run [flags] [--env-file f]... -- command [args...]")
		}
		refs, plain := map[string]string{}, map[string]string{}
		for _, p := range files {
			f, err := os.Open(p)
			if err != nil {
				return fail("unsupported", "cannot read env file: %v", err)
			}
			r, pl := parseEnvFile(f)
			f.Close()
			for k, v := range r {
				refs[k] = v
				delete(plain, k)
			}
			for k, v := range pl {
				plain[k] = v
				delete(refs, k)
			}
		}
		path, err := exec.LookPath(pos[0])
		if err != nil {
			return fail("not_found", "command %q: %v", pos[0], err)
		}
		req.Env = refs
		return s.simple(req, o, true, func(r rpc.Resp) error {
			env := make([]string, 0, len(s.Environ)+len(plain)+len(refs))
			for _, kv := range s.Environ {
				name, _, _ := strings.Cut(kv, "=")
				if name == "OPGATE_REQUEST_SECRET" {
					continue
				}
				env = append(env, kv)
			}
			for k, v := range plain {
				env = append(env, k+"="+v)
			}
			for k := range refs { // only names the caller asked for
				if v, ok := r.Values[k]; ok {
					env = append(env, k+"="+v)
				}
			}
			if err := s.Exec(path, pos, env); err != nil {
				return fail("internal", "cannot exec %s: %v", pos[0], err)
			}
			return nil
		})
	}
	return fail("unsupported", "unknown verb %q; %s", verb, usage)
}

// simple runs one request and hands a successful response to onOK.
func (s *session) simple(req rpc.Req, o opts, needProject bool, onOK func(rpc.Resp) error) error {
	req.Wait, req.Once, req.RequestID, req.Account = o.wait, o.once, o.request, o.account
	req.CwdLabel = s.Cwd
	req.Reason = s.Getenv("OPGATE_REASON")
	if req.Reason == "" {
		req.Reason = s.Getenv("SESAM_REASON")
	}
	if o.request != "" {
		req.RequestSecret = s.Getenv("OPGATE_REQUEST_SECRET")
	}

	mf, root, err := s.openManifest(needProject)
	if err != nil {
		return err
	}
	if mf != nil {
		defer mf.Close()
		req.ProjectLabel = root
	}

	resp, err := s.call(req, mf)
	if err != nil {
		return err
	}
	if resp.RequestID != "" && resp.RequestSecret != "" {
		s.secrets[resp.RequestID] = resp.RequestSecret
	}
	if resp.OK {
		return onOK(resp)
	}
	word := resp.Word
	if resp.RequestID != "" && (word == "" || word == "not_approved") {
		// Queued for approval; the secret is deliberately not shown.
		fmt.Fprintf(s.Stderr, "opgate: not_approved: queued as request %s; approve on the opgate page\n", clean(resp.RequestID))
		return exitStatus(rpc.ExitCode("not_approved"))
	}
	if word == "" {
		word = "internal"
	}
	return &failure{word, resp.Detail}
}

// openManifest returns the project's manifest descriptor, or nil when cwd is
// not in a project. Failures are fatal only for verbs that name project refs.
func (s *session) openManifest(need bool) (*os.File, string, error) {
	root, err := manifest.FindRoot(s.Cwd)
	if err == nil {
		var f *os.File
		f, root, err = manifest.Open(root)
		if err == nil {
			return f, root, nil
		}
	}
	var me *manifest.Error
	if errors.As(err, &me) && me.Word == "no_manifest" {
		return nil, "", nil
	}
	if !need {
		return nil, "", nil
	}
	if me != nil {
		return nil, "", &failure{me.Word, me.Detail}
	}
	return nil, "", fail("unsupported", "%v", err)
}

// call performs the socket exchange within the overall deadline.
func (s *session) call(req rpc.Req, mf *os.File) (rpc.Resp, error) {
	line, err := json.Marshal(req)
	if err != nil {
		return rpc.Resp{}, fail("internal", "cannot encode request")
	}
	line = append(line, '\n')
	if len(line) > rpc.MaxRequest {
		return rpc.Resp{}, fail("unsupported", "request too large (limit %d bytes)", rpc.MaxRequest)
	}

	sock := s.Getenv("OPGATE_SOCKET")
	if sock == "" {
		sock = defaultSocket
	}
	deadline := time.Now().Add(deadlineFor(req.Wait))
	d := net.Dialer{Timeout: connectTimeout, Deadline: deadline}
	nc, err := d.Dial("unix", sock)
	if err != nil {
		return rpc.Resp{}, fail("unavailable", "%v", err)
	}
	c := nc.(*net.UnixConn)
	defer c.Close()
	c.SetDeadline(deadline)

	if mf != nil {
		err = peer.SendFD(c, mf)
	} else {
		err = peer.SendNoFD(c)
	}
	if err == nil {
		_, err = c.Write(line)
	}
	if err != nil {
		return rpc.Resp{}, fail("unavailable", "send: %v", err)
	}
	raw, err := bufio.NewReader(io.LimitReader(c, maxResponse)).ReadBytes('\n')
	if err != nil {
		return rpc.Resp{}, fail("unavailable", "no response from opgate: %v", err)
	}
	var resp rpc.Resp
	if err := json.Unmarshal(raw, &resp); err != nil {
		return rpc.Resp{}, fail("internal", "malformed response from opgate")
	}
	return resp, nil
}

func (s *session) printOut(r rpc.Resp) error {
	if len(r.Out) == 0 && r.Status != nil {
		b, err := json.MarshalIndent(r.Status, "", "  ")
		if err != nil {
			return fail("internal", "cannot render status")
		}
		_, err = fmt.Fprintf(s.Stdout, "%s\n", b)
		return err
	}
	_, err := s.Stdout.Write(r.Out)
	return err
}

// writeOut sends v to path (mode 0600, symlinks refused) or to stdout.
func (s *session) writeOut(v []byte, path string) error {
	if path == "" {
		_, err := s.Stdout.Write(v)
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fail("internal", "cannot write %s: %v", path, err)
	}
	if _, err := io.Copy(f, bytes.NewReader(v)); err != nil {
		f.Close()
		return fail("internal", "cannot write %s: %v", path, err)
	}
	if err := f.Close(); err != nil {
		return fail("internal", "cannot write %s: %v", path, err)
	}
	return nil
}

// parseEnvFile splits NAME=value lines into op:// references (to resolve) and
// literal values (passed to the child unchanged). Comments, blank lines,
// "export " prefixes and one level of matching quotes are handled; anything
// else is ignored.
func parseEnvFile(r io.Reader) (refs, plain map[string]string) {
	refs, plain = map[string]string{}, map[string]string{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		ln = strings.TrimSpace(strings.TrimPrefix(ln, "export "))
		name, val, ok := strings.Cut(ln, "=")
		name = strings.TrimSpace(name)
		if !ok || name == "" || strings.ContainsAny(name, " \t") {
			continue
		}
		val = strings.TrimSpace(val)
		if n := len(val); n >= 2 && (val[0] == '"' || val[0] == '\'') && val[n-1] == val[0] {
			val = val[1 : n-1]
		}
		if strings.HasPrefix(val, "op://") {
			refs[name] = val
		} else {
			plain[name] = val
		}
	}
	return refs, plain
}
