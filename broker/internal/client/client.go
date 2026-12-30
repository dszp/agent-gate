// Package client is the agent-facing side of opgate: it parses the verbs,
// sends one request over the daemon's Unix socket, and turns the response
// into stdout, a file, a child process environment or an exit status.
//
// Secret values are written only to stdout, to an -o file the caller chose, or
// into a child's environment. They never appear in stderr or error text.
package client

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/dszp/agent-gate/broker/internal/manifest"
	"github.com/dszp/agent-gate/broker/internal/peer"
	"github.com/dszp/agent-gate/broker/internal/relay"
	"github.com/dszp/agent-gate/broker/internal/rpc"
)

const (
	defaultSocket  = relay.DefaultSocket
	connectTimeout = 2 * time.Second
	maxResponse    = relay.MaxResponse
	usage          = "usage: opgate read|inject|run|cf|gh|item|document|whoami|ref-id|status|request-unlock|wait|lock|check|vault-pass|git-sign ..."
)

// baseDeadline is the overall budget for one exchange; --wait adds to it.
// A variable so tests can shorten it.
var baseDeadline = 30 * time.Second

// onceBudget is how long the client holds a --once connection that has no
// explicit --wait: the server's wait_max (default 10m) plus the base budget.
const onceBudget = 10 * time.Minute

// deadlineFor is the client's overall deadline for a request that may wait.
// rpc.WaitServerMax means "as long as the server waits".
func deadlineFor(wait time.Duration) time.Duration {
	if wait == rpc.WaitServerMax {
		return baseDeadline + onceBudget
	}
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
	account string
}

type failure struct {
	word, detail string
	page         string // the opgate page, printed after a locked or expired answer
}

func (f *failure) Error() string { return f.word + ": " + f.detail }

func fail(word, format string, a ...any) *failure {
	return &failure{word: word, detail: fmt.Sprintf(format, a...)}
}

type session struct{ Env }

// Run executes one client invocation and returns the process exit status.
func Run(args []string, e Env) int {
	if e.Exec == nil {
		e.Exec = syscall.Exec
	}
	s := &session{Env: e}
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

// printFailure prints the failure line. A page address goes on a line of its
// own so the owner can open it from wherever an agent relays it.
func (s *session) printFailure(f *failure) int {
	fmt.Fprintf(s.Stderr, "opgate: %s: %s\n", f.word, clean(f.detail))
	if f.page != "" && (f.word == "locked" || f.word == "expired") {
		fmt.Fprintf(s.Stderr, "Unlock on the opgate page:\n%s\n", clean(f.page))
	}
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
	// A second --account would silently win under flag's last-value rule
	// (for example after 1p turned -p into one); refuse it instead.
	accountSet := false
	fs.Func("account", "", func(v string) error {
		if accountSet {
			return errors.New("--account given more than once")
		}
		accountSet, o.account = true, v
		return nil
	})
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
	switch verb {
	case "git-sign":
		// ssh-keygen's argument syntax, not opgate's flags.
		return s.gitSign(rest)
	case "cf":
		// Subcommands, each with its own flags.
		return s.cf(rest)
	case "gh":
		return s.gh(rest)
	}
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
		rewrite := fs.String("rewrite", "", "")
		keepField := fs.Bool("keep-field", false, "")
		pos, err := parse(fs, rest)
		if err != nil {
			return err
		}
		if *rewrite != "" {
			if len(pos) != 0 {
				return fail("unsupported", "usage: opgate ref-id [flags] --rewrite <file>")
			}
			return s.rewriteRefs(req, o, *rewrite, *keepField)
		}
		if len(pos) == 0 {
			return fail("unsupported", "usage: opgate ref-id [--keep-field] [flags] <ref>... | --rewrite <file>")
		}
		req.Args = pos
		return s.simple(req, o, false, func(r rpc.Resp) error {
			out, err := finalRefs(pos, r.Out, *keepField)
			if err != nil {
				return err
			}
			_, err = s.Stdout.Write(out)
			return err
		})

	case "status":
		asJSON := fs.Bool("json", false, "")
		pos, err := parse(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 0 {
			return fail("unsupported", "usage: opgate status [--json]")
		}
		return s.simple(req, o, false, func(r rpc.Resp) error {
			if *asJSON || r.Status == nil {
				return s.printOut(r)
			}
			out := FormatStatus(*r.Status, r.ItemKinds, r.ItemModes, r.CFConfigured, r.CF, r.CFCleanup, time.Now())
			out += formatGitHub(r.GHConfigured, r.GH, time.Now())
			if r.PageURL != "" {
				out += "Page: " + clean(r.PageURL) + "\n"
			}
			_, err := io.WriteString(s.Stdout, out)
			return err
		})

	case "whoami", "check", "vault-pass":
		pos, err := parse(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 0 {
			return fail("unsupported", "usage: opgate %s [flags]", verb)
		}
		return s.simple(req, o, false, s.printOut)

	case "request-unlock":
		pos, err := parse(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return fail("unsupported", "usage: OPGATE_REASON=<why> opgate request-unlock <item or SSH group>")
		}
		req.Args = pos
		return s.simple(req, o, false, s.printOut)

	case "wait":
		timeout := fs.Duration("timeout", 0, "")
		pos, err := parse(fs, idsAfterFlags(rest))
		if err != nil {
			return err
		}
		if len(pos) == 0 || o.wait != 0 || o.once || o.account != "" || *timeout < 0 {
			return fail("unsupported", "usage: opgate wait [--timeout <duration>] <request-id>...")
		}
		req.Args = pos
		// Without --timeout, wait as long as the server allows (wait_max).
		// --timeout 0 reports where each request stands and returns at once.
		o.wait = rpc.WaitServerMax
		if timeoutSet(fs) {
			o.wait = *timeout
		}
		return s.simple(req, o, false, func(r rpc.Resp) error { return s.printWait(r, pos) })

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
		if req.Op == "item.create" || req.Op == "item.edit" {
			args, data, err := itemTemplate(req.Args, s.Stdin)
			if err != nil {
				return err
			}
			req.Args, req.Stdin = args, data
		}
		if req.Op == "document.create" || req.Op == "document.edit" {
			if slices.Contains(req.Args, "-") {
				data, err := io.ReadAll(io.LimitReader(s.Stdin, rpc.MaxRequest+1))
				if err != nil || len(data) > rpc.MaxRequest {
					return fail("unsupported", "cannot read document input")
				}
				req.Stdin = data
			}
		}
		return s.simple(req, o, false, s.printOut)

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
			set := make(map[string]string, len(plain)+len(refs))
			for k, v := range plain {
				set[k] = v
			}
			for k := range refs { // only names the caller asked for
				v, ok := r.Values[k]
				if !ok {
					return fail("internal", "daemon did not resolve %s", k)
				}
				set[k] = v
			}
			if err := s.Exec(path, pos, childEnv(s.Environ, set)); err != nil {
				return fail("internal", "cannot exec %s: %v", pos[0], err)
			}
			return nil
		})
	}
	return fail("unsupported", "unknown verb %q; %s", verb, usage)
}

// childEnv is environ with set added. execve does not dedupe and getenv
// takes the first match, so an inherited entry would shadow a value being
// set: every inherited entry whose name is in set or in drop is left out.
func childEnv(environ []string, set map[string]string, drop ...string) []string {
	env := make([]string, 0, len(environ)+len(set))
	for _, kv := range environ {
		if name, _, _ := strings.Cut(kv, "="); name != "" {
			if _, shadowed := set[name]; shadowed || slices.Contains(drop, name) {
				continue
			}
		}
		env = append(env, kv)
	}
	for k, v := range set {
		env = append(env, k+"="+v)
	}
	return env
}

// reason is the caller's reason for a request: OPGATE_REASON, or the older
// SESAM_REASON.
func (s *session) reason() string {
	if r := s.Getenv("OPGATE_REASON"); r != "" {
		return r
	}
	return s.Getenv("SESAM_REASON")
}

// simple runs one request and hands a successful response to onOK.
func (s *session) simple(req rpc.Req, o opts, needProject bool, onOK func(rpc.Resp) error) error {
	req.Wait, req.Once, req.Account = o.wait, o.once, o.account
	if o.once && o.wait == 0 {
		// A one-time grant is redeemed only on a held-open connection, so
		// --once implies waiting for as long as the server allows.
		req.Wait = rpc.WaitServerMax
	}
	req.CwdLabel = s.Cwd
	req.Reason = s.reason()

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
	if resp.OK {
		return onOK(resp)
	}
	word := resp.Word
	if req.Wait == 0 && resp.RequestID != "" && (word == "" || word == "not_approved") {
		// Queued without waiting. On a --wait connection not_approved is
		// final and falls through to the ordinary failure line.
		if resp.PageURL != "" {
			// The link goes on its own line so the owner can open it from
			// wherever the agent relays it.
			fmt.Fprintf(s.Stderr, "opgate: not_approved: queued as request %s\nApprove the request at:\n%s\n", clean(resp.RequestID), clean(resp.PageURL))
		} else {
			fmt.Fprintf(s.Stderr, "opgate: not_approved: queued as request %s; approve on the opgate page\n", clean(resp.RequestID))
		}
		return exitStatus(rpc.ExitCode("not_approved"))
	}
	if req.Wait == 0 && resp.RequestID != "" && word == "scope_changed" {
		// The manifest's entry differs from the approval and a new request
		// is queued; the owner needs its link as much as for not_approved.
		fmt.Fprintf(s.Stderr, "opgate: scope_changed: %s; queued as request %s", clean(resp.Detail), clean(resp.RequestID))
		if resp.PageURL != "" {
			fmt.Fprintf(s.Stderr, "\nApprove the request at:\n%s\n", clean(resp.PageURL))
		} else {
			fmt.Fprintln(s.Stderr, "; approve on the opgate page")
		}
		return exitStatus(rpc.ExitCode("scope_changed"))
	}
	if word == "" {
		word = "internal"
	}
	return &failure{word: word, detail: resp.Detail, page: resp.PageURL}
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
		return nil, "", &failure{word: me.Word, detail: me.Detail}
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

	if alias := s.Getenv("OPGATE_REMOTE"); alias != "" {
		return s.callRemote(alias, line, mf)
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
	// Authenticate the listener before anything leaves this process: the
	// socket path (OPGATE_SOCKET included) is caller-controlled, so only the
	// kernel-attested peer UID says the broker is on the other end.
	if err := verifyServer(c); err != nil {
		return rpc.Resp{}, fail("unavailable", "%s is not the opgate broker: %v", sock, err)
	}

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

// expectedServerUID returns the UID the connected peer must have. A variable
// so tests in this package can substitute their own UID; there is no
// environment or flag override.
var expectedServerUID = peer.BrokerUID

// verifyServer checks the kernel-attested UID of the listening process
// against the opgate account.
func verifyServer(c *net.UnixConn) error {
	want, err := expectedServerUID()
	if err != nil {
		return err
	}
	if err := peer.VerifyServer(c, want); err != nil {
		return fmt.Errorf("%s: %w", peer.BrokerUser, err)
	}
	return nil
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

// writeOut sends v to path or to stdout. A file is written as a new 0600 temp
// file in the same directory and renamed over path, so a pre-existing target
// with looser permissions (or a symlink) never receives the secret.
func (s *session) writeOut(v []byte, path string) error {
	if path == "" {
		_, err := s.Stdout.Write(v)
		return err
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fail("internal", "cannot write %s: %v", path, err)
	}
	tmp := filepath.Join(filepath.Dir(path), ".opgate-"+hex.EncodeToString(rnd[:])+".tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fail("internal", "cannot write %s: %v", path, err)
	}
	_, err = f.Write(v)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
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

// itemTemplate finds a JSON item template for item create or edit: "-" reads
// it from stdin, and --template <file> (or --template=<file>) reads the file
// and is passed on as "-". The template travels in the request body, so its
// secret values never appear in any process's arguments.
func itemTemplate(args []string, stdin io.Reader) ([]string, []byte, error) {
	var out []string
	path, dash := "", false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--template":
			if i+1 == len(args) {
				return nil, nil, fail("unsupported", "--template needs a file")
			}
			i++
			a = "--template=" + args[i]
			fallthrough
		case strings.HasPrefix(a, "--template="):
			if path != "" {
				return nil, nil, fail("unsupported", "--template given more than once")
			}
			path = strings.TrimPrefix(a, "--template=")
			if path == "" || path == "-" {
				return nil, nil, fail("unsupported", "--template needs a file; use - to read stdin")
			}
			continue
		case a == "-":
			dash = true
		}
		out = append(out, a)
	}
	if path != "" && dash {
		return nil, nil, fail("unsupported", "use --template or -, not both")
	}
	var r io.Reader
	switch {
	case path != "":
		f, err := os.Open(path)
		if err != nil {
			return nil, nil, fail("unsupported", "cannot read the template file")
		}
		defer f.Close()
		r = f
		// The daemon accepts the "-" anywhere among the assignments and
		// puts it where op wants it.
		out = append(out, "-")
	case dash:
		r = stdin
	default:
		return args, nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(r, rpc.MaxRequest+1))
	if err != nil || len(data) > rpc.MaxRequest {
		return nil, nil, fail("unsupported", "cannot read the item template")
	}
	return out, data, nil
}

// waitID matches a request ID: 16 random bytes, unpadded base64url.
var waitID = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)

// idsAfterFlags ends flag parsing at the first request ID. About one ID in 64
// starts with "-", and the flag package would otherwise read it as a flag.
func idsAfterFlags(args []string) []string {
	for i, a := range args {
		if a == "--" {
			return args
		}
		if waitID.MatchString(a) && (i == 0 || args[i-1] != "--timeout" && args[i-1] != "-timeout") {
			return append(append(append([]string{}, args[:i]...), "--"), args[i:]...)
		}
	}
	return args
}

// timeoutSet reports whether --timeout was given, so an explicit 0 can mean
// "do not wait" while an absent flag means "wait as long as the server allows".
func timeoutSet(fs *flag.FlagSet) bool {
	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "timeout" {
			set = true
		}
	})
	return set
}

// waitSeverity orders the states opgate wait can report, worst first, with
// the exit status each one gives when it is the worst of the batch.
var waitSeverity = []struct {
	state string
	word  string
}{
	{"denied", "denied"},
	{"expired", "expired"},
	{"unknown", "not_found"},
	{"pending", "not_approved"},
}

// printWait prints the server's "<id> <state>" lines and exits 0 only when
// every request asked about was reported approved; otherwise with the status
// of the worst state. Anything it cannot match to a request it asked about,
// in order, counts as unknown, so a garbled answer never reads as approval.
func (s *session) printWait(r rpc.Resp, asked []string) error {
	known := map[string]bool{"approved": true}
	for _, w := range waitSeverity {
		known[w.state] = true
	}
	seen := map[string]bool{}
	var lines []string
	for _, line := range strings.Split(strings.TrimSpace(string(r.Out)), "\n") {
		if line != "" {
			lines = append(lines, clean(line))
		}
	}
	if len(lines) != len(asked) {
		seen["unknown"] = true
	}
	for i, line := range lines {
		if _, err := fmt.Fprintln(s.Stdout, line); err != nil {
			return err
		}
		f := strings.Fields(line)
		if len(f) != 2 || !known[f[1]] || i >= len(asked) || f[0] != asked[i] {
			seen["unknown"] = true
			continue
		}
		seen[f[1]] = true
	}
	for _, w := range waitSeverity {
		if seen[w.state] {
			return exitStatus(rpc.ExitCode(w.word))
		}
	}
	return nil
}
