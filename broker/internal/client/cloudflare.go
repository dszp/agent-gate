package client

import (
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"

	"github.com/dszp/agent-gate/broker/internal/rpc"
)

// The variables Cloudflare's tools (wrangler, cf) read.
const (
	cfTokenVar   = "CLOUDFLARE_API_TOKEN"
	cfAccountVar = "CLOUDFLARE_ACCOUNT_ID"
)

const cfUsage = "usage: opgate cf run [--change <id>] [flags] -- <command> [args...] | opgate cf token [--change <id>] [flags] | opgate cf request --minter <name> [--hours <n>] -i <scope.json|-> | opgate cf draft [--env <name>] [--minter <name>]"

// maxScopeFile is the largest scope the daemon accepts.
const maxScopeFile = 16 << 10

// cf runs the Cloudflare subcommands. token and run ask the daemon for the
// project's deploy token (cf-token), or a per-change token with --change.
// request asks for a per-change token.
func (s *session) cf(args []string) error {
	if len(args) == 0 {
		return fail("unsupported", "%s", cfUsage)
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "request":
		return s.changeRequest(cfTool, rest)
	case "draft":
		return s.cfDraft(rest)
	case "token", "run":
		return s.tokenCommand(cfTool, sub, rest)
	}
	return fail("unsupported", "unknown cf subcommand %q; %s", sub, cfUsage)
}

// tokenTool is what differs between the token families (cf, gh) in their
// token, run and request subcommands.
type tokenTool struct {
	verb, service, usage string
	// env is the token in a served response and the variables run sets;
	// drop names those removed from the inherited environment even when not
	// set. An empty token means the daemon did not send one.
	env  func(values map[string]string) (token string, set map[string]string)
	drop []string
}

var cfTool = tokenTool{
	verb: "cf", service: "Cloudflare", usage: cfUsage,
	env: func(v map[string]string) (string, map[string]string) {
		set := map[string]string{cfTokenVar: v[cfTokenVar]}
		if acct := v[cfAccountVar]; acct != "" {
			set[cfAccountVar] = acct
		}
		return v[cfTokenVar], set
	},
	// A stale account would point the token elsewhere.
	drop: []string{cfTokenVar, cfAccountVar},
}

// tokenCommand is "token" and "run": the token is printed (token) or put in
// a child's environment (run); never in stderr.
func (s *session) tokenCommand(tool tokenTool, sub string, rest []string) error {
	var o opts
	fs := s.flagSet(tool.verb+" "+sub, &o)
	change := fs.String("change", "", "")
	pos, err := parse(fs, rest)
	if err != nil {
		return err
	}
	// run's command must follow "--", so none of its own flags can be read
	// as opgate's.
	if sub == "run" {
		if i := len(rest) - len(pos) - 1; i < 0 || rest[i] != "--" || len(pos) == 0 {
			return fail("unsupported", "%s", tool.usage)
		}
	} else if len(pos) != 0 {
		return fail("unsupported", "%s", tool.usage)
	}
	req := rpc.Req{Op: tool.verb + "-token"}
	if req.Args, err = changeArgs(fs, *change); err != nil {
		return err
	}
	var path string
	if sub == "run" {
		if path, err = exec.LookPath(pos[0]); err != nil {
			return fail("not_found", "command %q: %v", pos[0], err)
		}
	}
	return s.simple(req, o, true, func(r rpc.Resp) error {
		tok, set := tool.env(r.Values)
		if tok == "" {
			return fail("internal", "daemon did not send the token")
		}
		if sub == "token" {
			_, err := io.WriteString(s.Stdout, tok+"\n")
			return err
		}
		if err := s.Exec(path, pos, childEnv(s.Environ, set, tool.drop...)); err != nil {
			return fail("internal", "cannot exec %s: %v", pos[0], err)
		}
		return nil
	})
}

// changeArgs is the request's arguments for --change: none without it, and
// ["change", id] with it. An empty id is refused rather than ignored.
func changeArgs(fs *flag.FlagSet, id string) ([]string, error) {
	set := false
	fs.Visit(func(f *flag.Flag) { set = set || f.Name == "change" })
	switch {
	case !set:
		return nil, nil
	case id == "":
		return nil, fail("unsupported", "--change needs a request ID")
	}
	return []string{"change", id}, nil
}

// changeRequest is "cf request" and "gh request": it sends a per-change scope
// with --minter and
// --hours (none: the daemon's default) and returns as soon as the request is
// queued. The request ID goes to stdout, so a script can pass it to opgate
// wait and then to --change.
func (s *session) changeRequest(tool tokenTool, args []string) error {
	var o opts
	fs := s.flagSet(tool.verb+" request", &o)
	minter := fs.String("minter", "", "")
	hours := fs.String("hours", "", "")
	in := fs.String("i", "", "")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	switch {
	case len(pos) != 0, *minter == "", *in == "":
		return fail("unsupported", "%s", tool.usage)
	case set["hours"] && *hours == "":
		return fail("unsupported", "--hours needs a number")
	}
	var r io.Reader = s.Stdin
	if *in != "-" {
		f, err := os.Open(*in)
		if err != nil {
			return fail("unsupported", "cannot read the scope: %v", err)
		}
		defer f.Close()
		r = f
	}
	scope, err := io.ReadAll(io.LimitReader(r, maxScopeFile+1))
	if err != nil {
		return fail("unsupported", "cannot read the scope: %v", err)
	}
	if len(scope) > maxScopeFile {
		return fail("bad_request", "the scope is larger than 16 KiB")
	}
	req := rpc.Req{Op: tool.verb + "-request", Args: []string{*minter, *hours}, Stdin: scope, CwdLabel: s.Cwd, Reason: s.reason()}
	mf, root, err := s.openManifest(true)
	if err != nil {
		return err
	}
	// Outside a project there is no manifest to send; the daemon decides
	// whether this kind of change may be asked from there.
	if mf != nil {
		defer mf.Close()
		req.ProjectLabel = root
	}
	resp, err := s.call(req, mf)
	if err != nil {
		return err
	}
	if resp.RequestID == "" || (resp.Word != "not_approved" && !resp.OK) {
		word := resp.Word
		if word == "" {
			word = "internal"
		}
		return &failure{word: word, detail: resp.Detail, page: resp.PageURL}
	}
	id := clean(resp.RequestID)
	fmt.Fprintf(s.Stderr, "opgate: %s change requested as %s; approve it on the opgate page", tool.service, id)
	if resp.PageURL != "" {
		fmt.Fprintf(s.Stderr, ":\n%s\n", clean(resp.PageURL))
	} else {
		fmt.Fprintln(s.Stderr, ".")
	}
	fmt.Fprintf(s.Stderr, "Learn the decision with: opgate wait %s\nThen use the token with: opgate %s run --change %s -- <command>\n", id, tool.verb, id)
	_, err = fmt.Fprintln(s.Stdout, id)
	return err
}
