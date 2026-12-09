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
// The token is printed (token) or put in a child's environment (run); never
// in stderr. request asks for a per-change token.
func (s *session) cf(args []string) error {
	if len(args) == 0 {
		return fail("unsupported", "%s", cfUsage)
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "request":
		return s.cfRequest(rest)
	case "draft":
		return s.cfDraft(rest)
	}
	var o opts
	fs := s.flagSet("cf "+sub, &o)
	change := fs.String("change", "", "")
	req := rpc.Req{Op: "cf-token"}
	switch sub {
	case "token":
		pos, err := parse(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 0 {
			return fail("unsupported", "%s", cfUsage)
		}
		if req.Args, err = changeArgs(fs, *change); err != nil {
			return err
		}
		return s.simple(req, o, true, func(r rpc.Resp) error {
			tok := r.Values[cfTokenVar]
			if tok == "" {
				return fail("internal", "daemon did not send the token")
			}
			_, err := io.WriteString(s.Stdout, tok+"\n")
			return err
		})

	case "run":
		pos, err := parse(fs, rest)
		if err != nil {
			return err
		}
		// The command must follow "--", so none of its own flags can be read
		// as opgate's.
		if i := len(rest) - len(pos) - 1; i < 0 || rest[i] != "--" || len(pos) == 0 {
			return fail("unsupported", "%s", cfUsage)
		}
		if req.Args, err = changeArgs(fs, *change); err != nil {
			return err
		}
		path, err := exec.LookPath(pos[0])
		if err != nil {
			return fail("not_found", "command %q: %v", pos[0], err)
		}
		return s.simple(req, o, true, func(r rpc.Resp) error {
			tok := r.Values[cfTokenVar]
			if tok == "" {
				return fail("internal", "daemon did not send the token")
			}
			set := map[string]string{cfTokenVar: tok}
			if acct := r.Values[cfAccountVar]; acct != "" {
				set[cfAccountVar] = acct
			}
			// Inherited copies of both names go, even one the daemon does
			// not set: a stale account would point the token elsewhere.
			if err := s.Exec(path, pos, childEnv(s.Environ, set, cfTokenVar, cfAccountVar)); err != nil {
				return fail("internal", "cannot exec %s: %v", pos[0], err)
			}
			return nil
		})
	}
	return fail("unsupported", "unknown cf subcommand %q; %s", sub, cfUsage)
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

// cfRequest is "cf request": it sends a per-change scope with --minter and
// --hours (none: the daemon's default) and returns as soon as the request is
// queued. The request ID goes to stdout, so a script can pass it to opgate
// wait and then to --change.
func (s *session) cfRequest(args []string) error {
	var o opts
	fs := s.flagSet("cf request", &o)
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
		return fail("unsupported", "%s", cfUsage)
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
	req := rpc.Req{Op: "cf-request", Args: []string{*minter, *hours}, Stdin: scope, CwdLabel: s.Cwd, Reason: s.reason()}
	mf, root, err := s.openManifest(true)
	if err != nil {
		return err
	}
	defer mf.Close()
	req.ProjectLabel = root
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
	fmt.Fprintf(s.Stderr, "opgate: Cloudflare change requested as %s; approve it on the opgate page", id)
	if resp.PageURL != "" {
		fmt.Fprintf(s.Stderr, ":\n%s\n", clean(resp.PageURL))
	} else {
		fmt.Fprintln(s.Stderr, ".")
	}
	fmt.Fprintf(s.Stderr, "Learn the decision with: opgate wait %s\nThen use the token with: opgate cf run --change %s -- <command>\n", id, id)
	_, err = fmt.Fprintln(s.Stdout, id)
	return err
}
