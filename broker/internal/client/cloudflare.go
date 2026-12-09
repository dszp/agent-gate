package client

import (
	"flag"
	"io"
	"os/exec"

	"github.com/dszp/agent-gate/broker/internal/rpc"
)

// The variables Cloudflare's tools (wrangler, cf) read.
const (
	cfTokenVar   = "CLOUDFLARE_API_TOKEN"
	cfAccountVar = "CLOUDFLARE_ACCOUNT_ID"
)

const cfUsage = "usage: opgate cf run [--change <id>] [flags] -- <command> [args...] | opgate cf token [--change <id>] [flags]"

// cf runs the Cloudflare subcommands. Both ask the daemon for the project's
// deploy token (cf-token), or a per-change token with --change. The token is
// printed (token) or put in a child's environment (run); never in stderr.
func (s *session) cf(args []string) error {
	if len(args) == 0 {
		return fail("unsupported", "%s", cfUsage)
	}
	sub, rest := args[0], args[1:]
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
