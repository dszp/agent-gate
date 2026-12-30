package client

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/dszp/agent-gate/broker/internal/rpc"
)

// maxCredentialInput bounds what git sends a helper.
const maxCredentialInput = 64 << 10

// gitCredential is opgate as a git credential helper for https://github.com.
//
// git reads the answer from stdout, so every answer exits 0: a credential, or
// quit=true so git stops instead of going on to another helper, an askpass
// program or a prompt. Only the daemon's helper_fallback = "askpass" leaves
// stdout empty on a refusal, letting git go on. The reason goes to stderr.
func (s *session) gitCredential(args []string) error {
	if len(args) != 1 {
		return fail("unsupported", "%s", ghUsage)
	}
	attrs, err := credentialInput(s.Stdin)
	// store and erase have nothing to do, and git's documentation asks that
	// an unknown operation be ignored.
	if args[0] != "get" {
		return nil
	}
	if err == nil && (attrs["protocol"] != "https" || !strings.EqualFold(attrs["host"], "github.com")) {
		return nil // not ours to answer
	}

	var resp rpc.Resp
	if err != nil {
		err = fail("unsupported", "cannot read git's request: %v", err)
	} else {
		resp, err = s.credentialToken(attrs["path"])
	}
	if err == nil && resp.OK {
		// A line break in the value would add attributes of its own.
		if tok := resp.Values["token"]; tok != "" && !strings.ContainsAny(tok, "\r\n\x00") {
			_, err = fmt.Fprintf(s.Stdout, "username=x-access-token\npassword=%s\n", tok)
			return err
		}
		err = fail("internal", "daemon did not send a usable token")
	}

	var f *failure
	switch {
	case errors.As(err, &f):
	case err != nil:
		f = fail("internal", "%v", err)
	default:
		word := resp.Word
		if word == "" {
			word = "internal"
		}
		f = &failure{word: word, detail: resp.Detail, page: resp.PageURL}
	}
	s.printFailure(f)
	if resp.RequestID != "" {
		fmt.Fprintf(s.Stderr, "Queued as request %s; approve it on the opgate page\n", clean(resp.RequestID))
		if resp.PageURL != "" {
			fmt.Fprintln(s.Stderr, clean(resp.PageURL))
		}
	}
	// With no answer from the daemon the setting is unknown, so git stops.
	if resp.GHFallback != "askpass" {
		_, err = io.WriteString(s.Stdout, "quit=true\n")
		return err
	}
	return nil
}

// credentialToken asks the daemon for a token reaching the repository git
// named. OPGATE_GH_CHANGE picks a per-change token.
func (s *session) credentialToken(path string) (rpc.Resp, error) {
	repo := strings.TrimSuffix(strings.Trim(path, "/"), ".git")
	if repo == "" {
		return rpc.Resp{}, fail("unsupported", "git sent no repository path; set credential.useHttpPath=true")
	}
	req := rpc.Req{Op: "gh-token", Args: []string{"repo", repo}, CwdLabel: s.Cwd, Reason: s.reason()}
	if id := s.Getenv("OPGATE_GH_CHANGE"); id != "" {
		req.Args = append(req.Args, "change", id)
	}
	mf, root, err := s.openManifest(true)
	if err != nil {
		return rpc.Resp{}, err
	}
	if mf != nil {
		defer mf.Close()
		req.ProjectLabel = root
	}
	return s.call(req, mf)
}

// credentialInput reads git's key=value lines up to a blank line or the end.
// A later value of a key replaces an earlier one, as in git. Input over the
// limit is an error, so a request is never answered from the part that fit.
func credentialInput(r io.Reader) (map[string]string, error) {
	attrs := map[string]string{}
	// One byte past the limit, so reaching it shows there was more.
	lr := &io.LimitedReader{R: r, N: maxCredentialInput + 1}
	sc := bufio.NewScanner(lr)
	for sc.Scan() && sc.Text() != "" {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok {
			attrs[k] = v
		}
	}
	if lr.N <= 0 {
		return attrs, fmt.Errorf("it is over %d bytes", maxCredentialInput)
	}
	return attrs, sc.Err()
}
