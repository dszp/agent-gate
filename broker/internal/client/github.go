package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"github.com/dszp/agent-gate/broker/internal/ghscope"
	"github.com/dszp/agent-gate/broker/internal/manifest"
	"github.com/dszp/agent-gate/broker/internal/rpc"
)

const (
	ghUsage      = "usage: opgate gh run [--change <id>] [flags] -- <command> [args...] | opgate gh token [--change <id>] [flags] | opgate gh request --minter <name> [--hours <n>] -i <scope.json|-> | opgate gh draft | opgate gh git-credential <get|store|erase>"
	maxGitConfig = 1 << 20
)

// The variables gh and most GitHub tools read.
var ghTool = tokenTool{
	verb: "gh", service: "GitHub", usage: ghUsage,
	env: func(v map[string]string) (string, map[string]string) {
		return v["token"], map[string]string{"GH_TOKEN": v["token"], "GITHUB_TOKEN": v["token"]}
	},
}

// gh runs the GitHub subcommands.
func (s *session) gh(args []string) error {
	if len(args) == 0 {
		return fail("unsupported", "%s", ghUsage)
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "token", "run":
		return s.tokenCommand(ghTool, sub, rest)
	case "request":
		return s.changeRequest(ghTool, rest)
	case "draft":
		return s.ghDraft(rest)
	case "git-credential":
		return s.gitCredential(rest)
	}
	return fail("unsupported", "unknown gh subcommand %q; %s", sub, ghUsage)
}

// ghDraft is "gh draft": it reads the repository's GitHub remotes and prints
// a proposed github scope entry on stdout and notes on stderr. It asks the
// daemon only which minters there are, and grants nothing. A remote's URL can
// carry a credential, so none is ever printed as written.
func (s *session) ghDraft(args []string) error {
	if len(args) != 0 {
		return fail("unsupported", "%s", ghUsage)
	}
	remotes, err := readRemotes(s.Cwd)
	if err != nil {
		return err
	}
	return s.simple(rpc.Req{Op: "status"}, opts{}, false, func(r rpc.Resp) error {
		if len(r.GHMinters) == 0 {
			return fail("not_found", "GitHub is not configured")
		}
		return s.printDraft(remotes, r.GHMinters)
	})
}

// printDraft proposes one entry. An entry names one minter: origin's, or the
// first remote's that has one, with every repository of that minter's.
func (s *session) printDraft(remotes []gitRemote, minters map[string]string) error {
	note := func(format string, a ...any) { fmt.Fprintln(s.Stderr, "opgate: "+clean(fmt.Sprintf(format, a...))) }
	var minter string
	var repos []string
	for _, rm := range remotes {
		owner, name, ssh, ok := githubRepo(rm.url)
		if !ok {
			note("remote %s is not a github.com HTTPS or SSH repository; skipped", rm.name)
			continue
		}
		if ssh {
			note("remote %s uses SSH, which opgate cannot serve; switch it to https://github.com/%s/%s.git", rm.name, owner, name)
		}
		var found string
		for _, m := range slices.Sorted(maps.Keys(minters)) {
			// The chosen minter wins over another on the same account.
			if strings.EqualFold(minters[m], owner) && (found == "" || m == minter) {
				found = m
			}
		}
		switch {
		case found == "":
			note("remote %s: owner %s matches no GitHub minter", rm.name, owner)
		case minter != "" && found != minter:
			note("remote %s: %s/%s belongs to minter %s; an entry names one minter, so it is not included", rm.name, owner, name, found)
		default:
			minter = found
			if !slices.ContainsFunc(repos, func(r string) bool { return strings.EqualFold(r, name) }) {
				repos = append(repos, name)
			}
		}
	}
	if minter == "" {
		return fail("not_found", "no remote's owner matches a GitHub minter")
	}
	if len(repos) > ghscope.MaxRepos {
		return fail("bad_request", "the remotes name %d repositories of minter %s; an entry holds at most %d: remove remotes, or write the entry by hand with the repositories you need",
			len(repos), minter, ghscope.MaxRepos)
	}
	var entry struct {
		GitHub struct {
			Minter       string            `json:"minter"`
			Repositories []string          `json:"repositories"`
			Permissions  map[string]string `json:"permissions"`
		} `json:"github"`
	}
	entry.GitHub.Minter, entry.GitHub.Repositories = minter, repos
	entry.GitHub.Permissions = map[string]string{"contents": "write", "pull_requests": "write"}
	out, err := json.MarshalIndent(entry, "", "  ")
	if err != nil {
		return fail("internal", "cannot format the draft: %v", err)
	}
	_, err = s.Stdout.Write(append(out, '\n'))
	return err
}

type gitRemote struct{ name, url string }

// readRemotes reads the remotes of the repository holding cwd from its config
// file, without running git: origin first, then in file order. A linked
// worktree's remotes are in the main checkout's common directory.
func readRemotes(cwd string) ([]gitRemote, error) {
	dir, err := filepath.EvalSymlinks(cwd)
	if err != nil {
		return nil, fail("not_found", "cannot resolve the working directory: %v", err)
	}
	// The nearest .git decides the repository, as it does for git.
	for {
		_, err := os.Lstat(filepath.Join(dir, ".git"))
		if err == nil {
			break
		}
		// Only a missing .git sends the search upward: after any other
		// error, an enclosing repository might not be the one meant.
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, fail("unsupported", "cannot look for the git repository: %v", err)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil, fail("not_found", "not in a git repository")
		}
		dir = parent
	}
	common, ok := manifest.GitCommonDir(dir)
	if !ok {
		return nil, fail("not_found", "cannot find the git directory of %s", dir)
	}
	// O_NONBLOCK keeps a FIFO from blocking the open.
	f, err := os.OpenFile(filepath.Join(common, "config"), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fail("not_found", "cannot read the git config: %v", err)
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, fail("unsupported", "the git config is not a regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxGitConfig+1))
	if err != nil {
		return nil, fail("unsupported", "cannot read the git config: %v", err)
	}
	if len(raw) > maxGitConfig {
		return nil, fail("bad_request", "the git config is larger than 1 MiB")
	}
	remotes := parseRemotes(string(raw))
	slices.SortStableFunc(remotes, func(a, b gitRemote) int {
		switch {
		case a.name == b.name:
			return 0
		case a.name == "origin":
			return -1
		case b.name == "origin":
			return 1
		}
		return 0
	})
	return remotes, nil
}

var remoteSection = regexp.MustCompile(`^\[(?i:remote)\s+"((?:[^"\\]|\\.)*)"\]`)

// parseRemotes reads each remote's first url from git config text. Only
// [remote "<name>"] sections count; includes and insteadOf are not followed.
func parseRemotes(text string) []gitRemote {
	var out []gitRemote
	name, in := "", false
	seen := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			m := remoteSection.FindStringSubmatch(line)
			if in = m != nil; in {
				name = strings.NewReplacer(`\\`, `\`, `\"`, `"`).Replace(m[1])
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !in || !ok || seen[name] || !strings.EqualFold(strings.TrimSpace(key), "url") {
			continue
		}
		seen[name] = true
		out = append(out, gitRemote{name, configValue(value)})
	}
	return out
}

// configValue unquotes a git config value and drops a trailing comment.
func configValue(v string) string {
	var b strings.Builder
	quoted := false
	v = strings.TrimSpace(v)
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case c == '"':
			quoted = !quoted
		case c == '\\' && i+1 < len(v):
			i++
			b.WriteByte(v[i])
		case !quoted && (c == '#' || c == ';'):
			return strings.TrimSpace(b.String())
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

var (
	ghOwnerRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}$`)
	ghNameRe  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
)

// githubRepo reads owner and name from a github.com remote URL in HTTPS or
// SSH form (URL or scp-like). Both are checked against GitHub's characters,
// so they are safe to print.
func githubRepo(raw string) (owner, name string, ssh, ok bool) {
	var host, path string
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "https" && u.Scheme != "ssh") {
			return "", "", false, false
		}
		ssh, host, path = u.Scheme == "ssh", u.Hostname(), u.Path
	} else {
		at, rest, found := strings.Cut(raw, ":")
		if !found || strings.Contains(at, "/") {
			return "", "", false, false
		}
		ssh, host, path = true, at[strings.LastIndex(at, "@")+1:], rest
	}
	path = strings.TrimSuffix(strings.Trim(path, "/"), ".git")
	owner, name, _ = strings.Cut(path, "/")
	if !strings.EqualFold(host, "github.com") || !ghOwnerRe.MatchString(owner) || !ghNameRe.MatchString(name) ||
		name == "." || name == ".." {
		return "", "", false, false
	}
	return owner, name, ssh, true
}
