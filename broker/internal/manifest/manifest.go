package manifest

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	manifestRel = ".agents/vault.json"
	maxManifest = 64 << 10
	maxGitLine  = 4 << 10
)

// Project is a loaded manifest. Root is the label supplied by the client.
// Cloudflare and GitHub are the manifest's "cloudflare" and "github" entries as
// written, nil when absent; the broker parses them (cfscope, ghscope), so this
// package never interprets them.
type Project struct {
	Root       string
	Refs       []Ref
	Cloudflare json.RawMessage
	GitHub     json.RawMessage
}

// LoadFD validates and parses a manifest from a descriptor passed by the
// client. The descriptor must be a regular file owned by callerUID and not
// writable by group or others; at most 64 KiB is read.
func LoadFD(f *os.File, rootLabel string, callerUID int) (Project, error) {
	st, err := f.Stat()
	if err != nil {
		return Project{}, unsupported("cannot stat manifest: %v", err)
	}
	if !st.Mode().IsRegular() {
		return Project{}, unsupported("manifest is not a regular file")
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return Project{}, unsupported("cannot determine manifest owner")
	}
	if int(sys.Uid) != callerUID {
		return Project{}, unsupported("manifest is not owned by the calling user")
	}
	if st.Mode().Perm()&0o022 != 0 {
		return Project{}, unsupported("manifest is writable by group or others")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxManifest+1))
	if err != nil {
		return Project{}, unsupported("cannot read manifest: %v", err)
	}
	if len(data) > maxManifest {
		return Project{}, unsupported("manifest too large")
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return Project{}, unsupported("manifest is not valid JSON: %v", err)
	}
	raw, hasSecrets := top["secrets"]
	cf, gh := entry(top, "cloudflare"), entry(top, "github")
	if !hasSecrets && cf == nil && gh == nil {
		return Project{}, unsupported(`manifest has no "secrets" array, "cloudflare" entry or "github" entry`)
	}
	var entries []string
	if hasSecrets {
		if err := json.Unmarshal(raw, &entries); err != nil {
			return Project{}, unsupported(`manifest "secrets" must be an array of strings`)
		}
	}
	p := Project{Root: rootLabel, Refs: make([]Ref, 0, len(entries)), Cloudflare: cf, GitHub: gh}
	for _, e := range entries {
		r, err := ParseRef(e)
		if err != nil {
			return Project{}, unsupported("manifest entry %q: %v", e, err.(*Error).Detail)
		}
		p.Refs = append(p.Refs, r)
	}
	return p, nil
}

// entry returns the manifest's value for key, or nil when it is absent or null.
func entry(top map[string]json.RawMessage, key string) json.RawMessage {
	if v := top[key]; string(v) != "null" {
		return v
	}
	return nil
}

// Open canonicalises root and opens its manifest without following a
// symlink at the final component. It returns the file and the canonical root.
func Open(root string) (*os.File, string, error) {
	canon, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, "", &Error{Word: "no_manifest", Detail: "cannot resolve project root: " + err.Error()}
	}
	dir := filepath.Join(canon, ".agents")
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
		return nil, "", &Error{Word: "no_manifest", Detail: "no " + manifestRel + " under " + canon}
	}
	fd, err := syscall.Open(filepath.Join(canon, manifestRel), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, "", &Error{Word: "no_manifest", Detail: "no " + manifestRel + " under " + canon}
		}
		if errors.Is(err, syscall.ELOOP) {
			return nil, "", unsupported("%s is a symlink", manifestRel)
		}
		return nil, "", unsupported("cannot open %s: %v", manifestRel, err)
	}
	// O_NONBLOCK above keeps a FIFO at this path from blocking the open until
	// a writer appears; reject anything that is not a regular file here so
	// the client fails fast instead of handing the daemon a pipe.
	f := os.NewFile(uintptr(fd), filepath.Join(canon, manifestRel))
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, "", unsupported("%s is not a regular file", manifestRel)
	}
	return f, canon, nil
}

// FindRoot returns the canonical nearest ancestor of cwd (inclusive) that
// contains .agents/vault.json. When there is none and cwd is in a linked git
// worktree, the search starts again at the main checkout (the manifest is often
// gitignored, so a worktree lacks it), and the two share one project.
func FindRoot(cwd string) (string, error) {
	dir, err := filepath.EvalSymlinks(cwd)
	if err != nil {
		return "", &Error{Word: "no_manifest", Detail: "cannot resolve " + cwd + ": " + err.Error()}
	}
	root, err := findAbove(dir)
	if err == nil && root == "" {
		if main, ok := mainCheckout(dir); ok {
			root, err = findAbove(main)
		}
	}
	if err == nil && root == "" {
		err = &Error{Word: "no_manifest", Detail: "no " + manifestRel + " found above " + cwd}
	}
	return root, err
}

// findAbove returns dir or its nearest ancestor holding a manifest, "" if none.
func findAbove(dir string) (string, error) {
	for {
		if _, err := os.Lstat(filepath.Join(dir, manifestRel)); err == nil {
			return dir, nil
		} else if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
			return "", unsupported("cannot inspect %s: %v", dir, err)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", nil
		}
		dir = parent
	}
}

// mainCheckout returns the main checkout of the linked worktree containing dir.
// The nearest .git decides which repository dir is in. A bare repository has no
// main checkout: its common directory is not named ".git".
func mainCheckout(dir string) (string, bool) {
	for {
		fi, err := os.Lstat(filepath.Join(dir, ".git"))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", false // there may be a repository here that we cannot see
		}
		if err == nil {
			if fi.IsDir() {
				return "", false
			}
			common, ok := GitCommonDir(dir)
			if !ok || filepath.Base(common) != ".git" {
				return "", false
			}
			return filepath.Dir(common), true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false
		}
		dir = parent
	}
}

// GitCommonDir returns the canonical common git directory of the checkout or
// linked worktree rooted at dir: dir/.git itself, or the one a worktree's .git
// file leads to. It reads git's files and never runs git. So that a directory
// cannot join a repository just by pointing at it, a linked worktree's git
// directory must sit in <common>/worktrees and its "gitdir" file must name this
// very .git file. A .git that is a symlink, to a file or a directory, is refused:
// it would claim another checkout's repository. A submodule has no "commondir"
// and is not reported.
func GitCommonDir(dir string) (string, bool) {
	dotGit := filepath.Join(dir, ".git")
	fi, err := os.Lstat(dotGit)
	if err != nil {
		return "", false
	}
	if fi.IsDir() {
		common, err := filepath.EvalSymlinks(dotGit)
		return common, err == nil
	}
	if !fi.Mode().IsRegular() {
		return "", false
	}
	line, ok := readGitLine(dotGit)
	if !ok {
		return "", false
	}
	target, ok := strings.CutPrefix(line, "gitdir: ")
	if !ok {
		return "", false
	}
	gitDir, ok := resolveFrom(dir, target)
	if !ok {
		return "", false
	}
	line, ok = readGitLine(filepath.Join(gitDir, "commondir"))
	if !ok {
		return "", false
	}
	common, ok := resolveFrom(gitDir, line)
	if !ok || filepath.Dir(gitDir) != filepath.Join(common, "worktrees") {
		return "", false
	}
	line, ok = readGitLine(filepath.Join(gitDir, "gitdir"))
	if !ok {
		return "", false
	}
	back, ok := resolveFrom(gitDir, line)
	if !ok {
		return "", false
	}
	if own, ok := resolveFrom(dir, ".git"); !ok || back != own {
		return "", false
	}
	return common, true
}

// readGitLine reads a one-line git pointer file. O_NONBLOCK keeps a FIFO from
// blocking the open; only a small regular file is accepted.
func readGitLine(path string) (string, bool) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", false
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return "", false
	}
	data, err := io.ReadAll(io.LimitReader(f, maxGitLine+1))
	if err != nil || len(data) > maxGitLine {
		return "", false
	}
	line := strings.TrimRight(string(data), "\r\n")
	return line, line != "" && !strings.ContainsAny(line, "\x00\r\n")
}

// resolveFrom canonicalises path, taking a relative one from base. The two are
// not joined with filepath.Join, which would apply ".." before following links.
func resolveFrom(base, path string) (string, bool) {
	if path == "" {
		return "", false
	}
	if !filepath.IsAbs(path) {
		path = base + string(filepath.Separator) + path
	}
	real, err := filepath.EvalSymlinks(path)
	return real, err == nil
}
