package manifest

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

const (
	manifestRel = ".agents/vault.json"
	maxManifest = 64 << 10
)

// Project is a loaded manifest. Root is the label supplied by the client.
// Cloudflare is the manifest's "cloudflare" entry as written, nil when absent;
// the broker parses it (cfscope), so this package never interprets it.
type Project struct {
	Root       string
	Refs       []Ref
	Cloudflare json.RawMessage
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
	cf, hasCF := top["cloudflare"]
	if hasCF && string(cf) == "null" {
		hasCF = false
	}
	if !hasSecrets && !hasCF {
		return Project{}, unsupported(`manifest has neither a "secrets" array nor a "cloudflare" entry`)
	}
	var entries []string
	if hasSecrets {
		if err := json.Unmarshal(raw, &entries); err != nil {
			return Project{}, unsupported(`manifest "secrets" must be an array of strings`)
		}
	}
	p := Project{Root: rootLabel, Refs: make([]Ref, 0, len(entries))}
	if hasCF {
		p.Cloudflare = append(json.RawMessage(nil), cf...)
	}
	for _, e := range entries {
		r, err := ParseRef(e)
		if err != nil {
			return Project{}, unsupported("manifest entry %q: %v", e, err.(*Error).Detail)
		}
		p.Refs = append(p.Refs, r)
	}
	return p, nil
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
// contains .agents/vault.json.
func FindRoot(cwd string) (string, error) {
	dir, err := filepath.EvalSymlinks(cwd)
	if err != nil {
		return "", &Error{Word: "no_manifest", Detail: "cannot resolve " + cwd + ": " + err.Error()}
	}
	for {
		if _, err := os.Lstat(filepath.Join(dir, manifestRel)); err == nil {
			return dir, nil
		} else if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
			return "", unsupported("cannot inspect %s: %v", dir, err)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", &Error{Word: "no_manifest", Detail: "no " + manifestRel + " found above " + cwd}
		}
		dir = parent
	}
}
