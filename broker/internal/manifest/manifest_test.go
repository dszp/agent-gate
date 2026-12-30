package manifest

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	v = "abcdefghijklmnopqrstuvwxyz"
	i = "bcdefghijklmnopqrstuvwxyza"
	f = "cdefghijklmnopqrstuvwxyzab"
)

func wordOf(t *testing.T, err error) string {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("error %v is not *Error", err)
	}
	return e.Word
}

func TestParseRefForms(t *testing.T) {
	cases := []struct {
		in   string
		want Ref
	}{
		{"op://V/I/F", Ref{"V", "I", "", "F"}},
		{"op://V/I/S/F", Ref{"V", "I", "S", "F"}},
		{"op://V/I", Ref{Vault: "V", Item: "I"}},
		{"op://my vault/my item/private key", Ref{"my vault", "my item", "", "private key"}},
		{"op://V/I/a%20b", Ref{"V", "I", "", "a%20b"}},
	}
	for _, c := range cases {
		got, err := ParseRef(c.in)
		if err != nil || got != c.want {
			t.Errorf("ParseRef(%q) = %+v, %v; want %+v", c.in, got, err, c.want)
		}
	}
	for _, bad := range []string{"", "op://", "op://V", "op://V//F", "op:///I", "op://V/I/S/F/X", "http://V/I", "op://V/I/"} {
		if _, err := ParseRef(bad); err == nil {
			t.Errorf("ParseRef(%q) succeeded", bad)
		} else if w := wordOf(t, err); w != "unsupported" {
			t.Errorf("ParseRef(%q) word %q", bad, w)
		}
	}
}

func TestRejectOTP(t *testing.T) {
	for _, s := range []string{"op://V/I/F?attribute=otp", "op://V/I?x=1", "op://V/I/F?"} {
		_, err := ParseRef(s)
		if err == nil || wordOf(t, err) != "unsupported" {
			t.Errorf("ParseRef(%q) = %v", s, err)
		}
	}
}

func TestIsIDOnly(t *testing.T) {
	yes := []string{
		"op://" + v + "/" + i + "/credential",
		"op://" + v + "/" + i + "/" + f,
		"op://" + v + "/" + i,
		"op://" + v + "/" + i + "/" + f + "/" + f,
		"op://" + v + "/" + i + "/private_key",
		"op://" + v + "/" + i + "/public_key",
	}
	no := []string{
		"op://" + v + "/" + i + "/private key", // a label, not the field ID
		"op://" + v + "/" + i + "/public key",
		"op://Private/Login/password",
		"op://" + v + "/Login/password",
		"op://Private/" + i + "/password",
		"op://" + v + "/" + i + "/custom field",
		"op://" + v + "/" + i + "/Section/" + f,
		"op://" + v + "/" + i + "/" + f + "/custom",
		"op://" + strings.ToUpper(v) + "/" + i,
		"op://" + v + "x/" + i,
	}
	for _, s := range yes {
		r, err := ParseRef(s)
		if err != nil || !r.IsIDOnly() {
			t.Errorf("%q: want ID-only (err %v)", s, err)
		}
	}
	for _, s := range no {
		r, err := ParseRef(s)
		if err != nil {
			t.Fatal(err)
		}
		if r.IsIDOnly() {
			t.Errorf("%q: want not ID-only", s)
		}
	}
}

func TestCoversItemLevel(t *testing.T) {
	item := Ref{Vault: v, Item: i}
	fld := Ref{Vault: v, Item: i, Field: "password"}
	other := Ref{Vault: v, Item: f, Field: "password"}
	otherVault := Ref{Vault: f, Item: i, Field: "password"}
	if !item.Covers(fld) || !item.Covers(item) {
		t.Error("item-level must cover field and itself")
	}
	if item.Covers(other) || item.Covers(otherVault) {
		t.Error("item-level must not cover other items/vaults")
	}
	if !fld.Covers(fld) {
		t.Error("field covers itself")
	}
	if fld.Covers(item) || fld.Covers(Ref{Vault: v, Item: i, Field: "username"}) {
		t.Error("field-level must cover only identical ref")
	}
}

func writeManifest(t *testing.T, root, body string, mode os.FileMode) string {
	t.Helper()
	d := filepath.Join(root, ".agents")
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(d, "vault.json")
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestOpenAndLoad(t *testing.T) {
	root := t.TempDir()
	writeManifest(t, root, `{"secrets":["op://`+v+`/`+i+`/password","op://V/I/F"],"future":1}`, 0o600)
	fh, canon, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	want, _ := filepath.EvalSymlinks(root)
	if canon != want {
		t.Errorf("canon %q want %q", canon, want)
	}
	p, err := LoadFD(fh, canon, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	if p.Root != canon || len(p.Refs) != 2 || p.Refs[1].Vault != "V" {
		t.Errorf("project %+v", p)
	}
}

func TestOpenNoManifest(t *testing.T) {
	_, _, err := Open(t.TempDir())
	if err == nil || wordOf(t, err) != "no_manifest" {
		t.Fatalf("got %v", err)
	}
}

func TestOpenRefusesSymlinkedManifest(t *testing.T) {
	root := t.TempDir()
	real := filepath.Join(root, "real.json")
	os.WriteFile(real, []byte(`{"secrets":[]}`), 0o600)
	os.MkdirAll(filepath.Join(root, ".agents"), 0o755)
	if err := os.Symlink(real, filepath.Join(root, ".agents", "vault.json")); err != nil {
		t.Fatal(err)
	}
	if fh, _, err := Open(root); err == nil {
		fh.Close()
		t.Fatal("symlinked manifest opened")
	}
}

func loadBody(t *testing.T, body string) (Project, error) {
	t.Helper()
	root := t.TempDir()
	p := writeManifest(t, root, body, 0o600)
	fh, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	return LoadFD(fh, "label", os.Getuid())
}

func TestLoadFDParsing(t *testing.T) {
	if p, err := loadBody(t, `{"secrets":[]}`); err != nil || len(p.Refs) != 0 || p.Root != "label" {
		t.Errorf("empty: %+v %v", p, err)
	}
	bad := map[string]string{
		"not json":      `nope`,
		"no secrets":    `{}`,
		"not array":     `{"secrets":"op://V/I"}`,
		"non-string":    `{"secrets":[1]}`,
		"bad ref":       `{"secrets":["http://x"]}`,
		"otp":           `{"secrets":["op://V/I/F?attribute=otp"]}`,
		"too large":     `{"secrets":[],"pad":"` + strings.Repeat("a", 70*1024) + `"}`,
		"trailing junk": `{"secrets":[]} x`,
	}
	for name, body := range bad {
		_, err := loadBody(t, body)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if w := wordOf(t, err); w != "unsupported" {
			t.Errorf("%s: word %q", name, w)
		}
	}
	_, err := loadBody(t, `{"secrets":["op://V/I/F?attribute=otp"]}`)
	if !strings.Contains(err.Error(), "op://V/I/F?attribute=otp") {
		t.Errorf("error should name entry: %v", err)
	}
	_, err = loadBody(t, `{"secrets":[],"pad":"`+strings.Repeat("a", 70*1024)+`"}`)
	if !strings.Contains(err.Error(), "manifest too large") {
		t.Errorf("size error: %v", err)
	}
}

func TestLoadFDRejectsWritableByOthers(t *testing.T) {
	for _, mode := range []os.FileMode{0o666, 0o620, 0o602} {
		root := t.TempDir()
		p := writeManifest(t, root, `{"secrets":[]}`, mode)
		fh, _ := os.Open(p)
		_, err := LoadFD(fh, "x", os.Getuid())
		fh.Close()
		if err == nil || wordOf(t, err) != "unsupported" {
			t.Errorf("mode %o: %v", mode, err)
		}
	}
}

func TestLoadFDRejectsWrongOwner(t *testing.T) {
	root := t.TempDir()
	p := writeManifest(t, root, `{"secrets":[]}`, 0o600)
	fh, _ := os.Open(p)
	defer fh.Close()
	if _, err := LoadFD(fh, "x", os.Getuid()+1); err == nil {
		t.Error("wrong owner accepted")
	}
}

func TestLoadFDRejectsNonRegular(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if _, err := LoadFD(r, "x", os.Getuid()); err == nil {
		t.Fatal("pipe accepted")
	}
}

func TestFindRootWalksUp(t *testing.T) {
	root := t.TempDir()
	writeManifest(t, root, `{"secrets":[]}`, 0o600)
	deep := filepath.Join(root, "a", "b", "c")
	os.MkdirAll(deep, 0o755)
	got, err := FindRoot(deep)
	want, _ := filepath.EvalSymlinks(root)
	if err != nil || got != want {
		t.Errorf("FindRoot = %q, %v; want %q", got, err, want)
	}
	_, err = FindRoot(t.TempDir())
	if err == nil || wordOf(t, err) != "no_manifest" {
		t.Errorf("none: %v", err)
	}
}

// A FIFO at .agents/vault.json must not hang the client: a blocking
// O_RDONLY open of a FIFO waits for a writer.
func TestOpenFIFOFailsFast(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(root, ".agents", "vault.json"), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		f, _, err := Open(root)
		if f != nil {
			f.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO manifest accepted")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Open blocked on a FIFO")
	}
}

func TestRefStringCanonical(t *testing.T) {
	for _, in := range []string{"op://v/i", "op://v/i/f", "op://v/i/s/f"} {
		r, err := ParseRef(in)
		if err != nil {
			t.Fatal(err)
		}
		if got := r.String(); got != in {
			t.Errorf("String() = %q, want %q", got, in)
		}
	}
}

// A manifest may ask only for Cloudflare access. The entry is kept as written
// for the broker to parse; the manifest package does not interpret it.
func TestManifestCloudflareOnly(t *testing.T) {
	p, err := loadBody(t, `{"cloudflare":{"minter":"main","account":["Workers Scripts Write"]}}`)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Refs) != 0 {
		t.Errorf("refs = %v, want none", p.Refs)
	}
	if !strings.Contains(string(p.Cloudflare), `"minter":"main"`) {
		t.Errorf("cloudflare entry = %s", p.Cloudflare)
	}
	both, err := loadBody(t, `{"secrets":["op://V/I/F"],"cloudflare":{"minter":"main"}}`)
	if err != nil || len(both.Refs) != 1 || len(both.Cloudflare) == 0 {
		t.Errorf("both: %+v %v", both, err)
	}
	plain, err := loadBody(t, `{"secrets":[]}`)
	if err != nil || plain.Cloudflare != nil {
		t.Errorf("secrets only: cloudflare = %s, %v", plain.Cloudflare, err)
	}
}

// A manifest with neither secrets nor a cloudflare entry asks for nothing.
func TestManifestNeitherRefused(t *testing.T) {
	for name, body := range map[string]string{
		"empty":           `{}`,
		"null cloudflare": `{"cloudflare":null}`,
		"other keys":      `{"future":1}`,
	} {
		_, err := loadBody(t, body)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if w := wordOf(t, err); w != "unsupported" {
			t.Errorf("%s: word %q", name, w)
		}
		if !strings.Contains(err.Error(), `"secrets"`) || !strings.Contains(err.Error(), `"cloudflare"`) {
			t.Errorf("%s: error should name both keys: %v", name, err)
		}
	}
}

// A manifest may ask only for GitHub access; like the Cloudflare entry, it is
// kept as written.
func TestManifestGitHubOnly(t *testing.T) {
	p, err := loadBody(t, `{"github":{"minter":"main","repositories":["example-repo"]}}`)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Refs) != 0 || p.Cloudflare != nil {
		t.Errorf("project %+v, want only github", p)
	}
	if string(p.GitHub) != `{"minter":"main","repositories":["example-repo"]}` {
		t.Errorf("github entry = %s", p.GitHub)
	}
	plain, err := loadBody(t, `{"secrets":[]}`)
	if err != nil || plain.GitHub != nil {
		t.Errorf("secrets only: github = %s, %v", plain.GitHub, err)
	}
	_, err = loadBody(t, `{"github":null}`)
	if err == nil || wordOf(t, err) != "unsupported" || !strings.Contains(err.Error(), `"github"`) {
		t.Errorf("null github: %v", err)
	}
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// linkedWorktree lays out what "git worktree add" writes: a checkout at main
// and a worktree elsewhere whose .git file names main/.git/worktrees/wt.
func linkedWorktree(t *testing.T) (main, wt string) {
	t.Helper()
	// main sits one level down so a test can put a manifest above it.
	main = filepath.Join(canonical(t, t.TempDir()), "checkout")
	wt = canonical(t, t.TempDir())
	admin := filepath.Join(main, ".git", "worktrees", "wt")
	writeFile(t, filepath.Join(admin, "commondir"), "../..\n")
	writeFile(t, filepath.Join(admin, "gitdir"), filepath.Join(wt, ".git")+"\n")
	writeFile(t, filepath.Join(wt, ".git"), "gitdir: "+admin+"\n")
	return main, wt
}

func canonical(t *testing.T, path string) string {
	t.Helper()
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

func remove(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
}

func TestFindRootLinkedWorktree(t *testing.T) {
	main, wt := linkedWorktree(t)
	writeManifest(t, main, `{"secrets":[]}`, 0o600)
	deep := filepath.Join(wt, "a", "b")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, cwd := range []string{wt, deep} {
		if got, err := FindRoot(cwd); err != nil || got != main {
			t.Errorf("FindRoot(%s) = %q, %v; want %q", cwd, got, err, main)
		}
	}

	// git also accepts relative paths in both files.
	rel, err := filepath.Rel(wt, filepath.Join(main, ".git", "worktrees", "wt"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(wt, ".git"), "gitdir: "+rel+"\n")
	admin := filepath.Join(main, ".git", "worktrees", "wt")
	back, err := filepath.Rel(admin, filepath.Join(wt, ".git"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(admin, "gitdir"), back+"\n")
	if got, err := FindRoot(deep); err != nil || got != main {
		t.Errorf("relative paths: %q, %v; want %q", got, err, main)
	}
}

func TestFindRootWorktreeManifestAboveMainCheckout(t *testing.T) {
	main, wt := linkedWorktree(t)
	above := filepath.Dir(main)
	writeManifest(t, above, `{"secrets":[]}`, 0o600)
	if got, err := FindRoot(wt); err != nil || got != above {
		t.Errorf("FindRoot = %q, %v; want %q", got, err, above)
	}
}

// A .git that borrows a real worktree's git directory is not that worktree:
// the directory's "gitdir" file names the one .git it belongs to.
func TestFindRootWorktreeMismatchedMembership(t *testing.T) {
	cases := map[string]func(t *testing.T, wt, other, admin string){
		"copied .git file": func(t *testing.T, _, other, admin string) {
			writeFile(t, filepath.Join(other, ".git"), "gitdir: "+admin+"\n")
		},
		"symlinked .git file": func(t *testing.T, wt, other, _ string) {
			if err := os.Symlink(filepath.Join(wt, ".git"), filepath.Join(other, ".git")); err != nil {
				t.Fatal(err)
			}
		},
		"symlink to the main .git directory": func(t *testing.T, wt, other, admin string) {
			// admin is <main>/.git/worktrees/wt.
			if err := os.Symlink(filepath.Dir(filepath.Dir(admin)), filepath.Join(other, ".git")); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, borrow := range cases {
		t.Run(name, func(t *testing.T) {
			main, wt := linkedWorktree(t)
			writeManifest(t, main, `{"secrets":[]}`, 0o600)
			other := canonical(t, t.TempDir())
			borrow(t, wt, other, filepath.Join(main, ".git", "worktrees", "wt"))
			if got, err := FindRoot(other); err == nil || wordOf(t, err) != "no_manifest" {
				t.Errorf("FindRoot = %q, %v; want not found", got, err)
			}
			if got, ok := GitCommonDir(other); ok {
				t.Errorf("GitCommonDir = %q, want none", got)
			}
		})
	}
}

func TestFindRootWorktreeOwnManifestWins(t *testing.T) {
	main, wt := linkedWorktree(t)
	writeManifest(t, main, `{"secrets":[]}`, 0o600)
	writeManifest(t, wt, `{"secrets":[]}`, 0o600)
	if got, err := FindRoot(wt); err != nil || got != wt {
		t.Errorf("FindRoot = %q, %v; want %q", got, err, wt)
	}
}

func TestFindRootWorktreeBadGitdir(t *testing.T) {
	cases := map[string]func(t *testing.T, main, wt string){
		"relative nowhere": func(t *testing.T, _, wt string) {
			writeFile(t, filepath.Join(wt, ".git"), "gitdir: relative/garbage\n")
		},
		"empty":      func(t *testing.T, _, wt string) { writeFile(t, filepath.Join(wt, ".git"), "") },
		"no path":    func(t *testing.T, _, wt string) { writeFile(t, filepath.Join(wt, ".git"), "gitdir: \n") },
		"not gitdir": func(t *testing.T, main, wt string) { writeFile(t, filepath.Join(wt, ".git"), main+"\n") },
		"NUL":        func(t *testing.T, _, wt string) { writeFile(t, filepath.Join(wt, ".git"), "gitdir: a\x00b\n") },
		"fifo": func(t *testing.T, _, wt string) {
			p := filepath.Join(wt, ".git")
			remove(t, p)
			if err := syscall.Mkfifo(p, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"no commondir": func(t *testing.T, main, _ string) {
			remove(t, filepath.Join(main, ".git", "worktrees", "wt", "commondir"))
		},
		"empty commondir": func(t *testing.T, main, _ string) {
			writeFile(t, filepath.Join(main, ".git", "worktrees", "wt", "commondir"), "\n")
		},
		"no backlink": func(t *testing.T, main, _ string) {
			remove(t, filepath.Join(main, ".git", "worktrees", "wt", "gitdir"))
		},
		"backlink elsewhere": func(t *testing.T, main, _ string) {
			writeFile(t, filepath.Join(main, ".git", "worktrees", "wt", "gitdir"), filepath.Join(main, ".git", "HEAD")+"\n")
		},
		"bare repository": func(t *testing.T, main, wt string) {
			admin := filepath.Join(main, "repo.git", "worktrees", "wt")
			writeFile(t, filepath.Join(admin, "commondir"), "../..\n")
			writeFile(t, filepath.Join(admin, "gitdir"), filepath.Join(wt, ".git")+"\n")
			writeFile(t, filepath.Join(wt, ".git"), "gitdir: "+admin+"\n")
		},
		// A directory that only claims another checkout's .git as its common
		// dir is not one of that checkout's worktrees.
		"forged commondir": func(t *testing.T, main, wt string) {
			writeFile(t, filepath.Join(wt, "fake", "commondir"), filepath.Join(main, ".git")+"\n")
			writeFile(t, filepath.Join(wt, "fake", "gitdir"), filepath.Join(wt, ".git")+"\n")
			writeFile(t, filepath.Join(wt, ".git"), "gitdir: fake\n")
		},
		// The nearest .git decides: a repository nested in a worktree is not it.
		"nested repository": func(t *testing.T, _, wt string) {
			if err := os.MkdirAll(filepath.Join(wt, "cwd", ".git"), 0o755); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, breakIt := range cases {
		t.Run(name, func(t *testing.T) {
			main, wt := linkedWorktree(t)
			writeManifest(t, main, `{"secrets":[]}`, 0o600)
			cwd := filepath.Join(wt, "cwd")
			if err := os.MkdirAll(cwd, 0o755); err != nil {
				t.Fatal(err)
			}
			breakIt(t, main, wt)
			got, err := FindRoot(cwd)
			if err == nil {
				t.Fatalf("FindRoot = %q, want not found", got)
			}
			if w := wordOf(t, err); w != "no_manifest" {
				t.Errorf("word %q: %v", w, err)
			}
		})
	}
}

func TestGitCommonDir(t *testing.T) {
	main, wt := linkedWorktree(t)
	want := filepath.Join(main, ".git")
	for _, dir := range []string{main, wt} {
		if got, ok := GitCommonDir(dir); !ok || got != want {
			t.Errorf("GitCommonDir(%s) = %q, %v; want %q", dir, got, ok, want)
		}
	}
	if got, ok := GitCommonDir(t.TempDir()); ok {
		t.Errorf("no repository: %q", got)
	}
}

// mainCheckout stops at a .git it cannot inspect (any error but not-exist)
// instead of walking past it to a worktree above: there may be another
// repository there that it cannot see.
func TestMainCheckoutStopsOnLstatError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	main, wt := linkedWorktree(t)
	sub := filepath.Join(wt, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if got, ok := mainCheckout(sub); !ok || got != canonical(t, main) && got != main {
		t.Fatalf("readable: mainCheckout = %q, %v; want %q", got, ok, main)
	}
	if err := os.Chmod(sub, 0o600); err != nil { // no search: Lstat(sub/.git) fails with EACCES
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(sub, 0o755) })
	if got, ok := mainCheckout(sub); ok {
		t.Fatalf("mainCheckout walked past an uninspectable .git to %q", got)
	}
}
