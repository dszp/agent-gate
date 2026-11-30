package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The unit's RestrictSUIDSGID=yes refuses any chmod that sets S_ISGID. This
// stand-in fails the same way, so startup on an install.sh-made 2750 audit dir
// must not call chmod at all.
func restrictSUIDSGID(t *testing.T) {
	t.Helper()
	prev := chmod
	chmod = func(name string, mode os.FileMode) error {
		if mode&(os.ModeSetgid|os.ModeSetuid) != 0 {
			return &os.PathError{Op: "chmod", Path: name, Err: os.ErrPermission}
		}
		return prev(name, mode)
	}
	t.Cleanup(func() { chmod = prev })
}

func TestPrepareDirLeavesCorrectSetgidDirAlone(t *testing.T) {
	restrictSUIDSGID(t)
	dir := filepath.Join(t.TempDir(), "log")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	if err := prepareDir(dir, -1, 0o750|os.ModeSetgid); err != nil {
		t.Fatalf("prepareDir on a 2750 dir: %v", err)
	}
}

func TestPrepareDirRefusesMissingSetgidWithInstallHint(t *testing.T) {
	restrictSUIDSGID(t)
	dir := filepath.Join(t.TempDir(), "log")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	err := prepareDir(dir, -1, 0o750|os.ModeSetgid)
	if err == nil || !strings.Contains(err.Error(), "rerun install.sh") {
		t.Fatalf("got %v, want an error naming install.sh", err)
	}
}

func TestPrepareDirFixesPermissionBits(t *testing.T) {
	restrictSUIDSGID(t)
	dir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := prepareDir(dir, -1, 0o750); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode() & (os.ModePerm | os.ModeSetgid); got != 0o750 {
		t.Fatalf("mode %v, want 0750", got)
	}
}
