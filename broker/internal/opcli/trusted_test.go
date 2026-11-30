package opcli

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestTrustedExecPinsRootOwnedExecutable(t *testing.T) {
	// Exercise the same fd execution route that production uses.
	if f, err := OpenTrusted("/usr/bin/true"); err != nil {
		t.Skipf("host has no trusted /usr/bin/true: %v", err)
	} else {
		f.Close()
	}
	runner := Runner{Bin: "/usr/bin/true", Trusted: true}
	if _, err := runner.Run(context.Background(), []byte("example-token"), nil, nil); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "op")
	if err := os.Symlink("/usr/bin/true", link); err != nil {
		t.Fatal(err)
	}
	runner.Bin = link
	if _, err := runner.Run(context.Background(), []byte("example-token"), nil, nil); err == nil {
		t.Fatal("trusted leaf was accepted through an untrusted directory")
	}
}
