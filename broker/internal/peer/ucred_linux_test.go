//go:build linux

package peer

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyServer(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "s.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		if c, err := l.Accept(); err == nil {
			defer c.Close()
			buf := make([]byte, 1)
			c.Read(buf)
		}
	}()
	nc, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	c := nc.(*net.UnixConn)
	if err := VerifyServer(c, os.Getuid()); err != nil {
		t.Errorf("own uid refused: %v", err)
	}
	if err := VerifyServer(c, os.Getuid()+1); err == nil {
		t.Error("other uid accepted")
	}
}
