package relay

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHeaderRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name string
		body []byte
		has  bool
	}{
		{"no manifest", nil, false},
		{"manifest", []byte("0123456789"), true},
		{"empty manifest", []byte{}, true},
	} {
		var buf bytes.Buffer
		if err := WriteHeader(&buf, tc.body, tc.has); err != nil {
			t.Fatalf("%s: write: %v", tc.name, err)
		}
		buf.WriteString("request\n")
		r := bufio.NewReader(&buf)
		got, has, err := ReadHeader(r)
		if err != nil || has != tc.has || !bytes.Equal(got, tc.body) {
			t.Errorf("%s: got %q, %v, %v", tc.name, got, has, err)
		}
		// The reader stops exactly at the request line.
		if rest, _ := r.ReadString('\n'); rest != "request\n" {
			t.Errorf("%s: rest = %q", tc.name, rest)
		}
	}
}

func TestHeaderLimits(t *testing.T) {
	long := make([]byte, 4)
	binary.BigEndian.PutUint32(long, MaxManifest+1)
	for name, in := range map[string][]byte{
		"bad version":    {0x02, 'N'},
		"zero version":   {0x00, 'N'},
		"unknown marker": {Version, 'X'},
		"over the limit": append([]byte{Version, 'M'}, long...),
		"short body":     {Version, 'M', 0, 0, 0, 10, 'a', 'b'},
		"short length":   {Version, 'M', 0, 0},
		"empty":          {},
		"version only":   {Version},
	} {
		if _, _, err := ReadHeader(bufio.NewReader(bytes.NewReader(in))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The limit itself is allowed.
	var buf bytes.Buffer
	if err := WriteHeader(&buf, make([]byte, MaxManifest), true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadHeader(bufio.NewReader(&buf)); err != nil {
		t.Errorf("manifest at the limit refused: %v", err)
	}
	if err := WriteHeader(&bytes.Buffer{}, make([]byte, MaxManifest+1), true); err == nil {
		t.Error("WriteHeader accepted an oversize manifest")
	}
}

// A client that sends a header and then stalls is dropped without the
// daemon being dialled.
func TestRequestTimeout(t *testing.T) {
	old := requestTimeout
	requestTimeout = 100 * time.Millisecond
	t.Cleanup(func() { requestTimeout = old })
	sock := filepath.Join(t.TempDir(), "s.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		if c, err := l.Accept(); err == nil {
			accepted <- struct{}{}
			c.Close()
		}
	}()
	pr, pw := io.Pipe()
	defer pw.Close()
	done := make(chan error, 1)
	go func() {
		done <- Run(context.Background(), pr, io.Discard, sock, func(*net.UnixConn) error { return nil })
	}()
	WriteHeader(pw, nil, false)
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "no complete request") {
			t.Fatalf("err %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not time out")
	}
	select {
	case <-accepted:
		t.Fatal("relay dialled the daemon")
	default:
	}
}
