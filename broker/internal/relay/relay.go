// Package relay carries one opgate request from an SSH forced command to the
// local daemon socket. The remote client speaks to the relay over SSH
// stdin/stdout; the relay speaks to the daemon exactly as a local client
// does, so the daemon identifies the remote caller by the relay's own UID
// (SO_PEERCRED) and the relay sends nothing about identity.
//
// Framing on stdin: the version byte 0x01, then either 'N' (no manifest) or
// 'M' followed by a big-endian uint32 length (at most MaxManifest) and that
// many manifest bytes, then the request line. After the request line, EOF on
// stdin cancels the request and any further byte is a protocol error.
package relay

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/dszp/agent-gate/broker/internal/peer"
	"github.com/dszp/agent-gate/broker/internal/rpc"
)

const (
	// Version is the first byte of every relay stream.
	Version = 0x01
	// MaxManifest caps the manifest the frame may carry; the daemon reads
	// at most this much of a manifest descriptor too.
	MaxManifest = 64 << 10
	// MaxResponse caps the response line the relay will copy to stdout.
	MaxResponse = 64 << 20
	// DefaultSocket is the daemon's socket. The relay never reads
	// OPGATE_SOCKET: a forced command's environment is not the caller's to
	// steer.
	DefaultSocket = "/run/opgate/opgate.sock"

	connectTimeout = 2 * time.Second
)

// ErrCancelled is returned when stdin reached EOF before the response
// arrived: the remote client went away, so the daemon connection is closed
// and the daemon withdraws the request.
var ErrCancelled = errors.New("client closed stdin before the response")

// ErrExtraInput is returned when the client sent bytes after the request
// line. The protocol allows none, so the relay closes rather than guess.
var ErrExtraInput = errors.New("protocol error: unexpected input after the request")

// WriteHeader writes the version byte and the manifest frame.
func WriteHeader(w io.Writer, manifest []byte, hasManifest bool) error {
	if !hasManifest {
		_, err := w.Write([]byte{Version, 'N'})
		return err
	}
	if len(manifest) > MaxManifest {
		return fmt.Errorf("manifest is %d bytes, limit %d", len(manifest), MaxManifest)
	}
	// One Write so a header is never split across partial writes.
	b := make([]byte, 0, 6+len(manifest))
	b = append(b, Version, 'M')
	b = binary.BigEndian.AppendUint32(b, uint32(len(manifest)))
	b = append(b, manifest...)
	_, err := w.Write(b)
	return err
}

// ReadHeader reads and validates the frame header. The manifest is returned
// only when hasManifest is true.
func ReadHeader(r *bufio.Reader) (manifest []byte, hasManifest bool, err error) {
	v, err := r.ReadByte()
	if err != nil {
		return nil, false, fmt.Errorf("relay header: %w", err)
	}
	if v != Version {
		return nil, false, fmt.Errorf("relay header: unsupported version %#x", v)
	}
	kind, err := r.ReadByte()
	if err != nil {
		return nil, false, fmt.Errorf("relay header: %w", err)
	}
	switch kind {
	case 'N':
		return nil, false, nil
	case 'M':
		var n [4]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return nil, false, fmt.Errorf("relay header: manifest length: %w", err)
		}
		size := binary.BigEndian.Uint32(n[:])
		// Checked before allocating: the length is attacker-chosen.
		if size > MaxManifest {
			return nil, false, fmt.Errorf("relay header: manifest of %d bytes exceeds %d", size, MaxManifest)
		}
		manifest = make([]byte, size)
		if _, err := io.ReadFull(r, manifest); err != nil {
			return nil, false, fmt.Errorf("relay header: manifest body: %w", err)
		}
		return manifest, true, nil
	}
	return nil, false, fmt.Errorf("relay header: unknown manifest marker %#x", kind)
}

// Run relays one request. verify authenticates the daemon on the dialled
// socket before anything is sent. Cancelling ctx closes the daemon
// connection, which withdraws the request just as stdin EOF does.
func Run(ctx context.Context, stdin io.Reader, stdout io.Writer, socket string, verify func(*net.UnixConn) error) error {
	in := bufio.NewReader(stdin)
	manifest, has, err := ReadHeader(in)
	if err != nil {
		return err
	}
	var mf *os.File
	if has {
		var cleanup func()
		if mf, cleanup, err = manifestFile(manifest); err != nil {
			return err
		}
		defer cleanup()
	}
	line, err := readLine(in, rpc.MaxRequest)
	if err != nil {
		return fmt.Errorf("request line: %w", err)
	}

	nc, err := (&net.Dialer{Timeout: connectTimeout}).Dial("unix", socket)
	if err != nil {
		return err
	}
	c := nc.(*net.UnixConn)
	defer c.Close()
	if err := verify(c); err != nil {
		return fmt.Errorf("%s is not the opgate broker: %w", socket, err)
	}
	if mf != nil {
		err = peer.SendFD(c, mf)
	} else {
		err = peer.SendNoFD(c)
	}
	if err == nil {
		_, err = c.Write(line)
	}
	if err != nil {
		return fmt.Errorf("send: %w", err)
	}

	// Whatever happens on stdin from here on closes the socket; the verdict
	// is recorded first so the response read can tell why it was cut off.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var mu sync.Mutex
	var stop error
	go func() {
		<-ctx.Done()
		mu.Lock()
		if stop == nil {
			stop = ctx.Err()
		}
		mu.Unlock()
		c.Close()
	}()
	go func() {
		var b [1]byte
		n, rerr := in.Read(b[:])
		mu.Lock()
		if n > 0 {
			stop = ErrExtraInput
		} else if rerr != nil {
			stop = ErrCancelled
		}
		mu.Unlock()
		c.Close()
	}()

	resp, err := bufio.NewReader(io.LimitReader(c, MaxResponse)).ReadBytes('\n')
	mu.Lock()
	defer mu.Unlock()
	if err != nil {
		if stop != nil {
			return stop
		}
		return fmt.Errorf("no response from opgate: %w", err)
	}
	_, err = stdout.Write(resp)
	return err
}

// readLine reads one newline-terminated line of at most max bytes (newline
// included).
func readLine(r *bufio.Reader, max int) ([]byte, error) {
	var line []byte
	for len(line) < max {
		b, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		line = append(line, b)
		if b == '\n' {
			return line, nil
		}
	}
	return nil, fmt.Errorf("request exceeds %d bytes", max)
}

// manifestFile turns manifest bytes into a read-only descriptor for a
// regular file owned by this process's UID, which is what the daemon's
// manifest loader accepts. The file is unlinked before anything is sent, so
// nothing is left on disk.
func manifestFile(data []byte) (*os.File, func(), error) {
	dir, err := os.MkdirTemp("", "opgate-relay-")
	if err != nil {
		return nil, nil, fmt.Errorf("manifest temp dir: %w", err)
	}
	cleanup := func() { os.RemoveAll(dir) }
	path := filepath.Join(dir, "vault.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("manifest temp file: %w", err)
	}
	f, err := os.Open(path)
	if err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("manifest temp file: %w", err)
	}
	os.Remove(path)
	return f, func() { f.Close(); cleanup() }, nil
}
