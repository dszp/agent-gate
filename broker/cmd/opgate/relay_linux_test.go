//go:build linux

package main

import (
	"context"
	"io"
	"net"
	"testing"

	"github.com/dszp/agent-gate/broker/internal/relay"
)

func TestRelayTakesNoArguments(t *testing.T) {
	if got := run([]string{"relay", "x"}); got != 64 {
		t.Fatalf("run(relay x) = %d, want 64", got)
	}
}

// What the remote user typed, and any socket override in the forced
// command's environment, must not change what the relay connects to.
func TestRelayIgnoresOriginalCommandAndSocketEnv(t *testing.T) {
	t.Setenv("SSH_ORIGINAL_COMMAND", "rm -rf /")
	t.Setenv("OPGATE_SOCKET", "/nonexistent/other.sock")
	var gotSocket string
	old := relayRun
	relayRun = func(_ context.Context, _ io.Reader, _ io.Writer, socket string, _ func(*net.UnixConn) error) error {
		gotSocket = socket
		return nil
	}
	t.Cleanup(func() { relayRun = old })
	if got := run([]string{"relay"}); got != 0 {
		t.Fatalf("run(relay) = %d", got)
	}
	if gotSocket != relay.DefaultSocket {
		t.Fatalf("relay socket = %q, want %q", gotSocket, relay.DefaultSocket)
	}
}
