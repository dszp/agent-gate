package daemon

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"os"
	"time"

	"tailscale.com/tsnet"
)

// TSNet listens for HTTPS directly on the broker's tailnet node.
type TSNet struct {
	Hostname, StateDir string
	server             *tsnet.Server
}

func (t *TSNet) Listen() (net.Listener, error) {
	if err := os.MkdirAll(t.StateDir, 0o700); err != nil {
		return nil, err
	}
	t.server = &tsnet.Server{Hostname: t.Hostname, Dir: t.StateDir}
	// Start the tailnet-only transport without waiting for device login.
	// Obtain or renew the HTTPS certificate when a peer handshakes.
	l, err := t.server.Listen("tcp", ":443")
	if err != nil {
		return nil, err
	}
	lc, err := t.server.LocalClient()
	if err != nil {
		l.Close()
		return nil, err
	}
	return tls.NewListener(l, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: lc.GetCertificate}), nil
}

func (t *TSNet) close() {
	if t.server != nil {
		t.server.Close()
	}
}

func (t *TSNet) whoIs(addr string) (string, error) {
	lc, err := t.server.LocalClient()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	res, err := lc.WhoIs(ctx, addr)
	if err != nil {
		return "", err
	}
	if res.Node == nil || res.Node.StableID == "" {
		return "", errors.New("unknown tailnet node")
	}
	return string(res.Node.StableID), nil
}

func verifiedWhoIs(resolve func(string) (string, error)) func(string) (string, error) {
	return func(addr string) (string, error) {
		ap, err := netip.ParseAddrPort(addr)
		if err != nil || ap.Addr().Unmap().IsLoopback() || ap.Addr().IsUnspecified() || resolve == nil {
			return "", errors.New("unidentified approval device")
		}
		return resolve(addr)
	}
}
