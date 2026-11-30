package daemon

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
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
	stopCert           context.CancelFunc
}

func (t *TSNet) Listen() (net.Listener, error) {
	if err := os.MkdirAll(t.StateDir, 0o700); err != nil {
		return nil, err
	}
	t.server = &tsnet.Server{Hostname: t.Hostname, Dir: t.StateDir}
	// Start the tailnet-only transport without waiting for device login.
	// GetCertificate obtains or renews the HTTPS certificate on a handshake;
	// the prefetch below fetches it early so the first page load does not
	// wait for issuance.
	l, err := t.server.Listen("tcp", ":443")
	if err != nil {
		return nil, err
	}
	lc, err := t.server.LocalClient()
	if err != nil {
		l.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.stopCert = cancel
	startCertPrefetch(ctx, func(ctx context.Context) error {
		st, err := t.server.Up(ctx)
		if err != nil {
			return err
		}
		if len(st.CertDomains) == 0 {
			return errors.New("tailnet has no certificate domain; enable HTTPS certificates")
		}
		_, _, err = lc.CertPair(ctx, st.CertDomains[0])
		return err
	}, log.Printf)
	return tls.NewListener(l, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: lc.GetCertificate}), nil
}

// certRetry is the wait before each further certificate attempt; the last
// entry repeats. A variable for tests.
var certRetry = []time.Duration{10 * time.Second, 30 * time.Second, time.Minute, 5 * time.Minute, 15 * time.Minute}

// startCertPrefetch fetches the node's TLS certificate in the background, so
// the first page load does not wait for issuance, and returns at once. It
// retries until a fetch succeeds or ctx ends, and logs only the first
// failure. The returned channel closes when it stops.
func startCertPrefetch(ctx context.Context, fetch func(context.Context) error, logf func(string, ...any)) <-chan struct{} {
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for attempt := 0; ; attempt++ {
			try, cancel := context.WithTimeout(ctx, 2*time.Minute)
			err := fetch(try)
			cancel()
			if err == nil || ctx.Err() != nil {
				return
			}
			if attempt == 0 {
				logf("opgate: TLS certificate prefetch failed, retrying in the background: %v", err)
			}
			t := time.NewTimer(certRetry[min(attempt, len(certRetry)-1)])
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		}
	}()
	return stopped
}

func (t *TSNet) close() {
	if t.stopCert != nil {
		t.stopCert()
	}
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
