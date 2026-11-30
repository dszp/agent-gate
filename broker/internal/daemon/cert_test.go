package daemon

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// Startup never waits for the certificate; a failing fetch is retried and
// logged once; a success ends the retries.
func TestCertPrefetchDoesNotBlockAndRetries(t *testing.T) {
	old := certRetry
	certRetry = []time.Duration{time.Millisecond}
	t.Cleanup(func() { certRetry = old })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	release := make(chan struct{})
	var calls, logs atomic.Int32
	done := make(chan struct{})
	fetch := func(context.Context) error {
		n := calls.Add(1)
		if n == 1 {
			<-release // a slow first attempt
		}
		if n < 4 {
			return errors.New("not ready")
		}
		close(done)
		return nil
	}
	start := time.Now()
	startCertPrefetch(ctx, fetch, func(string, ...any) { logs.Add(1) })
	if time.Since(start) > 100*time.Millisecond {
		t.Fatal("startCertPrefetch blocked")
	}
	close(release)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("fetch not retried to success: %d calls", calls.Load())
	}
	time.Sleep(20 * time.Millisecond)
	if calls.Load() != 4 || logs.Load() != 1 {
		t.Fatalf("calls %d, logs %d", calls.Load(), logs.Load())
	}
}

func TestCertPrefetchStopsOnShutdown(t *testing.T) {
	old := certRetry
	certRetry = []time.Duration{time.Hour}
	t.Cleanup(func() { certRetry = old })
	ctx, cancel := context.WithCancel(context.Background())
	var calls atomic.Int32
	stopped := startCertPrefetch(ctx, func(context.Context) error { calls.Add(1); return errors.New("down") }, func(string, ...any) {})
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("prefetch kept running after shutdown")
	}
	if calls.Load() != 1 {
		t.Fatalf("%d calls", calls.Load())
	}
}
