package ghmint

import (
	"testing"

	"github.com/dszp/agent-gate/broker/internal/store"
)

// ValueCount is how many token values the manager holds in memory,
// servable or waiting to be revoked.
func ValueCount(m *Manager) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.values) + len(m.revoking)
}

// Servable reports whether record id's value may be served.
func Servable(m *Manager, id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.values[id]
	return ok
}

// Stopped reports whether Shutdown has started.
func Stopped(m *Manager) bool { return m.isStopped() }

// FailWrites makes every GitHub state write fail with err until the
// returned func runs (or the test ends).
func FailWrites(t *testing.T, err error) (restore func()) {
	prev := updateGH
	updateGH = func(*store.Store, func(*store.GHState) error) error { return err }
	restore = func() { updateGH = prev }
	t.Cleanup(restore)
	return restore
}

// AfterChangeSnapshot runs f inside lock, after it chose the changes and
// before it ends them in memory.
func AfterChangeSnapshot(t *testing.T, f func()) {
	prev := afterChangeSnapshot
	afterChangeSnapshot = f
	t.Cleanup(func() { afterChangeSnapshot = prev })
}

// AfterValueStored runs f inside mint, once the token's value is in memory
// and before its record is written.
func AfterValueStored(t *testing.T, f func()) {
	prev := afterValueStored
	afterValueStored = f
	t.Cleanup(func() { afterValueStored = prev })
}
