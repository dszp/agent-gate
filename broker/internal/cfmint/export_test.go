package cfmint

import "context"

// HoldPass takes the pass lock, as a running pass would, and returns its
// release.
func HoldPass(m *Manager) func() {
	m.pass.Lock()
	return m.pass.Unlock
}

// PassHeld runs one pass's work for a caller that holds the pass lock.
func PassHeld(m *Manager, ctx context.Context) { m.reconcile(ctx, false, false) }
