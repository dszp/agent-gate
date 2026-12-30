package ghmint

// ValueCount is how many token values the manager holds in memory.
func ValueCount(m *Manager) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.values)
}
