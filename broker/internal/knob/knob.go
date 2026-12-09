// Package knob holds package-level settings that tests override while
// goroutines from an earlier server may still read them. The rpc admission
// stat and the ssh-agent connection goroutines outlive the call that started
// them by design, so a plain variable restored at the end of a test is a data
// race; a Knob is safe to read and override concurrently.
package knob

import "sync/atomic"

// Knob is a value read on every use and replaced only by tests.
type Knob[T any] struct{ p atomic.Pointer[T] }

// New returns a Knob holding v.
func New[T any](v T) *Knob[T] {
	k := &Knob[T]{}
	k.p.Store(&v)
	return k
}

// Get returns the current value.
func (k *Knob[T]) Get() T { return *k.p.Load() }

// Override sets v and returns a func that restores the previous value:
// defer k.Override(v)().
func (k *Knob[T]) Override(v T) (restore func()) {
	old := k.p.Swap(&v)
	return func() { k.p.Store(old) }
}
