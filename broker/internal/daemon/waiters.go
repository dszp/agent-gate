package daemon

import (
	"context"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/grants"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/store"
)

type waiter struct {
	key    string
	answer chan string
	once   bool // published by closing answer
}

// Register under b.mu in the same critical section as inserting the row.
// Standing approvals may wake every waiter. One-time approvals belong to
// the connection that first held the action open.
func (b *broker) addWaiter(row store.Pending) *waiter {
	w := &waiter{key: randomID(16), answer: make(chan string, 1)}
	b.waiters[row.ID] = append(b.waiters[row.ID], w)
	if row.Kind == store.KindAction && b.waitOwners[row.ID] == nil {
		b.waitOwners[row.ID] = w
	}
	return w
}

func (b *broker) releaseWaitSlot() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.nwait--
}

func (b *broker) releaseWaiter(id string, w *waiter) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.waitOwners[id] == w {
		// A later connection must never inherit the original decision.
		b.answer(id, "not_approved", false)
	}
	ws := b.waiters[id]
	for i, x := range ws {
		if x != w {
			continue
		}
		ws = append(ws[:i], ws[i+1:]...)
		if len(ws) == 0 {
			delete(b.waiters, id)
		} else {
			b.waiters[id] = ws
		}
		b.store.AdjustWaiting(id, -1)
		break
	}
	b.discardOnce(w)
	b.lockIdle()
}

func (b *broker) discardOnce(w *waiter) {
	delete(b.onceKeys, w.key)
	b.grants.UseOnce(w.key)
}

func (b *broker) answer(id, word string, once bool) {
	ws := b.waiters[id]
	delete(b.waiters, id)
	owner := b.waitOwners[id]
	delete(b.waitOwners, id)
	b.store.AdjustWaiting(id, -len(ws))
	for _, w := range ws {
		result := word
		if once {
			result = "not_approved"
			if w == owner {
				b.grants.GrantOnce(w.key)
				b.onceKeys[w.key] = time.Now().Add(grants.OnceTTL)
				w.once = true
				result = ""
			}
		}
		w.answer <- result
		close(w.answer)
	}
}

func (b *broker) onceAvailable(w *waiter) bool {
	return w != nil && time.Now().Before(b.onceKeys[w.key])
}

func (b *broker) clearOnce() {
	for key := range b.onceKeys {
		b.grants.UseOnce(key)
	}
	clear(b.onceKeys)
}

func (b *broker) waitFor(ctx context.Context, timeout time.Duration, row store.Pending, w *waiter) (res rpc.Resp) {
	b.mu.Lock()
	e := audit.Event{Type: "wait-start", Result: "pending", Project: row.Project, Ref: row.Ref, Account: row.Account, Detail: row.ID}
	b.log(e)
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		e.Type, e.Result, e.Word = "wait-end", "ok", res.Word
		if res.Word != "" {
			e.Result = "refused"
		}
		b.log(e)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case word := <-w.answer:
		if ctx.Err() != nil {
			return failure("unavailable", "connection closed")
		}
		return failure(word, "approval decision")
	case <-timer.C:
		return failure("not_approved", "approval wait expired")
	case <-ctx.Done():
		return failure("unavailable", "connection closed")
	}
}
