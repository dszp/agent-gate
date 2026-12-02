package daemon

import (
	"context"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/grants"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/store"
)

type onceGrant struct {
	expiry time.Time
	target audit.Event
}

type waiter struct {
	key    string
	answer chan string
	target audit.Event
	once   bool // published by closing answer
}

// Register under b.mu in the same critical section as inserting the row.
// Standing approvals may wake every waiter. One-time approvals belong to
// the connection that first held the action open.
func (b *broker) addWaiter(row store.Pending) *waiter {
	w := &waiter{key: randomID(16), answer: make(chan string, 1),
		target: audit.Event{Project: row.Project, Ref: row.Ref, Account: row.Account, Detail: row.ID}}
	if row.Ref == "" {
		w.target.Item = row.Action
	}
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
	b.discardOnce(w.key)
	b.lockIdle()
}

func (b *broker) discardOnce(key string) {
	grant, ok := b.onceKeys[key]
	if !ok {
		return
	}
	delete(b.onceKeys, key)
	if !time.Now().Before(grant.expiry) {
		e := grant.target
		e.Type, e.Tier, e.Result = "grant-expire", "once", "expired"
		b.log(e)
	}
}

func (b *broker) answer(id, word string, once bool) {
	owner := b.waitOwners[id]
	switch {
	case once && owner == nil:
		// A one-time approval goes only to the connection that asked. With
		// that connection gone nobody can use it, so it must not read as
		// approved.
		b.settle(id, outcomeExpired)
	case once || word == "":
		b.settle(id, outcomeApproved)
	case word == "denied":
		b.settle(id, outcomeDenied)
	}
	// "locked" (an item changed on reload or SSH key import) and
	// "not_approved" (the waiting connection went away) leave the request
	// pending, so there is no outcome to record.
	ws := b.waiters[id]
	delete(b.waiters, id)
	delete(b.waitOwners, id)
	b.store.AdjustWaiting(id, -len(ws))
	for _, w := range ws {
		result := word
		if once {
			result = "not_approved"
			if w == owner {
				b.onceKeys[w.key] = onceGrant{expiry: time.Now().Add(grants.OnceTTL), target: w.target}
				w.once = true
				result = ""
			}
		}
		w.answer <- result
		close(w.answer)
	}
}

func (b *broker) onceAvailable(w *waiter) bool {
	return w != nil && time.Now().Before(b.onceKeys[w.key].expiry)
}

// clearOnceFor discards the one-time grants for one configured item: its
// SSH signatures, or refs in its 1Password item. Other grants stay.
func (b *broker) clearOnceFor(name string) int {
	item := b.items.Items[name]
	n := 0
	for key, grant := range b.onceKeys {
		t := grant.target
		if t.Item == "ssh-sign "+name || (item.Ref != "" && t.Ref != "" && sameItem(item.Ref, t.Ref)) {
			b.discardOnce(key)
			n++
		}
	}
	return n
}

// clearOnce discards every one-time grant and reports how many there were.
func (b *broker) clearOnce() int {
	n := len(b.onceKeys)
	for key := range b.onceKeys {
		b.discardOnce(key)
	}
	return n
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
