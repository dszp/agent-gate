package daemon

import (
	"context"
	"strings"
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

// waitSlotsFull reports whether origin ("" for this host) holds all of its
// waiter slots. Each origin has its own min(3, max_waiters), so one machine's
// waits cannot starve another's. Needs b.mu.
func (b *broker) waitSlotsFull(origin string) bool {
	return b.nwait[origin] >= min(3, b.cfg.MaxWaiters)
}

// takeWaitSlot needs b.mu.
func (b *broker) takeWaitSlot(origin string) {
	if b.nwait == nil {
		b.nwait = map[string]int{}
	}
	b.nwait[origin]++
}

func (b *broker) releaseWaitSlot(origin string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.nwait[origin]--; b.nwait[origin] <= 0 {
		delete(b.nwait, origin)
	}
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
	b.dropUnheldSignature(id)
	b.discardOnce(w.key)
	b.lockIdle()
}

// dropUnheldSignature removes a one-time signature row once no connection
// waits on it. A signature is delivered only to the connection that asked,
// so such a row could never be used; kept, it would sit in the store and,
// one row per git tag, fill the shared queue. The request reads as expired
// to opgate wait. Needs b.mu.
func (b *broker) dropUnheldSignature(id string) {
	if len(b.waiters[id]) != 0 {
		return
	}
	for _, row := range b.store.Pending() {
		if row.ID != id || !isSignAction(row.Action) {
			continue
		}
		if err := b.store.RemovePending(id); err == nil {
			b.settle(id, outcomeExpired)
		}
		return
	}
}

// isSignAction reports whether action is a one-time signature of any kind.
func isSignAction(action string) bool {
	for prefix := range signActions {
		if strings.HasPrefix(action, prefix) {
			return true
		}
	}
	return false
}

// dropSignatureRows removes every persisted one-time signature row at
// startup: no connection that asked for one survives a restart.
func (b *broker) dropSignatureRows() error {
	for _, row := range b.store.Pending() {
		if isSignAction(row.Action) {
			if err := b.store.RemovePending(row.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

func (b *broker) discardOnce(key string) {
	grant, ok := b.onceKeys[key]
	if !ok {
		return
	}
	delete(b.onceKeys, key)
	if !grants.Live(grant.expiry, time.Now()) {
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
	return w != nil && grants.Live(b.onceKeys[w.key].expiry, time.Now())
}

// clearOnceFor discards the one-time grants for one configured item: its
// SSH or git signatures, or refs in its 1Password item. Other grants stay.
func (b *broker) clearOnceFor(name string) int {
	item := b.items.Items[name]
	n := 0
	for key, grant := range b.onceKeys {
		t := grant.target
		if signsFor(t.Item, name) || (item.Ref != "" && t.Ref != "" && sameItem(item.Ref, t.Ref)) {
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

// signActions maps the action prefix of a one-time signature to the item kind
// that signs it.
var signActions = map[string]string{"ssh-sign ": "ssh-group", "git-sign ": "git-sign"}

// signsFor reports whether action is a one-time signature with item name.
func signsFor(action, name string) bool {
	for prefix := range signActions {
		if action == prefix+name {
			return true
		}
	}
	return false
}

// signItemGone reports whether action is a one-time signature whose item no
// longer exists as the kind that signs it. Needs b.mu.
func (b *broker) signItemGone(action string) bool {
	for prefix, kind := range signActions {
		if name, ok := strings.CutPrefix(action, prefix); ok {
			return b.items.Items[name].Kind != kind
		}
	}
	return false
}
