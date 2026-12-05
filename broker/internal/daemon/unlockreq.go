package daemon

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// requestUnlock queues an agent's request that the owner unlock the daily
// arm or one window or budget item (a sensitive item or an SSH group). It
// needs b.mu.
//
// The request never waits and never grants anything by itself: the owner
// unlocks on the page, choosing the duration, and the agent retries. Open
// access cannot be requested: it serves writes to whole vault sets without a
// project, so it stays something the owner turns on unprompted. Item and
// group names reserve "arm", so it cannot collide with an item.
func (b *broker) requestUnlock(req rpc.Req, origin string, event *audit.Event) rpc.Resp {
	if len(req.Args) != 1 {
		return failure("unsupported", "request-unlock takes arm, or one item or SSH group name")
	}
	name := req.Args[0]
	switch name {
	case "open", "all":
		return failure("unsupported", "open access can't be requested; ask the owner in chat to turn it on")
	case "arm":
		event.Tier = name
	default:
		item, ok := b.items.Items[name]
		if !ok {
			return failure("not_found", "no item or SSH group by that name; opgate status lists them")
		}
		event.Item = name
		if item.Mode == "per-use" {
			return failure("unsupported", "a per-use item is approved one use at a time; run the command that needs it and it queues its own request")
		}
	}
	if strings.TrimSpace(req.Reason) == "" || utf8.RuneCountInString(req.Reason) > b.cfg.ReasonMax {
		return failure("no_reason", "set OPGATE_REASON to why the unlock is needed")
	}
	if (name == "arm" && b.grants.Armed()) || (name != "arm" && b.grants.ItemUnlocked(name)) {
		return rpc.Resp{OK: true, Out: []byte(fmt.Sprintf("%s is already unlocked\n", name))}
	}
	key := remoteDenyKey(origin, "unlock "+name)
	if until := b.store.DeniedUntil("", key); time.Now().Before(until) {
		return failure("denied", "the owner denied this unlock; ask again after "+until.Local().Format("15:04"))
	}
	row, err := b.store.AddPending(store.Pending{Kind: store.KindUnlock, Action: "unlock " + name, Reason: req.Reason, DenyKey: key, Sensitive: true, Origin: origin})
	if err != nil {
		if errors.Is(err, store.ErrPendingFull) {
			return failure("unavailable", "approval queue is full")
		}
		return internal()
	}
	b.scheduleDisplay(false)
	b.notify(row, false)
	e := *event
	e.Type, e.Result, e.Detail = "unlock-request", "ok", row.ID
	b.logLimited(e)
	link := b.requestLink(row.ID)
	out := fmt.Sprintf("Requested unlock of %s as request %s. Approve the request on the opgate page, then run the command again.\n", name, row.ID)
	if link != "" {
		out = fmt.Sprintf("Requested unlock of %s as request %s.\nApprove the request at:\n%s\nThen run the command again.\n", name, row.ID, link)
	}
	return rpc.Resp{OK: true, RequestID: row.ID, PageURL: link, Out: []byte(out)}
}

// clearUnlockRequests removes the unlock requests for the named items. With
// a passkey, an unlock just answered them and each removal is logged against
// it; without one, a reload made the items unrequestable. It needs b.mu.
func (b *broker) clearUnlockRequests(names []string, passkey string) {
	if len(names) == 0 {
		return
	}
	ids, err := b.store.ClearUnlockRequests(names)
	if err != nil {
		// The unlock stands; a leftover row is cleared by the next unlock,
		// a deny or the pending expiry.
		b.log(audit.Event{Type: "unlock-request-clear", Result: "failed", Detail: err.Error()})
		return
	}
	result, outcome := "ok", outcomeApproved
	if passkey == "" {
		result, outcome = "expired", outcomeExpired
	}
	for _, id := range ids {
		b.settle(id, outcome)
		b.log(audit.Event{Type: "unlock-request-answered", Result: result, Passkey: passkey, Detail: id})
	}
}
