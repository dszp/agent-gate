package daemon

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/rpc"
)

// The wait op lets an agent learn what the owner decided about requests it
// already queued, without holding the request open itself. It observes only:
// it never registers a waiter, so it cannot keep a request from expiring,
// cannot claim a one-time grant, and cannot change what a later read or
// unlock is allowed to do. An agent runs it in the background and acts on the
// result by running its real command again.

const (
	outcomeApproved = "approved"
	outcomeDenied   = "denied"
	outcomeExpired  = "expired"
	outcomePending  = "pending"
	outcomeUnknown  = "unknown"

	// outcomeTTL is how long a decision stays answerable after it is made.
	// A wait started later than this reports unknown.
	outcomeTTL = time.Hour
	// watchIDsMax bounds one wait request.
	watchIDsMax = 32
	// watchersMax bounds concurrent wait connections. Each holds no grant and
	// little memory, but each holds a connection slot.
	watchersMax = 8
)

type outcome struct {
	result string
	at     time.Time
}

// requestID matches the IDs store.newID issues: 16 random bytes, unpadded
// base64url.
var requestID = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)

// settle records the owner's decision on a request and wakes every wait
// connection. It needs b.mu. A later decision on the same ID replaces the
// earlier one.
func (b *broker) settle(id, result string) {
	if b.admin[id] != nil {
		return // opgate-admin requests are not agent requests
	}
	now := time.Now()
	for k, o := range b.outcomes {
		if now.Sub(o.at) > outcomeTTL {
			delete(b.outcomes, k)
		}
	}
	b.outcomes[id] = outcome{result: result, at: now}
	close(b.settled)
	b.settled = make(chan struct{})
}

// requestState reports where one request stands. It needs b.mu.
//
// A row still in the store is pending whatever was recorded for its ID: every
// real decision removes the row before it records the outcome, and a merged
// re-request keeps the ID, so the row is the fresher fact.
func (b *broker) requestState(id string, pending map[string]bool) string {
	if pending[id] {
		return outcomePending
	}
	if o, ok := b.outcomes[id]; ok && time.Since(o.at) <= outcomeTTL {
		return o.result
	}
	return outcomeUnknown
}

func (b *broker) watchOp(ctx context.Context, caller audit.Caller, req rpc.Req) rpc.Resp {
	if len(req.Args) == 0 || len(req.Args) > watchIDsMax {
		return failure("unsupported", "wait takes 1 to 32 request IDs")
	}
	for _, id := range req.Args {
		if !requestID.MatchString(id) {
			return failure("unsupported", "not a request ID: "+clean(id))
		}
	}
	b.mu.Lock()
	if b.nwatch >= watchersMax {
		b.mu.Unlock()
		return failure("unavailable", "too many waits in progress; try again shortly")
	}
	b.nwatch++
	// rpc.Serve leaves the cap to the handler; wait_max applies here as it
	// does to every other held-open request.
	wait := max(0, min(req.Wait, b.cfg.WaitMax))
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		b.nwatch--
		b.mu.Unlock()
	}()

	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		b.mu.Lock()
		pending := map[string]bool{}
		for _, p := range b.store.Pending() {
			// Admin requests (opgate-admin) are not agent requests; a wait
			// on one reports unknown.
			if b.admin[p.ID] == nil {
				pending[p.ID] = true
			}
		}
		states := make([]string, len(req.Args))
		open := false
		for i, id := range req.Args {
			states[i] = b.requestState(id, pending)
			if states[i] == outcomePending {
				open = true
			}
		}
		woken := b.settled
		b.mu.Unlock()

		if !open {
			return b.watchResult(caller, req.Args, states)
		}
		select {
		case <-woken:
		case <-timer.C:
			return b.watchResult(caller, req.Args, states)
		case <-ctx.Done():
			return failure("unavailable", "connection closed")
		}
	}
}

// watchResult prints one "<id> <state>" line per request, in the order asked.
// The exit status is the client's to choose from the states.
func (b *broker) watchResult(caller audit.Caller, ids, states []string) rpc.Resp {
	var out strings.Builder
	for i, id := range ids {
		out.WriteString(id + " " + states[i] + "\n")
	}
	b.mu.Lock()
	b.logLimited(audit.Event{Type: "wait", Result: "ok", Caller: &caller, Detail: strings.Join(states, ",")})
	b.mu.Unlock()
	return rpc.Resp{OK: true, Out: []byte(out.String())}
}

// clean keeps a caller-supplied value printable in a refusal.
func clean(s string) string {
	if len(s) > 40 {
		s = s[:40]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}
