package daemon

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/peer"
	"github.com/dszp/agent-gate/broker/internal/rpc"
)

func waitReq(wait time.Duration, ids ...string) rpc.Req {
	return rpc.Req{Op: "wait", Args: ids, Wait: wait}
}

// waitAsync starts a wait in the background and returns its eventual answer.
func (f *fixture) waitAsync(req rpc.Req) <-chan rpc.Resp {
	ch := make(chan rpc.Resp, 1)
	go func() { ch <- f.call(req) }()
	return ch
}

// waitingOn blocks until n wait connections are registered, so the test acts
// only after the wait has read the current state.
func (f *fixture) waitingOn(n int) {
	f.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		f.b.mu.Lock()
		got := f.b.nwatch
		f.b.mu.Unlock()
		if got >= n {
			time.Sleep(50 * time.Millisecond)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	f.t.Fatalf("no wait connection registered")
}

func TestWaitWakesOnUnlockApproval(t *testing.T) {
	f := newFixture(t)
	f.addUnlockItems()
	r := f.call(unlockReq("vault", "deploy"))
	got := f.waitAsync(waitReq(5*time.Second, r.RequestID))
	f.waitingOn(1)
	// A wait observes only: it must not hold the request the way a waiting
	// read does, or the request could never expire and a one-time grant
	// could go to it.
	f.b.mu.Lock()
	held := len(f.b.waiters[r.RequestID]) + len(f.b.waitOwners)
	f.b.mu.Unlock()
	if held != 0 {
		t.Fatalf("wait registered %d waiters on the request", held)
	}
	start := time.Now()
	f.approve(f.key(), map[string]any{"approve": []string{r.RequestID}}, nil)
	resp := <-got
	if !resp.OK || string(resp.Out) != r.RequestID+" approved\n" {
		t.Fatalf("wait = %+v", resp)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("wait answered %v after the approval, want at once", time.Since(start))
	}
}

func TestWaitReportsDenyAndUnlockWithoutTicking(t *testing.T) {
	f := newFixture(t)
	f.addUnlockItems()
	a := f.call(unlockReq("vault", "deploy")).RequestID
	f.call(unlockReq("arm", "daily work"))
	arm := f.unlockRows()
	var armID string
	for _, p := range arm {
		if p.Action == "unlock arm" {
			armID = p.ID
		}
	}
	got := f.waitAsync(waitReq(5*time.Second, a, armID))
	f.waitingOn(1)
	if w := f.page("/api/deny", map[string]any{"ids": []string{armID}}); w.Code != 200 {
		t.Fatalf("deny: %d", w.Code)
	}
	// One request decided and one still open: the wait keeps going.
	select {
	case resp := <-got:
		t.Fatalf("wait returned before every request was decided: %+v", resp)
	case <-time.After(200 * time.Millisecond):
	}
	// Unlocking the item without ticking its request still answers it.
	f.approve(f.key(), map[string]any{"items": map[string]string{"vault": "30m"}}, nil)
	resp := <-got
	want := a + " approved\n" + armID + " denied\n"
	if !resp.OK || string(resp.Out) != want {
		t.Fatalf("wait = %q, want %q", resp.Out, want)
	}
}

func TestWaitTimesOutWithPending(t *testing.T) {
	f := newFixture(t)
	f.addUnlockItems()
	r := f.call(unlockReq("vault", "deploy"))
	resp := f.call(waitReq(300*time.Millisecond, r.RequestID))
	if !resp.OK || string(resp.Out) != r.RequestID+" pending\n" {
		t.Fatalf("wait = %+v", resp)
	}
	if rows := f.unlockRows(); len(rows) != 1 {
		t.Fatalf("a timed-out wait changed the request: %+v", rows)
	}
}

func TestWaitWithoutTimeoutReportsAtOnce(t *testing.T) {
	f := newFixture(t)
	f.addUnlockItems()
	r := f.call(unlockReq("vault", "deploy"))
	unknown := strings.Repeat("A", 22)
	start := time.Now()
	resp := f.call(waitReq(0, r.RequestID, unknown))
	if !resp.OK || string(resp.Out) != r.RequestID+" pending\n"+unknown+" unknown\n" {
		t.Fatalf("wait = %+v", resp)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("wait with no timeout took %v", time.Since(start))
	}
}

func TestWaitReportsItemRemovedAsExpired(t *testing.T) {
	f := newFixture(t)
	f.addUnlockItems()
	r := f.call(unlockReq("vault", "deploy"))
	putFile(t, f.items, "", 0600)
	if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if resp := f.call(waitReq(0, r.RequestID)); string(resp.Out) != r.RequestID+" expired\n" {
		t.Fatalf("wait = %+v", resp)
	}
}

func TestWaitRefusesBadInput(t *testing.T) {
	f := newFixture(t)
	many := make([]string, watchIDsMax+1)
	for i := range many {
		many[i] = strings.Repeat("A", 22)
	}
	for name, req := range map[string]rpc.Req{
		"no ids":   waitReq(0),
		"too many": waitReq(0, many...),
		"bad id":   waitReq(0, "../../etc/passwd"),
		"newline":  waitReq(0, "AAAAAAAAAAAAAAAAAAAAA\n"),
	} {
		if resp := f.call(req); resp.OK || resp.Word != "unsupported" {
			t.Errorf("%s: %+v, want unsupported", name, resp)
		}
	}
}

func TestWaitConnectionsAreCapped(t *testing.T) {
	f := newFixture(t)
	f.b.mu.Lock()
	f.b.nwatch = watchersMax
	f.b.mu.Unlock()
	if resp := f.call(waitReq(0, strings.Repeat("A", 22))); resp.OK || resp.Word != "unavailable" {
		t.Fatalf("wait over the cap = %+v", resp)
	}
}

func TestOutcomesExpire(t *testing.T) {
	f := newFixture(t)
	f.b.mu.Lock()
	defer f.b.mu.Unlock()
	f.b.outcomes["old"] = outcome{result: outcomeApproved, at: time.Now().Add(-2 * outcomeTTL)}
	f.b.settle("new", outcomeDenied)
	if _, ok := f.b.outcomes["old"]; ok {
		t.Fatal("an outcome older than the TTL survived")
	}
	if got := f.b.requestState("new", nil); got != outcomeDenied {
		t.Fatalf("state = %q", got)
	}
}

// A project ref queued without waiting (the common case: the read printed
// "queued as request <id>" and exited) is answered when the owner approves it.
func TestWaitWakesOnRefApproval(t *testing.T) {
	f := newFixture(t)
	r := <-f.request(testRef, 0)
	if r.RequestID == "" {
		t.Fatalf("read did not queue: %+v", r)
	}
	got := f.waitAsync(waitReq(5*time.Second, r.RequestID))
	f.waitingOn(1)
	f.approveAndArm(r.RequestID)
	if resp := <-got; !resp.OK || string(resp.Out) != r.RequestID+" approved\n" {
		t.Fatalf("wait = %+v", resp)
	}
	// The wait reported the decision; the value still comes from a new read.
	wantValue(t, <-f.request(testRef, 0))
}

func TestWaitReportsRefDeny(t *testing.T) {
	f := newFixture(t)
	r := <-f.request(testRef, 0)
	if w := f.page("/api/deny", map[string]any{"ids": []string{r.RequestID}}); w.Code != 200 {
		t.Fatalf("deny: %d", w.Code)
	}
	if resp := f.call(waitReq(0, r.RequestID)); string(resp.Out) != r.RequestID+" denied\n" {
		t.Fatalf("wait = %+v", resp)
	}
}

// rpc.Serve leaves the cap to the handler, so the wait must apply wait_max
// itself; otherwise a wait could hold a connection for good.
func TestWaitCappedByWaitMax(t *testing.T) {
	f := newFixture(t)
	f.addUnlockItems()
	r := f.call(unlockReq("vault", "deploy"))
	f.b.mu.Lock()
	f.b.cfg.WaitMax = 300 * time.Millisecond
	f.b.mu.Unlock()
	for _, wait := range []time.Duration{rpc.WaitServerMax, time.Hour} {
		start := time.Now()
		resp := f.call(waitReq(wait, r.RequestID))
		if string(resp.Out) != r.RequestID+" pending\n" || time.Since(start) > 3*time.Second {
			t.Fatalf("wait %v = %+v after %v", wait, resp, time.Since(start))
		}
	}
}

// A reload or SSH key change answers waiting reads with locked but leaves the
// request pending; wait must keep reporting it pending.
func TestWaitIgnoresLockedOnALiveRequest(t *testing.T) {
	f := newFixture(t)
	f.addUnlockItems()
	r := f.call(unlockReq("vault", "deploy"))
	f.b.mu.Lock()
	f.b.answer(r.RequestID, "locked", false)
	f.b.mu.Unlock()
	if resp := f.call(waitReq(0, r.RequestID)); string(resp.Out) != r.RequestID+" pending\n" {
		t.Fatalf("wait = %+v", resp)
	}
}

// A one-time approval with no connection to deliver it to is unusable, so it
// must not read as approved.
func TestWaitOnceApprovalWithoutOwner(t *testing.T) {
	f := newFixture(t)
	id := strings.Repeat("Q", 22)
	f.b.mu.Lock()
	f.b.answer(id, "", true)
	f.b.mu.Unlock()
	if resp := f.call(waitReq(0, id)); string(resp.Out) != id+" expired\n" {
		t.Fatalf("wait = %+v", resp)
	}
}

func TestWaitDisconnectFreesTheSlot(t *testing.T) {
	f := newFixture(t)
	f.addUnlockItems()
	r := f.call(unlockReq("vault", "deploy"))
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: f.sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if err := peer.SendNoFD(c); err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(c).Encode(waitReq(time.Minute, r.RequestID)); err != nil {
		t.Fatal(err)
	}
	f.waitingOn(1)
	c.Close()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		f.b.mu.Lock()
		n := f.b.nwatch
		f.b.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("a closed wait connection kept its slot")
}
