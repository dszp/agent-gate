package client

import (
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/rpc"
)

const (
	idA = "AAAAAAAAAAAAAAAAAAAAAA"
	idB = "BBBBBBBBBBBBBBBBBBBBBB"
)

func TestWaitSendsIDsAndTimeout(t *testing.T) {
	h := &recordHandler{resp: rpc.Resp{OK: true, Out: []byte(idA + " approved\n")}}
	sock := serve(t, h)
	// No --timeout: wait as long as the server allows.
	r := do(t, sock, t.TempDir(), nil, "", "wait", idA)
	if q := h.last(); q.Op != "wait" || len(q.Args) != 1 || q.Args[0] != idA || q.Wait != 10*time.Minute {
		t.Fatalf("req = %+v", q)
	}
	if r.code != 0 || r.stdout != idA+" approved\n" {
		t.Fatalf("result = %+v", r)
	}
	do(t, sock, t.TempDir(), nil, "", "wait", "--timeout", "90s", idA, idB)
	if q := h.last(); q.Wait != 90*time.Second || len(q.Args) != 2 {
		t.Fatalf("req = %+v", q)
	}
	// An explicit 0 asks where things stand without waiting.
	do(t, sock, t.TempDir(), nil, "", "wait", "--timeout", "0", idA)
	if q := h.last(); q.Wait != 0 {
		t.Fatalf("req = %+v", q)
	}
}

func TestWaitExitStatusIsTheWorstState(t *testing.T) {
	for _, tc := range []struct {
		out  string
		code int
	}{
		{idA + " approved\n" + idB + " approved\n", 0},
		{idA + " approved\n" + idB + " pending\n", rpc.ExitCode("not_approved")},
		{idA + " pending\n" + idB + " unknown\n", rpc.ExitCode("not_found")},
		{idA + " expired\n" + idB + " pending\n", rpc.ExitCode("expired")},
		{idA + " locked\n" + idB + " approved\n", rpc.ExitCode("not_found")},
		{idA + " approved\n" + idB + " denied\n", rpc.ExitCode("denied")},
	} {
		h := &recordHandler{resp: rpc.Resp{OK: true, Out: []byte(tc.out)}}
		r := do(t, serve(t, h), t.TempDir(), nil, "", "wait", "--timeout", "0", idA, idB)
		if r.code != tc.code || r.stdout != tc.out {
			t.Errorf("%q: exit %d stdout %q, want exit %d", tc.out, r.code, r.stdout, tc.code)
		}
	}
}

func TestWaitUsage(t *testing.T) {
	h := &recordHandler{resp: rpc.Resp{OK: true}}
	sock := serve(t, h)
	for _, args := range [][]string{
		{"wait"},
		{"wait", "--wait", "5s", idA},
		{"wait", "--once", idA},
		{"wait", "--account", "x", idA},
	} {
		if r := do(t, sock, t.TempDir(), nil, "", args...); r.code != rpc.ExitCode("unsupported") {
			t.Errorf("%v: exit %d, want unsupported", args, r.code)
		}
	}
}

func TestWaitCleansServerText(t *testing.T) {
	h := &recordHandler{resp: rpc.Resp{OK: true, Out: []byte(idA + " approved\x1b[2J\n")}}
	r := do(t, serve(t, h), t.TempDir(), nil, "", "wait", "--timeout", "0", idA)
	if r.stdout != idA+" approved [2J\n" || r.code != rpc.ExitCode("not_found") {
		t.Fatalf("result = %+v, want the cleaned line and an unknown exit", r)
	}
	// Fewer lines than requests never reads as approval.
	h.resp = rpc.Resp{OK: true, Out: []byte(idA + " approved\n")}
	if r := do(t, serve(t, h), t.TempDir(), nil, "", "wait", "--timeout", "0", idA, idB); r.code != rpc.ExitCode("not_found") {
		t.Fatalf("short reply exit %d", r.code)
	}
}

func TestWaitIDStartingWithDash(t *testing.T) {
	id := "-" + idA[1:]
	h := &recordHandler{resp: rpc.Resp{OK: true, Out: []byte(id + " approved\n")}}
	sock := serve(t, h)
	for _, args := range [][]string{
		{"wait", id},
		{"wait", "--timeout", "5s", id},
		{"wait", "--", id},
	} {
		r := do(t, sock, t.TempDir(), nil, "", args...)
		if r.code != 0 || h.last().Args[0] != id {
			t.Errorf("%v: exit %d (%s), args %v", args, r.code, r.err, h.last().Args)
		}
	}
}

func TestWaitRejectsNegativeTimeout(t *testing.T) {
	h := &recordHandler{resp: rpc.Resp{OK: true}}
	if r := do(t, serve(t, h), t.TempDir(), nil, "", "wait", "--timeout", "-1ns", idA); r.code != rpc.ExitCode("unsupported") {
		t.Fatalf("exit %d, want unsupported", r.code)
	}
}

func TestWaitRequiresTheIDsAsked(t *testing.T) {
	// A reply about other requests, or in another order, never reads as approval.
	for _, out := range []string{
		idB + " approved\n",
		idB + " approved\n" + idA + " approved\n",
	} {
		h := &recordHandler{resp: rpc.Resp{OK: true, Out: []byte(out)}}
		args := []string{"wait", "--timeout", "0", idA}
		if strings.Count(out, "\n") == 2 {
			args = append(args, idB)
		}
		if r := do(t, serve(t, h), t.TempDir(), nil, "", args...); r.code != rpc.ExitCode("not_found") {
			t.Errorf("%q: exit %d, want not_found", out, r.code)
		}
	}
}
