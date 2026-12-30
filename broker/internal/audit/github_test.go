package audit

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestGHEventWire(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir, 1<<20, 2)
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Date(2026, 12, 29, 21, 30, 0, 0, time.FixedZone("x", 3600)) // 20:30:00Z
	if err := l.Write(Event{Type: "gh-mint", Project: "/work/p", Result: "ok",
		GH: &GH{TokenID: "ght_1", Minter: "personal", Scope: "contents: write; repository example-repo", Change: "req1", Mode: "change", Expires: exp}}); err != nil {
		t.Fatal(err)
	}
	if err := l.Write(Event{Type: "gh-serve", Project: "/work/p"}); err != nil {
		t.Fatal(err)
	}
	lines := readLines(t, filepath.Join(dir, "audit.jsonl"))
	var m map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &m); err != nil {
		t.Fatal(err)
	}
	gh, ok := m["gh"].(map[string]any)
	if !ok {
		t.Fatalf("no gh object in %s", lines[0])
	}
	want := map[string]any{"token_id": "ght_1", "minter": "personal", "scope": "contents: write; repository example-repo",
		"change": "req1", "mode": "change", "expires": "2026-12-29T20:30:00Z"}
	if !reflect.DeepEqual(gh, want) {
		t.Fatalf("gh = %v, want %v", gh, want)
	}
	var back Event
	if err := json.Unmarshal([]byte(lines[0]), &back); err != nil {
		t.Fatal(err)
	}
	if back.GH == nil || back.GH.TokenID != "ght_1" || !back.GH.Expires.Equal(exp) {
		t.Fatalf("round trip lost gh: %+v", back.GH)
	}
	if strings.Contains(lines[1], `"gh"`) {
		t.Fatalf("event without GH has a gh key: %s", lines[1])
	}
	b, _ := json.Marshal(Event{Type: "gh-revoke", GH: &GH{TokenID: "t"}})
	if strings.Contains(string(b), "expires") {
		t.Fatalf("zero expiry written: %s", b)
	}
}

func TestGHDecisionTypes(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir, 1<<20, 2)
	if err != nil {
		t.Fatal(err)
	}
	types := []string{"gh-mint", "gh-revoke", "gh-scope-approve", "gh-scope-revoke", "gh-minter-verify"}
	for _, ty := range types {
		if !IsDecision(Event{Type: ty, Result: "ok"}) || IsServe(Event{Type: ty, Result: "ok"}) {
			t.Errorf("%s with result ok is not a decision only", ty)
		}
		if IsDecision(Event{Type: ty, Result: "refused"}) {
			t.Errorf("%s with result refused is a decision", ty)
		}
		if err := l.Write(Event{Type: ty, Result: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	// gh-refused is logged as refused: never a decision, never a serve.
	if decisionTypes["gh-refused"] || IsDecision(Event{Type: "gh-refused", Result: "refused"}) || IsServe(Event{Type: "gh-refused", Result: "refused"}) {
		t.Error("gh-refused reaches decisions or serves")
	}
	if err := l.Write(Event{Type: "gh-refused", Result: "refused", Word: "scope_denied"}); err != nil {
		t.Fatal(err)
	}
	if IsDecision(Event{Type: "gh-serve", Result: "ok"}) || !IsServe(Event{Type: "gh-serve", Result: "ok"}) {
		t.Error("gh-serve is not a serve event")
	}
	if err := l.Write(Event{Type: "gh-serve", Result: "ok"}); err != nil {
		t.Fatal(err)
	}
	if got := readLines(t, filepath.Join(dir, "serves.jsonl")); len(got) != 1 {
		t.Fatalf("serves.jsonl has %d lines, want 1: %v", len(got), got)
	}
	if got := readLines(t, filepath.Join(dir, "decisions.jsonl")); len(got) != len(types) {
		t.Fatalf("decisions.jsonl has %d lines, want %d: %v", len(got), len(types), got)
	}
}

// A failed daily or per-change GitHub mint is one an agent can repeat at
// will, so it goes with the serves, as for Cloudflare.
func TestFailedAgentGHMintsAreServes(t *testing.T) {
	cases := []struct {
		e               Event
		decision, serve bool
	}{
		{Event{Type: "gh-mint", Result: "failed", GH: &GH{Mode: "daily"}}, false, true},
		{Event{Type: "gh-mint", Result: "failed", GH: &GH{Mode: "change"}}, false, true},
		{Event{Type: "gh-mint", Result: "ok", GH: &GH{Mode: "daily"}}, true, false},
		{Event{Type: "gh-mint", Result: "failed"}, true, false},
	}
	for _, c := range cases {
		if IsDecision(c.e) != c.decision || IsServe(c.e) != c.serve {
			t.Errorf("%s %s mode %v: decision %v serve %v, want %v %v", c.e.Type, c.e.Result, c.e.GH,
				IsDecision(c.e), IsServe(c.e), c.decision, c.serve)
		}
	}
}
