package audit

import (
	"os"
	"testing"
	"time"
)

var base = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

// writeDecisions writes n decision events one minute apart, starting at base,
// into a log small enough to rotate several times.
func writeDecisions(t *testing.T, n int) *Log {
	t.Helper()
	l, err := Open(t.TempDir(), 2048, 20)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	for i := 0; i < n; i++ {
		if err := l.Write(Event{Time: base.Add(time.Duration(i) * time.Minute), Type: "approve", Result: "ok", Detail: "event"}); err != nil {
			t.Fatal(err)
		}
		// Refusals never reach the decisions file.
		if err := l.Write(Event{Time: base.Add(time.Duration(i) * time.Minute), Type: "approve", Result: "refused"}); err != nil {
			t.Fatal(err)
		}
	}
	return l
}

func minutes(evs []Event) []int {
	out := make([]int, len(evs))
	for i, e := range evs {
		out[i] = int(e.Time.Sub(base) / time.Minute)
	}
	return out
}

func TestDecisionsSinceSpansRotation(t *testing.T) {
	l := writeDecisions(t, 60)
	got, err := l.DecisionsSince(base.Add(20 * time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	m := minutes(got)
	if len(m) != 40 || m[0] != 20 || m[39] != 59 {
		t.Fatalf("got minutes %v", m)
	}
}

func TestDecisionsBeforePagesBackAcrossRotation(t *testing.T) {
	l := writeDecisions(t, 60)
	before := base.Add(time.Hour)
	var all []int
	for page := 0; ; page++ {
		evs, more, err := l.DecisionsBefore(before, 25)
		if err != nil {
			t.Fatal(err)
		}
		if len(evs) > 25 {
			t.Fatalf("page %d has %d events", page, len(evs))
		}
		all = append(minutes(evs), all...)
		if !more {
			break
		}
		before = evs[0].Time
		if page > 5 {
			t.Fatal("paging does not end")
		}
	}
	if len(all) != 60 {
		t.Fatalf("paged %d events: %v", len(all), all)
	}
	for i, m := range all {
		if m != i {
			t.Fatalf("event %d is minute %d: %v", i, m, all)
		}
	}
}

func TestDecisionsBeforeKeepsEqualTimesTogether(t *testing.T) {
	l, err := Open(t.TempDir(), 1<<20, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, m := range []int{0, 1, 1, 1, 2} {
		if err := l.Write(Event{Time: base.Add(time.Duration(m) * time.Minute), Type: "deny", Result: "denied"}); err != nil {
			t.Fatal(err)
		}
	}
	evs, more, err := l.DecisionsBefore(base.Add(time.Hour), 2)
	if err != nil {
		t.Fatal(err)
	}
	if m := minutes(evs); len(m) != 4 || m[0] != 1 || m[3] != 2 || !more {
		t.Fatalf("page %v more=%v", m, more)
	}
	evs, more, err = l.DecisionsBefore(evs[0].Time, 2)
	if err != nil {
		t.Fatal(err)
	}
	if m := minutes(evs); len(m) != 1 || m[0] != 0 || more {
		t.Fatalf("last page %v more=%v", m, more)
	}
}

// Files wholly older than the window are never read: an unreadable older
// file proves it. The same holds for history pages and files newer than
// the cursor.
func TestDecisionWindowsReadOnlyNeededFiles(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir, 300, 12)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for i := 0; i < 24; i++ {
		if err := l.Write(Event{Time: base.Add(time.Duration(i) * time.Minute), Type: "approve", Result: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	var last int
	for i := 1; ; i++ {
		if _, err := os.Stat(l.decisions.path(i)); err != nil {
			break
		}
		last = i
	}
	if last < 3 {
		t.Fatalf("only %d rotated files", last)
	}
	active, err := readFile(l.decisions.path(0))
	if err != nil || len(active) == 0 {
		t.Fatal(err)
	}
	if err := os.Chmod(l.decisions.path(2), 0); err != nil {
		t.Fatal(err)
	}
	if os.Getuid() == 0 {
		t.Skip("root reads unreadable files")
	}
	got, err := l.DecisionsSince(active[len(active)-1].Time)
	if err != nil || len(got) != 1 {
		t.Fatalf("window inside the active file: %d events, %v", len(got), err)
	}
	// A history page that file 1 completes does not read file 2.
	evs1, err := readFile(l.decisions.path(1))
	if err != nil || len(evs1) < 2 {
		t.Fatal(err)
	}
	if _, _, err := l.DecisionsBefore(evs1[1].Time.Add(time.Nanosecond), 1); err != nil {
		t.Fatalf("history page inside file 1: %v", err)
	}
}
