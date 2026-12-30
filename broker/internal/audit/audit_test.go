package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func readLines(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return lines
}

func TestWriteAppendsJSONLine(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir, 1<<20, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Write(Event{Type: "grant", Item: "a"}); err != nil {
		t.Fatal(err)
	}
	if err := l.Write(Event{Type: "deny", Item: "b", Caller: &Caller{UID: 1000, PID: 42, Cwd: "proj", Cmdline: "x"}, Duration: 4 * time.Hour}); err != nil {
		t.Fatal(err)
	}
	lines := readLines(t, filepath.Join(dir, "audit.jsonl"))
	if len(lines) != 2 {
		t.Fatalf("want 2 lines, got %d", len(lines))
	}
	for i, ln := range lines {
		var m map[string]any
		if err := json.Unmarshal([]byte(ln), &m); err != nil {
			t.Fatalf("line %d invalid JSON: %v", i, err)
		}
		if m["time"] == nil || m["type"] == nil {
			t.Errorf("line %d missing time or type: %s", i, ln)
		}
	}
	var m map[string]any
	_ = json.Unmarshal([]byte(lines[1]), &m)
	if m["duration"] != "4h0m0s" {
		t.Errorf("duration = %v, want 4h0m0s", m["duration"])
	}
	c, _ := m["caller"].(map[string]any)
	if c["uid"] != float64(1000) || c["pid"] != float64(42) || c["cwd"] != "proj" || c["cmdline"] != "x" {
		t.Errorf("caller = %v", c)
	}
	var first map[string]any
	_ = json.Unmarshal([]byte(lines[0]), &first)
	for _, k := range []string{"tier", "caller", "duration", "reason"} {
		if _, ok := first[k]; ok {
			t.Errorf("empty field %q should be omitted: %s", k, lines[0])
		}
	}
}

func TestFileModes(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	dir := filepath.Join(t.TempDir(), "opgate")
	l, err := Open(dir, 1<<20, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Write(Event{Type: "x"}); err != nil {
		t.Fatal(err)
	}
	di, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := di.Mode().Perm(); got != 0o750 {
		t.Errorf("dir mode = %o, want 750", got)
	}
	fi, err := os.Stat(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o640 {
		t.Errorf("file mode = %o, want 640", got)
	}
}

func TestRotation(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir, 200, 2)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 30; i++ {
		if err := l.Write(Event{Type: "grant", Item: "rotation-test-item"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"audit.jsonl", "audit.1.jsonl", "audit.2.jsonl"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s missing: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "audit.3.jsonl")); !os.IsNotExist(err) {
		t.Errorf("audit.3.jsonl should not exist (err=%v)", err)
	}
	fi, _ := os.Stat(filepath.Join(dir, "audit.jsonl"))
	if fi.Size() > 200 {
		t.Errorf("active file %d bytes exceeds maxBytes", fi.Size())
	}
}

func TestTail(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir, 1<<20, 2)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range []string{"1", "2", "3", "4"} {
		if err := l.Write(Event{Type: "t", Item: it}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := l.Tail(3)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].Item != "2" || got[1].Item != "3" || got[2].Item != "4" {
		t.Errorf("tail = %+v", got)
	}
	all, err := l.Tail(100)
	if err != nil || len(all) != 4 {
		t.Errorf("tail(100) = %d events, err %v", len(all), err)
	}
}

func TestTailSpansRotation(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir, 200, 5)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 12; i++ {
		if err := l.Write(Event{Type: "t", Item: string(rune('a' + i))}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := l.Tail(8)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 8 {
		t.Fatalf("got %d events", len(got))
	}
	for i, e := range got {
		if want := string(rune('e' + i)); e.Item != want {
			t.Errorf("tail[%d] = %q, want %q", i, e.Item, want)
		}
	}
}

func TestConcurrentWrites(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir, 1<<20, 2)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := l.Write(Event{Type: "c", Detail: "concurrent"}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	lines := readLines(t, filepath.Join(dir, "audit.jsonl"))
	if len(lines) != 50 {
		t.Fatalf("want 50 lines, got %d", len(lines))
	}
	for i, ln := range lines {
		var e Event
		if err := json.Unmarshal([]byte(ln), &e); err != nil {
			t.Errorf("line %d not complete JSON: %v", i, err)
		}
	}
}

func TestWriteSurvivesFailedRotation(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir, 200, 2)
	if err != nil {
		t.Fatal(err)
	}
	write := func() error { return l.Write(Event{Type: "grant", Item: "rotation-test-item"}) }
	for i := 0; i < 3; i++ {
		if err := write(); err != nil {
			t.Fatal(err)
		}
	}
	// A read-only dir makes the rotation rename fail.
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o750) })
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	failed := 0
	for i := 0; i < 5; i++ { // fill the active file until a write needs rotation
		if write() != nil {
			failed++
		}
	}
	if failed == 0 {
		t.Fatal("expected rotation error with read-only dir")
	}
	// Failure must not kill the log: the event was still appended.
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := write(); err != nil {
		t.Fatalf("write after cause cleared: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "audit.1.jsonl")); err != nil {
		t.Errorf("rotation did not resume: %v", err)
	}
	total := 0
	for _, n := range []string{"audit.jsonl", "audit.1.jsonl", "audit.2.jsonl"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err == nil {
			total += len(readLines(t, filepath.Join(dir, n)))
		}
	}
	if total != 9 { // 3 + 5 + 1 writes, none dropped (keep=2 retains all here)
		t.Errorf("lines on disk = %d, want 9", total)
	}
}

// Final review I5: refusal noise rotates audit.jsonl but never the copy of
// decision events in decisions.jsonl.
func TestRefusalFloodKeepsDecisions(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir, 400, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Write(Event{Type: "unlock", Tier: "arm", Result: "ok", Duration: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if err := l.Write(Event{Type: "served", Result: "served", Ref: "op://v/i/f"}); err != nil {
		t.Fatal(err)
	}
	for range 100 {
		if err := l.Write(Event{Type: "refused", Result: "refused", Word: "not_found"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Write(Event{Type: "ssh-sign", Result: "refused"}); err != nil {
		t.Fatal(err)
	}
	main, err := l.Tail(1000)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range main {
		if e.Type == "unlock" {
			t.Fatal("test premise: the flood should have rotated the unlock out of audit.jsonl")
		}
	}
	got, err := l.TailDecisions(1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Type != "unlock" || got[0].Duration != time.Hour {
		t.Fatalf("decisions = %+v", got)
	}
	served, err := l.TailServes(1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(served) != 1 || served[0].Type != "served" {
		t.Fatalf("serves = %+v", served)
	}
	for _, name := range []string{"decisions.jsonl", "serves.jsonl"} {
		if fi, err := os.Stat(filepath.Join(dir, name)); err != nil || fi.Mode().Perm() != 0o640 {
			t.Fatalf("%s: %v %v", name, fi, err)
		}
	}
}

// Under the unit's RestrictSUIDSGID=yes a chmod that keeps S_ISGID fails, so
// Open must not chmod an install.sh-made 2750 directory.
func TestOpenLeavesCorrectSetgidDirAlone(t *testing.T) {
	prev := chmod
	chmod = func(name string, mode os.FileMode) error {
		if mode&os.ModeSetgid != 0 {
			return &os.PathError{Op: "chmod", Path: name, Err: os.ErrPermission}
		}
		return prev(name, mode)
	}
	t.Cleanup(func() { chmod = prev })
	dir := filepath.Join(t.TempDir(), "log")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	l, err := Open(dir, 1<<20, 2)
	if err != nil {
		t.Fatalf("Open on a 2750 dir: %v", err)
	}
	l.Close()
}

func TestCFEventWire(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir, 1<<20, 2)
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Date(2026, 12, 8, 21, 30, 0, 0, time.FixedZone("x", 3600)) // 20:30:00Z
	if err := l.Write(Event{Type: "cf-mint", Project: "/work/p", Result: "ok",
		CF: &CF{TokenID: "tok1", Minter: "main", Scope: "Workers Editor on <worker-name>", Change: "req1", Mode: "daily", Expires: exp}}); err != nil {
		t.Fatal(err)
	}
	if err := l.Write(Event{Type: "cf-serve", Project: "/work/p"}); err != nil {
		t.Fatal(err)
	}
	lines := readLines(t, filepath.Join(dir, "audit.jsonl"))
	var m map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &m); err != nil {
		t.Fatal(err)
	}
	cf, ok := m["cf"].(map[string]any)
	if !ok {
		t.Fatalf("no cf object in %s", lines[0])
	}
	want := map[string]any{"token_id": "tok1", "minter": "main", "scope": "Workers Editor on <worker-name>",
		"change": "req1", "mode": "daily", "expires": "2026-12-08T20:30:00Z"}
	if !reflect.DeepEqual(cf, want) {
		t.Fatalf("cf = %v, want %v", cf, want)
	}
	var back Event
	if err := json.Unmarshal([]byte(lines[0]), &back); err != nil {
		t.Fatal(err)
	}
	if back.CF == nil || back.CF.TokenID != "tok1" || !back.CF.Expires.Equal(exp) {
		t.Fatalf("round trip lost cf: %+v", back.CF)
	}
	// An event without CF carries no cf key, and a CF without an expiry no expires key.
	if strings.Contains(lines[1], `"cf"`) {
		t.Fatalf("event without CF has a cf key: %s", lines[1])
	}
	b, _ := json.Marshal(Event{Type: "cf-delete", CF: &CF{TokenID: "t"}})
	if strings.Contains(string(b), "expires") {
		t.Fatalf("zero expiry written: %s", b)
	}
}

func TestCFDecisionTypes(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir, 1<<20, 2)
	if err != nil {
		t.Fatal(err)
	}
	types := []string{"cf-mint", "cf-extend", "cf-delete", "cf-scope-approve", "cf-scope-revoke", "cf-minter-verify"}
	for _, ty := range types {
		if !IsDecision(Event{Type: ty, Result: "ok"}) {
			t.Errorf("%s with result ok is not a decision", ty)
		}
		if IsDecision(Event{Type: ty, Result: "refused"}) {
			t.Errorf("%s with result refused is a decision", ty)
		}
		if err := l.Write(Event{Type: ty, Result: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	// cf-refused is a refusal event: logged as refused, never a decision.
	if IsDecision(Event{Type: "cf-refused", Result: "refused"}) {
		t.Error("cf-refused with result refused is a decision")
	}
	if decisionTypes["cf-refused"] {
		t.Error("cf-refused is in decisionTypes")
	}
	if err := l.Write(Event{Type: "cf-refused", Result: "refused", Word: "scope_denied"}); err != nil {
		t.Fatal(err)
	}
	// A served token goes to serves.jsonl, not decisions.jsonl.
	if IsDecision(Event{Type: "cf-serve", Result: "ok"}) || !IsServe(Event{Type: "cf-serve", Result: "ok"}) {
		t.Error("cf-serve is not a serve event")
	}
	if err := l.Write(Event{Type: "cf-serve", Result: "ok"}); err != nil {
		t.Fatal(err)
	}
	if got := readLines(t, filepath.Join(dir, "serves.jsonl")); len(got) != 1 {
		t.Fatalf("serves.jsonl has %d lines, want 1: %v", len(got), got)
	}
	got := readLines(t, filepath.Join(dir, "decisions.jsonl"))
	if len(got) != len(types) {
		t.Fatalf("decisions.jsonl has %d lines, want %d: %v", len(got), len(types), got)
	}
	for i, ln := range got {
		var e Event
		if err := json.Unmarshal([]byte(ln), &e); err != nil || e.Type != types[i] {
			t.Errorf("decisions line %d = %s, want type %s", i, ln, types[i])
		}
	}
	if all := readLines(t, filepath.Join(dir, "audit.jsonl")); len(all) != len(types)+2 {
		t.Fatalf("audit.jsonl has %d lines, want %d", len(all), len(types)+2)
	}
}

// Serve events are written whenever an agent uses a standing grant, at a rate
// the agent controls. A flood of them must not rotate the owner's decisions
// off disk, and every serve must still be recorded.
func TestServeFloodKeepsDecisions(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir, 400, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.Write(Event{Type: "unlock", Tier: "ssh-group", Item: "example", Result: "ok", Duration: time.Hour}); err != nil {
		t.Fatal(err)
	}
	for range 200 {
		for _, ty := range []string{"ssh-sign", "grant-use", "served", "git-sign", "cf-serve", "delivery-failed"} {
			if err := l.Write(Event{Type: ty, Result: "ok", Item: "example"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	got, err := l.TailDecisions(1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Type != "unlock" || got[0].Item != "example" {
		t.Fatalf("decisions after a serve flood = %d events, first %+v", len(got), got)
	}
	served, err := l.TailServes(1)
	if err != nil || len(served) != 1 || served[0].Type != "delivery-failed" {
		t.Fatalf("newest serve = %+v, %v", served, err)
	}
	// The page's activity list still shows the decision beside the serves.
	act, err := l.ActivitySince(time.Time{})
	if err != nil || len(act) < 2 || act[0].Type != "unlock" || act[len(act)-1].Type != "delivery-failed" {
		t.Fatalf("activity = %d events, %v", len(act), err)
	}
}

// Activity pages merge decisions and serves in time order, keep events that
// share the boundary time together, and report older events in either file.
func TestActivityBeforeMergesStreams(t *testing.T) {
	l, err := Open(t.TempDir(), 1<<20, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	at := func(m int) time.Time { return base.Add(time.Duration(m) * time.Minute) }
	write := func(m int, ty string) {
		if err := l.Write(Event{Time: at(m), Type: ty, Result: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	write(0, "unlock")   // decision
	write(1, "ssh-sign") // serve
	write(2, "ssh-sign")
	write(3, "approve")
	write(3, "served") // same minute as the approve
	write(4, "ssh-sign")
	evs, more, err := l.ActivityBefore(at(10), 2)
	if err != nil || !more || len(evs) != 3 || !evs[0].Time.Equal(at(3)) || !evs[2].Time.Equal(at(4)) {
		t.Fatalf("first page = %d events from %v, more=%v, %v", len(evs), minutes(evs), more, err)
	}
	evs, more, err = l.ActivityBefore(evs[0].Time, 2)
	if err != nil || !more || len(evs) != 2 || evs[0].Type != "ssh-sign" || !evs[1].Time.Equal(at(2)) {
		t.Fatalf("second page = %v, more=%v, %v", minutes(evs), more, err)
	}
	evs, more, err = l.ActivityBefore(evs[0].Time, 2)
	if err != nil || more || len(evs) != 1 || evs[0].Type != "unlock" {
		t.Fatalf("last page = %v, more=%v, %v", minutes(evs), more, err)
	}
}

// A failed daily or per-change mint is started by an agent's cf run and can
// be repeated at will, so it goes to serves.jsonl. A stored-mode failure, a
// maintenance retry on opgate's own schedule, and every successful mint stay
// decisions.
func TestFailedAgentMintsAreServes(t *testing.T) {
	cases := []struct {
		e               Event
		decision, serve bool
	}{
		{Event{Type: "cf-mint", Result: "failed", CF: &CF{Mode: "daily"}}, false, true},
		{Event{Type: "cf-mint", Result: "failed", CF: &CF{Mode: "change"}}, false, true},
		{Event{Type: "cf-mint", Result: "failed", CF: &CF{Mode: "stored"}}, true, false},
		{Event{Type: "cf-mint", Result: "ok", CF: &CF{Mode: "daily"}}, true, false},
		{Event{Type: "cf-mint", Result: "ok", CF: &CF{Mode: "change"}}, true, false},
		{Event{Type: "cf-mint", Result: "failed"}, true, false},
	}
	for _, c := range cases {
		if IsDecision(c.e) != c.decision || IsServe(c.e) != c.serve {
			t.Errorf("%s %s mode %v: decision %v serve %v, want %v %v", c.e.Type, c.e.Result, c.e.CF,
				IsDecision(c.e), IsServe(c.e), c.decision, c.serve)
		}
	}
}

// A queued admin request is not a decision: anyone with the deploy key can
// queue one, so it stays in audit.jsonl only. Its approval (approve) and
// what ran (admin-consume, admin-operation) are decisions.
func TestAdminRequestIsNotADecision(t *testing.T) {
	if IsDecision(Event{Type: "admin-request", Result: "pending"}) {
		t.Error("admin-request is copied to decisions.jsonl")
	}
	for _, ty := range []string{"admin-consume", "admin-operation", "approve"} {
		if !IsDecision(Event{Type: ty, Result: "ok"}) {
			t.Errorf("%s with result ok is not a decision", ty)
		}
	}
}
