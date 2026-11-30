package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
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
	if len(got) != 2 || got[0].Type != "unlock" || got[0].Duration != time.Hour || got[1].Type != "served" {
		t.Fatalf("decisions = %+v", got)
	}
	if fi, err := os.Stat(filepath.Join(dir, "decisions.jsonl")); err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("decisions.jsonl: %v %v", fi, err)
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
