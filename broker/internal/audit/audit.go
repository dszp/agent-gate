// Package audit writes opgate's append-only JSON Lines audit log.
//
// The log records who asked for what and what was decided. It never holds
// secret values, so Event deliberately has no field for one.
package audit

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	dirMode  = 0o750
	fileMode = 0o640
	baseName = "audit"
	ext      = ".jsonl"
)

// Caller identifies the process that made a request.
type Caller struct {
	UID     int    `json:"uid"`
	PID     int    `json:"pid"`
	Cwd     string `json:"cwd,omitempty"`
	Cmdline string `json:"cmdline,omitempty"`
}

// Event is one audit record. Time is set to now (UTC) by Write when zero.
type Event struct {
	Time     time.Time
	Type     string
	Tier     string
	Item     string
	Project  string
	Ref      string
	Account  string
	Reason   string
	Result   string
	Word     string
	Passkey  string
	Detail   string
	Caller   *Caller
	Duration time.Duration
}

// wire is Event's JSON shape: snake_case keys, empty fields omitted, and the
// duration as a string such as "4h0m0s".
type wire struct {
	Time     time.Time `json:"time"`
	Type     string    `json:"type"`
	Tier     string    `json:"tier,omitempty"`
	Item     string    `json:"item,omitempty"`
	Project  string    `json:"project,omitempty"`
	Ref      string    `json:"ref,omitempty"`
	Account  string    `json:"account,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	Result   string    `json:"result,omitempty"`
	Word     string    `json:"word,omitempty"`
	Passkey  string    `json:"passkey,omitempty"`
	Detail   string    `json:"detail,omitempty"`
	Caller   *Caller   `json:"caller,omitempty"`
	Duration string    `json:"duration,omitempty"`
}

// MarshalJSON implements json.Marshaler.
func (e Event) MarshalJSON() ([]byte, error) {
	w := wire{
		Time: e.Time, Type: e.Type, Tier: e.Tier, Item: e.Item, Project: e.Project,
		Ref: e.Ref, Account: e.Account, Reason: e.Reason, Result: e.Result,
		Word: e.Word, Passkey: e.Passkey, Detail: e.Detail, Caller: e.Caller,
	}
	if e.Duration != 0 {
		w.Duration = e.Duration.String()
	}
	return json.Marshal(w)
}

// UnmarshalJSON implements json.Unmarshaler.
func (e *Event) UnmarshalJSON(b []byte) error {
	var w wire
	if err := json.Unmarshal(b, &w); err != nil {
		return err
	}
	var d time.Duration
	if w.Duration != "" {
		var err error
		if d, err = time.ParseDuration(w.Duration); err != nil {
			return fmt.Errorf("audit: duration: %w", err)
		}
	}
	*e = Event{
		Time: w.Time, Type: w.Type, Tier: w.Tier, Item: w.Item, Project: w.Project,
		Ref: w.Ref, Account: w.Account, Reason: w.Reason, Result: w.Result,
		Word: w.Word, Passkey: w.Passkey, Detail: w.Detail, Caller: w.Caller,
		Duration: d,
	}
	return nil
}

// Log is a size-rotated JSON Lines file. It is safe for concurrent use.
type Log struct {
	mu       sync.Mutex
	dir      string
	maxBytes int64
	keep     int
	f        *os.File
	size     int64
}

// Open creates dir (0750) if needed and opens dir/audit.jsonl (0640) for
// appending. When a write would take the file past maxBytes, the file is
// rotated to audit.1.jsonl, shifting older ones up and dropping any beyond
// keep.
func Open(dir string, maxBytes int64, keep int) (*Log, error) {
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return nil, fmt.Errorf("audit: create dir: %w", err)
	}
	// MkdirAll is subject to the umask and leaves an existing dir alone.
	info, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, dirMode|info.Mode()&os.ModeSetgid); err != nil {
		return nil, fmt.Errorf("audit: chmod dir: %w", err)
	}
	l := &Log{dir: dir, maxBytes: maxBytes, keep: keep}
	if err := l.openActive(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *Log) path(n int) string {
	if n == 0 {
		return filepath.Join(l.dir, baseName+ext)
	}
	return filepath.Join(l.dir, fmt.Sprintf("%s.%d%s", baseName, n, ext))
}

func (l *Log) openActive() error {
	f, err := os.OpenFile(l.path(0), os.O_WRONLY|os.O_APPEND|os.O_CREATE, fileMode)
	if err != nil {
		return fmt.Errorf("audit: open log: %w", err)
	}
	if err := f.Chmod(fileMode); err != nil {
		f.Close()
		return fmt.Errorf("audit: chmod log: %w", err)
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return fmt.Errorf("audit: stat log: %w", err)
	}
	l.f, l.size = f, fi.Size()
	return nil
}

// rotate shifts audit.N.jsonl to audit.N+1.jsonl, the active file to
// audit.1.jsonl, and reopens the active file. It always attempts the reopen,
// even after a failed rename, so a failed rotation falls back to appending to
// the existing file instead of leaving the log closed. Caller holds l.mu.
func (l *Log) rotate() error {
	l.f.Close()
	l.f = nil
	var rerr error
	if l.keep < 1 {
		if err := os.Remove(l.path(0)); err != nil {
			rerr = err
		}
	} else {
		// Rename overwrites, so the oldest kept file is replaced by its newer neighbor.
		for n := l.keep - 1; n >= 0; n-- {
			if err := os.Rename(l.path(n), l.path(n+1)); err != nil && !os.IsNotExist(err) {
				rerr = err
				break
			}
		}
	}
	oerr := l.openActive()
	if rerr != nil {
		return fmt.Errorf("audit: rotate: %w", rerr)
	}
	return oerr
}

// Write appends e as one JSON line. A zero Time is set to the current UTC time.
func (l *Log) Write(e Event) error {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	b, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("audit: marshal: %w", err)
	}
	b = append(b, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	// A previous rotation or reopen may have failed; retry rather than stay dead.
	if l.f == nil {
		if err := l.openActive(); err != nil {
			return err
		}
	}
	var rotErr error
	if l.size > 0 && l.size+int64(len(b)) > l.maxBytes {
		rotErr = l.rotate()
		if l.f == nil {
			return rotErr
		}
	}
	n, err := l.f.Write(b)
	l.size += int64(n)
	if err != nil {
		return fmt.Errorf("audit: write: %w", err)
	}
	// The event is on disk even if rotation failed; the next write retries it.
	return rotErr
}

// Close releases the active log file after its writers have stopped.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

// Tail returns the newest n events, oldest first, reading across rotated
// files. Lines that do not parse (for example one cut short by a crash) are
// skipped.
func (l *Log) Tail(n int) ([]Event, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []Event // newest file's events first, per-file order preserved
	for i := 0; i <= l.keep && len(out) < n; i++ {
		evs, err := readFile(l.path(i))
		if err != nil {
			if os.IsNotExist(err) {
				break
			}
			return nil, err
		}
		out = append(evs, out...)
	}
	if len(out) > n {
		out = out[len(out)-n:]
	}
	return out, nil
}

func readFile(path string) ([]Event, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var evs []Event
	r := bufio.NewReader(f)
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			var e Event
			if json.Unmarshal(line, &e) == nil {
				evs = append(evs, e)
			}
		}
		if err != nil {
			break
		}
	}
	return evs, nil
}
