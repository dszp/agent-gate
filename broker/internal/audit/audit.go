// Package audit writes opgate's append-only JSON Lines audit log.
//
// The log records who asked for what and what was decided. It never holds
// secret values, so Event deliberately has no field for one.
package audit

import (
	"bufio"
	"encoding/json"
	"errors"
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
	// decisionsName holds a second copy of every decision event. Refusals
	// never go there, so a flood of refused requests (which any local agent
	// can cause) cannot rotate the record of what the owner decided off
	// disk.
	decisionsName = "decisions"
	// servesName holds a second copy of every serve event. An agent writes
	// one whenever it uses a standing grant, at a rate it controls, so serves
	// rotate in their own file and can never push decisions out.
	servesName = "serves"
	ext        = ".jsonl"
)

// decisionTypes are the event types copied to decisions.jsonl when their
// result is not "refused": what the owner, root or opgate itself decided.
// No agent can write one at will: a lock that changes nothing is logged as
// lock-noop instead, and admin-request is left out because anyone with the
// deploy key can queue an admin request. Its approval (approve) and what ran
// (admin-consume, admin-operation) are decisions.
var decisionTypes = map[string]bool{
	"grant": true, "grant-expire": true,
	"unlock": true, "approve": true, "revoke": true, "deny": true, "lock": true,
	"web-approve": true, "web-deny": true, "web-lock": true,
	"admin-consume": true, "admin-operation": true,
	"passkey-add": true, "passkey-enroll": true, "passkey-remove": true,
	"prf-wrap-add": true, "prf-wrap-remove": true, "require-prf": true, "wrap-sweep-deferred": true, "seal": true,
	"config-reload": true, "startup": true, "shutdown": true,
	// cf-refused is left out: it is logged with Result "refused", so it never
	// reaches decisions.jsonl and a flood of refused requests cannot rotate
	// the decisions out.
	"cf-mint": true, "cf-extend": true, "cf-delete": true,
	"cf-scope-approve": true, "cf-scope-revoke": true, "cf-minter-verify": true, "cf-minter-missing": true,
	// gh-refused is left out for the same reason as cf-refused.
	"gh-mint": true, "gh-revoke": true, "gh-scope-approve": true, "gh-scope-revoke": true, "gh-minter-verify": true,
}

// serveTypes are the event types copied to serves.jsonl when their result is
// not "refused": a value, signature or token handed to a caller under a grant.
// Failed daily and per-change mints go there too (failedAgentMint).
var serveTypes = map[string]bool{
	"served": true, "grant-use": true, "delivery-failed": true,
	"ssh-sign": true, "git-sign": true, "cf-serve": true, "gh-serve": true,
}

// IsDecision reports whether e is copied to the decisions file.
func IsDecision(e Event) bool {
	return decisionTypes[e.Type] && e.Result != "refused" && !failedAgentMint(e)
}

// IsServe reports whether e is copied to the serves file.
func IsServe(e Event) bool {
	return (serveTypes[e.Type] || failedAgentMint(e)) && e.Result != "refused"
}

// failedAgentMint reports a daily or per-change mint that failed. An agent's
// cf run starts those mints and can repeat a failed one at will, so they go
// with the serves. A mint that succeeds happens once per arm or approval.
func failedAgentMint(e Event) bool {
	if e.Result != "failed" {
		return false
	}
	switch {
	case e.Type == "cf-mint" && e.CF != nil:
		return e.CF.Mode == "daily" || e.CF.Mode == "change"
	case e.Type == "gh-mint" && e.GH != nil:
		return e.GH.Mode == "daily" || e.GH.Mode == "change"
	}
	return false
}

// Caller identifies the process that made a request.
type Caller struct {
	UID     int    `json:"uid"`
	PID     int    `json:"pid"`
	Cwd     string `json:"cwd,omitempty"`
	Cmdline string `json:"cmdline,omitempty"`
	// Remote names the remote machine when the request arrived through its
	// SSH relay; empty for a local caller.
	Remote string `json:"remote,omitempty"`
}

// CF describes the Cloudflare token an event is about. It has no field for a
// token value. Scope is a short summary, not the full scope.
type CF struct {
	TokenID string `json:"token_id,omitempty"`
	Minter  string `json:"minter,omitempty"`
	Scope   string `json:"scope,omitempty"` // display summary; may be cut short
	// Repositories and Permissions are the complete scope, never cut: the
	// record of what a token could reach.
	Repositories []string          `json:"repositories,omitempty"`
	Permissions  map[string]string `json:"permissions,omitempty"`
	Change       string            `json:"change,omitempty"`
	Mode         string            `json:"mode,omitempty"`
	Expires      time.Time         `json:"expires,omitzero"` // RFC 3339
	// Vault and Item name a stored-mode token's 1Password vault and item.
	Vault string `json:"vault,omitempty"`
	Item  string `json:"item,omitempty"`
}

// MarshalJSON writes Expires in UTC, whatever zone the caller's time carries.
func (c CF) MarshalJSON() ([]byte, error) {
	type plain CF // no methods: avoids recursion
	c.Expires = c.Expires.UTC()
	return json.Marshal(plain(c))
}

// GH describes the GitHub token an event is about. It has no field for a
// token value or a key. Scope is a short summary (ghscope.Summary).
type GH struct {
	TokenID string `json:"token_id,omitempty"`
	Minter  string `json:"minter,omitempty"`
	Scope   string `json:"scope,omitempty"` // display summary; may be cut short
	// Repositories and Permissions are the complete scope, never cut: the
	// record of what a token could reach.
	Repositories []string          `json:"repositories,omitempty"`
	Permissions  map[string]string `json:"permissions,omitempty"`
	Change       string            `json:"change,omitempty"`
	Mode         string            `json:"mode,omitempty"`
	Expires      time.Time         `json:"expires,omitzero"` // RFC 3339
}

// MarshalJSON writes Expires in UTC, whatever zone the caller's time carries.
func (g GH) MarshalJSON() ([]byte, error) {
	type plain GH // no methods: avoids recursion
	g.Expires = g.Expires.UTC()
	return json.Marshal(plain(g))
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
	CF       *CF
	GH       *GH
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
	CF       *CF       `json:"cf,omitempty"`
	GH       *GH       `json:"gh,omitempty"`
	Duration string    `json:"duration,omitempty"`
}

// MarshalJSON implements json.Marshaler.
func (e Event) MarshalJSON() ([]byte, error) {
	w := wire{
		Time: e.Time, Type: e.Type, Tier: e.Tier, Item: e.Item, Project: e.Project,
		Ref: e.Ref, Account: e.Account, Reason: e.Reason, Result: e.Result,
		Word: e.Word, Passkey: e.Passkey, Detail: e.Detail, Caller: e.Caller, CF: e.CF, GH: e.GH,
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
		Word: w.Word, Passkey: w.Passkey, Detail: w.Detail, Caller: w.Caller, CF: w.CF, GH: w.GH,
		Duration: d,
	}
	return nil
}

// chmod is os.Chmod, replaceable in tests.
var chmod = os.Chmod

// Log is the audit log: dir/audit.jsonl with every event,
// dir/decisions.jsonl with a copy of every decision event (IsDecision), and
// dir/serves.jsonl with a copy of every serve event (IsServe). Each file
// rotates on its own. It is safe for concurrent use.
type Log struct {
	main, decisions, serves *stream
}

// stream is one size-rotated JSON Lines file.
type stream struct {
	mu       sync.Mutex
	dir      string
	base     string
	maxBytes int64
	keep     int
	f        *os.File
	size     int64
}

// Open creates dir (0750) if needed and opens dir/audit.jsonl,
// dir/decisions.jsonl and dir/serves.jsonl (0640) for appending. When a write would take a file
// past maxBytes, it is rotated to <name>.1.jsonl, shifting older ones up and
// dropping any beyond keep.
func Open(dir string, maxBytes int64, keep int) (*Log, error) {
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return nil, fmt.Errorf("audit: create dir: %w", err)
	}
	// MkdirAll is subject to the umask and leaves an existing dir alone.
	info, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	// Skip a chmod that changes nothing: under RestrictSUIDSGID=yes any chmod
	// that keeps the directory's setgid bit fails with EPERM.
	if info.Mode().Perm() != dirMode {
		if err := chmod(dir, dirMode|info.Mode()&os.ModeSetgid); err != nil {
			return nil, fmt.Errorf("audit: chmod dir: %w", err)
		}
	}
	l := &Log{
		main:      &stream{dir: dir, base: baseName, maxBytes: maxBytes, keep: keep},
		decisions: &stream{dir: dir, base: decisionsName, maxBytes: maxBytes, keep: keep},
		serves:    &stream{dir: dir, base: servesName, maxBytes: maxBytes, keep: keep},
	}
	if err := l.main.openActive(); err != nil {
		return nil, err
	}
	if err := l.decisions.openActive(); err != nil {
		l.main.close()
		return nil, err
	}
	if err := l.serves.openActive(); err != nil {
		l.main.close()
		l.decisions.close()
		return nil, err
	}
	return l, nil
}

// Paths returns the active files, for setting their group.
func (l *Log) Paths() []string {
	return []string{l.main.path(0), l.decisions.path(0), l.serves.path(0)}
}

func (l *stream) path(n int) string {
	if n == 0 {
		return filepath.Join(l.dir, l.base+ext)
	}
	return filepath.Join(l.dir, fmt.Sprintf("%s.%d%s", l.base, n, ext))
}

func (l *stream) openActive() error {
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
func (l *stream) rotate() error {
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

// Write appends e as one JSON line to audit.jsonl and, for a decision or
// serve event, to decisions.jsonl or serves.jsonl. A zero Time is set to the current UTC time. An
// error from either file is returned.
func (l *Log) Write(e Event) error {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	b, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("audit: marshal: %w", err)
	}
	b = append(b, '\n')
	err = l.main.write(b)
	switch {
	case IsDecision(e):
		err = errors.Join(err, l.decisions.write(b))
	case IsServe(e):
		err = errors.Join(err, l.serves.write(b))
	}
	return err
}

func (l *stream) write(b []byte) error {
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

// Close releases the active log files after their writers have stopped.
func (l *Log) Close() error {
	return errors.Join(l.main.close(), l.decisions.close(), l.serves.close())
}

func (l *stream) close() error {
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
func (l *Log) Tail(n int) ([]Event, error) { return l.main.tail(n) }

// TailDecisions is Tail over decisions.jsonl.
func (l *Log) TailDecisions(n int) ([]Event, error) { return l.decisions.tail(n) }

// TailServes is Tail over serves.jsonl.
func (l *Log) TailServes(n int) ([]Event, error) { return l.serves.tail(n) }

func (l *stream) tail(n int) ([]Event, error) {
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

// ActivitySince returns the decision and serve events at or after since,
// oldest first, reading rotated files only as far back as needed.
func (l *Log) ActivitySince(since time.Time) ([]Event, error) {
	var both [2][]Event
	for i, s := range []*stream{l.decisions, l.serves} {
		evs, err := s.collect(
			func(e Event) bool { return !e.Time.Before(since) },
			func(file []Event) bool { return len(file) > 0 && file[0].Time.Before(since) },
			nil)
		if err != nil {
			return nil, err
		}
		both[i] = evs
	}
	return mergeByTime(both[0], both[1]), nil
}

// ActivityBefore returns up to n of the newest decision and serve events
// strictly before before, oldest first, and whether older ones exist. Events
// that share the oldest returned time are never split across pages, so a
// page can hold more than n; the next page is ActivityBefore(page[0].Time, n).
func (l *Log) ActivityBefore(before time.Time, n int) ([]Event, bool, error) {
	// Each stream's page holds its newest n events and every event at its
	// own boundary time, so together they hold the merged page.
	d, dmore, err := l.decisions.pageBefore(before, n)
	if err != nil {
		return nil, false, err
	}
	s, smore, err := l.serves.pageBefore(before, n)
	if err != nil {
		return nil, false, err
	}
	evs := mergeByTime(d, s)
	if len(evs) <= n {
		return evs, dmore || smore, nil
	}
	i := keepBoundary(evs, n)
	return evs[i:], i > 0 || dmore || smore, nil
}

// keepBoundary returns where the newest n events of evs start, moved back so
// that events sharing the boundary time stay together.
func keepBoundary(evs []Event, n int) int {
	boundary := evs[len(evs)-n].Time
	i := len(evs) - n
	for i > 0 && evs[i-1].Time.Equal(boundary) {
		i--
	}
	return i
}

// mergeByTime merges two oldest-first slices into one, oldest first. An
// event from a keeps its place before an event from b at the same time.
func mergeByTime(a, b []Event) []Event {
	out := make([]Event, 0, len(a)+len(b))
	for len(a) > 0 && len(b) > 0 {
		if b[0].Time.Before(a[0].Time) {
			out, b = append(out, b[0]), b[1:]
		} else {
			out, a = append(out, a[0]), a[1:]
		}
	}
	return append(append(out, a...), b...)
}

// pageBefore is ActivityBefore over one stream.
func (l *stream) pageBefore(before time.Time, n int) ([]Event, bool, error) {
	evs, err := l.collectFrom(
		// A file that starts at or after the cursor holds nothing for this
		// page; its first line is enough to skip it.
		func(first Event) bool { return !first.Time.Before(before) },
		func(e Event) bool { return e.Time.Before(before) },
		nil,
		// Stop once an event older than the page's boundary is in hand: every
		// event sharing the boundary time has then been read.
		func(all []Event) bool { return len(all) > n && all[0].Time.Before(all[len(all)-n].Time) })
	if err != nil || len(evs) <= n {
		return evs, false, err
	}
	i := keepBoundary(evs, n)
	return evs[i:], i > 0, nil
}

// collect reads files newest first, keeping matching events in file order
// (oldest first overall). It stops after a file for which olderFile reports
// true, or once enough reports true for what was kept.
func (l *stream) collect(keep func(Event) bool, olderFile func([]Event) bool, enough func([]Event) bool) ([]Event, error) {
	return l.collectFrom(nil, keep, olderFile, enough)
}

// collectFrom is collect that first skips, reading only their first event,
// files for which skip reports true.
func (l *stream) collectFrom(skip func(first Event) bool, keep func(Event) bool, olderFile func([]Event) bool, enough func([]Event) bool) ([]Event, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []Event
	for i := 0; i <= l.keep; i++ {
		if skip != nil && len(out) == 0 {
			first, ok, err := readFirst(l.path(i))
			if err != nil {
				if os.IsNotExist(err) {
					break
				}
				return nil, err
			}
			if ok && skip(first) {
				continue
			}
		}
		evs, err := readFile(l.path(i))
		if err != nil {
			if os.IsNotExist(err) {
				break
			}
			return nil, err
		}
		// Decide on the file as read, before filtering: the filtered slice
		// would hide the events that put this file at the window's edge.
		older := olderFile != nil && olderFile(evs)
		var kept []Event
		for _, e := range evs {
			if keep(e) {
				kept = append(kept, e)
			}
		}
		out = append(kept, out...)
		if older || (enough != nil && enough(out)) {
			break
		}
	}
	return out, nil
}

// readFirst returns the first parseable event in path.
func readFirst(path string) (Event, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return Event{}, false, err
	}
	defer f.Close()
	r := bufio.NewReader(f)
	for {
		line, err := r.ReadBytes('\n')
		var e Event
		if len(line) > 0 && json.Unmarshal(line, &e) == nil {
			return e, true, nil
		}
		if err != nil {
			return Event{}, false, nil
		}
	}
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
