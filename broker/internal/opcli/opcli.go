// Package opcli runs the 1Password CLI (`op`) with a service-account token.
// It is the only place the token meets a child process: the token goes into
// the child's environment and nowhere else, and every error string is
// scrubbed before it leaves this package.
package opcli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/dszp/agent-gate/broker/internal/manifest"
)

const (
	defaultBin  = "/usr/bin/op"
	defaultHome = "/var/lib/opgate/ophome"
	maxErrLen   = 300
	// waitDelay bounds how long Run waits for output pipes to close after the
	// process group is killed. Kept well above any test slack so a failed
	// group kill shows up as a slow return.
	waitDelay = 2 * time.Second
)

// maxOutput caps op's stdout. The client accepts at most 64 MiB of JSON
// response, so nothing larger could be delivered anyway; without a cap a
// large document would be held in memory unbounded, twice.
var maxOutput = 32 << 20

// ErrOutputTooLarge reports op output beyond maxOutput.
var ErrOutputTooLarge = errors.New("op: output too large")

// capWriter buffers up to max bytes and calls overflow once past it.
type capWriter struct {
	buf      bytes.Buffer
	max      int
	over     bool
	overflow func()
}

func (w *capWriter) Write(p []byte) (int, error) {
	if w.over || w.buf.Len()+len(p) > w.max {
		if !w.over {
			w.over = true
			w.overflow()
		}
		return 0, ErrOutputTooLarge
	}
	return w.buf.Write(p)
}

// Runner invokes the op binary. The zero value is usable.
type Runner struct {
	Trusted bool          // open and execute a verified inode
	Bin     string        // absolute path to op; default /usr/bin/op
	Timeout time.Duration // per-call cap; 0 means the context alone governs
	Home    string        // HOME for the child; default /var/lib/opgate/ophome

	// extraEnv is test-only (unexported, so the daemon cannot set it): it lets
	// the fake op receive FAKE_OP_* settings despite the otherwise empty env.
	// Entries not named FAKE_OP_* are dropped, and the fixed variables are
	// placed after the extras so they always win.
	extraEnv []string
}

var tokenRe = regexp.MustCompile(`ops_[A-Za-z0-9_\-.=+/]+`)

// scrub removes token material from s: the literal token (when long enough to
// be a real one) and anything shaped like a service-account token.
func scrub(s string, token []byte) string {
	if len(token) >= 8 {
		s = strings.ReplaceAll(s, string(token), "[token]")
	}
	return tokenRe.ReplaceAllString(s, "[token]")
}

// firstLine returns the scrubbed first non-empty line of b, capped at
// maxErrLen characters.
func firstLine(b []byte, token []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(scrub(s, token))
	if utf8.RuneCountInString(s) > maxErrLen {
		s = string([]rune(s)[:maxErrLen])
	}
	return s
}

func (r Runner) env(token []byte) []string {
	home := r.Home
	if home == "" {
		home = defaultHome
	}
	var env []string
	for _, e := range r.extraEnv {
		if strings.HasPrefix(e, "FAKE_OP_") {
			env = append(env, e)
		}
	}
	env = append(env, []string{
		"OP_SERVICE_ACCOUNT_TOKEN=" + string(token),
		"PATH=/usr/bin:/bin",
		"HOME=" + home,
		"OP_CACHE=false",
		"OP_BIOMETRIC_UNLOCK_ENABLED=false",
		"LANG=C.UTF-8",
	}...)
	return env
}

// Run executes op with args and returns stdout. The token is passed only
// through the child's environment. On timeout or cancellation the whole
// process group is killed so grandchildren do not linger.
func (r Runner) Run(ctx context.Context, token []byte, args []string, stdin []byte) ([]byte, error) {
	if len(token) == 0 {
		return nil, errors.New("op: no service-account token")
	}
	if r.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.Timeout)
		defer cancel()
	}
	bin := r.Bin
	if bin == "" {
		bin = defaultBin
	}
	if !filepath.IsAbs(bin) {
		return nil, errors.New("op: binary path must be absolute")
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	if r.Trusted {
		f, err := OpenTrusted(bin)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		cmd.Path = "/proc/self/fd/3"
		cmd.ExtraFiles = []*os.File{f}
	}
	cmd.Env = r.env(token)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = waitDelay
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stderr bytes.Buffer
	stdout := &capWriter{max: maxOutput, overflow: func() { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }}
	cmd.Stdout, cmd.Stderr = stdout, &stderr

	err := cmd.Run()
	if stdout.over {
		clear(stdout.buf.Bytes())
		return nil, ErrOutputTooLarge
	}
	if err == nil {
		return stdout.buf.Bytes(), nil
	}
	clear(stdout.buf.Bytes())
	sub := "op"
	if len(args) > 0 {
		sub = "op " + args[0]
	}
	if cerr := ctx.Err(); cerr != nil {
		return nil, fmt.Errorf("%s: %w", scrub(sub, token), cerr)
	}
	msg := firstLine(stderr.Bytes(), token)
	if msg == "" {
		msg = scrub(err.Error(), token)
	}
	line := strings.ToLower(msg)
	if strings.Contains(line, "does not have a field") || strings.Contains(line, "isn't an item in") || strings.Contains(line, "could not find an item") {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, msg)
	}
	code := -1
	var xe *exec.ExitError
	if errors.As(err, &xe) {
		code = xe.ExitCode()
	}
	return nil, &ExitError{Code: code, msg: fmt.Sprintf("%s: %s", scrub(sub, token), msg)}
}

// ExitError is op failing for a reason other than a missing item. Its text
// carries op's scrubbed first stderr line; Code is op's exit status, or -1
// when op did not exit on its own. A caller that must not repeat op's output
// reports Code alone.
type ExitError struct {
	Code int
	msg  string
}

func (e *ExitError) Error() string { return e.msg }

// Read resolves one op:// reference and returns the raw value.
func (r Runner) Read(ctx context.Context, token []byte, ref string) ([]byte, error) {
	if !strings.HasPrefix(ref, "op://") {
		return nil, errors.New("op read: reference must start with op://")
	}
	return r.Run(ctx, token, []string{"read", "--no-newline", ref}, nil)
}

// itemDoc is the subset of `op item get --format json` this package reads.
// Only identifiers and display labels are declared; the JSON decoder drops
// everything else, so a field "value" can never reach a return value or error.
type itemDoc struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Vault struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"vault"`
	Fields []struct {
		ID      string `json:"id"`
		Label   string `json:"label"`
		Section *struct {
			ID    string `json:"id"`
			Label string `json:"label"`
		} `json:"section"`
	} `json:"fields"`
}

// checkSegments rejects ref segments that op could parse as flags.
func checkSegments(segs ...string) error {
	for _, s := range segs {
		if strings.HasPrefix(s, "-") {
			return errors.New("op: reference segment may not start with '-'")
		}
	}
	return nil
}

// itemJSON runs op item get. reveal asks op not to conceal sensitive
// field values; only the serving path, which needs the value, sets it.
func (r Runner) itemJSON(ctx context.Context, token []byte, item, vault string, reveal bool) ([]byte, error) {
	if err := checkSegments(item, vault); err != nil {
		return nil, err
	}
	args := []string{"item", "get", item, "--vault=" + vault, "--format", "json"}
	if reveal {
		args = append(args, "--reveal")
	}
	return r.Run(ctx, token, args, nil)
}

func (r Runner) getItem(ctx context.Context, token []byte, item, vault string) (*itemDoc, error) {
	out, err := r.itemJSON(ctx, token, item, vault, false)
	if err != nil {
		return nil, err
	}
	defer clear(out)
	return decodeItem(out)
}

func decodeItem(out []byte) (*itemDoc, error) {
	var d itemDoc
	// The decode error is replaced, not wrapped: it can quote input bytes.
	if json.Unmarshal(out, &d) != nil {
		return nil, errors.New("op item get: unparseable response")
	}
	return &d, nil
}

// findField picks the single field matching name (by ID or label) and, when
// section is non-empty, that section (by ID or label). Zero or several
// matches are errors; several means the ref is ambiguous.
type fieldMatch struct {
	id, sec, label string
	index          int
}

// fieldAmbiguous is a field-level ambiguity. It matches ErrAmbiguous with
// errors.Is, but its text does not carry ErrAmbiguous's, which is about
// vault names.
type fieldAmbiguousError struct{ msg string }

func (e *fieldAmbiguousError) Error() string        { return "ambiguous field: " + e.msg }
func (e *fieldAmbiguousError) Is(target error) bool { return target == ErrAmbiguous }

func fieldAmbiguous(msg string) error { return &fieldAmbiguousError{msg} }

// refNotFound is ErrNotFound for something other than a vault: it matches
// ErrNotFound with errors.Is, without ErrNotFound's "vault not found" text.
type refNotFoundError struct{ msg string }

func (e *refNotFoundError) Error() string        { return e.msg }
func (e *refNotFoundError) Is(target error) bool { return target == ErrNotFound }

// canonSection is the section segment of a field's canonical ref: the
// section's ID when 1Password generated it (26 characters), and nothing
// otherwise. The 1Password app files custom fields added without a named
// section under a section whose ID is "add more", with no label; other
// section IDs that are not generated IDs can hold any text, a slash
// included, so they never go into a ref. A canonical ref without a section
// therefore names a field by its ID among the fields that have no section
// or a section with no generated ID, and findField's ambiguity check keeps
// that unique.
func canonSection(sec string) string {
	if manifest.IsID(sec) {
		return sec
	}
	return ""
}

// canonical builds the canonical ref for a matched field, or fails with
// ErrUnusableID when 1Password returned an ID that cannot be written into
// a reference. The ref must name exactly the matched field the way serving
// matches it (by ID only, section pinned): a field picked by its label or
// by a section name can share its ID with a field elsewhere, and leaving
// out a section with no generated ID can make that collision reachable.
// Such a ref is ambiguous, so nothing is approved for it.
func (d *itemDoc) canonical(m fieldMatch) (manifest.Ref, error) {
	// A field without an ID would leave a ref with no field: an item-level
	// ref, which covers the whole item.
	if m.id == "" {
		return manifest.Ref{}, ErrUnusableID
	}
	target := manifest.Ref{Vault: d.Vault.ID, Item: d.ID, Section: canonSection(m.sec), Field: m.id}
	if !target.IsCanonical() {
		return manifest.Ref{}, ErrUnusableID
	}
	back, err := d.findCanonical(target)
	if errors.Is(err, ErrAmbiguous) {
		return manifest.Ref{}, err
	}
	if err != nil || back.index != m.index {
		if canonSection(m.sec) != "" {
			return manifest.Ref{}, fieldAmbiguous("the field ID is not unique in its section")
		}
		return manifest.Ref{}, fieldAmbiguous("the field ID is shared by fields with no section ID to tell them apart; give the field a unique ID")
	}
	return target, nil
}

// pinned reports whether a matched field is the one a canonical ref names:
// a canonical ref carries a section exactly when the field's section has a
// generated ID.
func pinned(target manifest.Ref, m fieldMatch) bool {
	return canonSection(m.sec) == target.Section
}

// findCanonical finds the field a canonical ref names: the one field whose
// ID is target.Field and whose section canonicalizes to target.Section. A
// field with that ID in a generated-ID section is a different canonical ref
// and does not count against a ref naming that section; a section-less ref
// is ambiguous while one exists (see below). Several matches are ambiguous;
// none, with a field of that ID elsewhere, is ErrNotPinned.
func (d *itemDoc) findCanonical(target manifest.Ref) (fieldMatch, error) {
	var hits []fieldMatch
	elsewhere := false
	for i, f := range d.Fields {
		if f.ID != target.Field {
			continue
		}
		m := fieldMatch{id: f.ID, label: f.Label, index: i}
		if f.Section != nil {
			m.sec = f.Section.ID
		}
		if !pinned(target, m) {
			elsewhere = true
			continue
		}
		hits = append(hits, m)
	}
	switch {
	case len(hits) > 0 && elsewhere && target.Section == "":
		// A section-less ref is also how a field in a generated-ID section
		// is asked for by its ID alone. With the ID in both places, adding a
		// field could capture such a request, so the section-less ref names
		// neither; the other field is named with its section. Resolving,
		// describing and serving all refuse it alike.
		return fieldMatch{}, fieldAmbiguous("the field ID is also used in a section with an ID; name that field with its section, or give this one a unique ID")
	case len(hits) == 1:
		return hits[0], nil
	case len(hits) > 1:
		return fieldMatch{}, fieldAmbiguous(fmt.Sprintf("field ID matches %d fields", len(hits)))
	case elsewhere:
		return fieldMatch{}, ErrNotPinned
	}
	return fieldMatch{}, fmt.Errorf("%w: field", ErrNotFound)
}

func (d *itemDoc) findField(section, name string, exactSection, exactField bool) (fieldMatch, error) {
	var hits []fieldMatch
	for i, f := range d.Fields {
		if f.ID != name && (exactField || f.Label != name) {
			continue
		}
		sec := ""
		if f.Section != nil {
			sec = f.Section.ID
			if section != "" && f.Section.ID != section && (exactSection || f.Section.Label != section) {
				continue
			}
		} else if section != "" {
			continue
		}
		hits = append(hits, fieldMatch{f.ID, sec, f.Label, i})
	}
	// An exact ID match beats label matches on other fields.
	if len(hits) > 1 {
		var byID []fieldMatch
		for _, h := range hits {
			if h.id == name {
				byID = append(byID, h)
			}
		}
		if len(byID) == 1 {
			hits = byID
		}
	}
	switch len(hits) {
	case 0:
		return fieldMatch{}, fmt.Errorf("%w: field %q", ErrNotFound, name)
	case 1:
		return hits[0], nil
	}
	return fieldMatch{}, fieldAmbiguous(fmt.Sprintf("field %q (%d matches); use a section or the field ID", name, len(hits)))
}

// Describe returns display names for an approval page: the vault name, the
// item title and the field label. It never returns field values.
func (r Runner) Describe(ctx context.Context, token []byte, ref manifest.Ref) (vault, item, field string, err error) {
	if err := checkSegments(ref.Vault, ref.Item, ref.Section, ref.Field); err != nil {
		return "", "", "", err
	}
	d, err := r.getItem(ctx, token, ref.Item, ref.Vault)
	if err != nil {
		return "", "", "", err
	}
	if ref.Field != "" {
		var match fieldMatch
		if ref.IsCanonical() {
			// A canonical ref's field is an ID from 1Password even when it
			// is not 26 characters, and it names the field only in its
			// canonical section, as serving matches it; anything else could
			// describe another field than the one served.
			match, err = d.findCanonical(ref)
		} else {
			match, err = d.findField(ref.Section, ref.Field, manifest.IsID(ref.Section), manifest.IsFieldID(ref.Field))
		}
		field = match.label
		if err != nil {
			return "", "", "", err
		}
	}
	if (manifest.IsID(ref.Vault) && d.Vault.ID != ref.Vault) || (manifest.IsID(ref.Item) && d.ID != ref.Item) {
		return "", "", "", ErrNotFound
	}
	return d.Vault.Name, d.Title, field, nil
}

// ToIDRef rewrites op://<vault>/<item>[/<section>]/<field> by name into the
// same reference by ID. Built-in fields keep their fixed IDs (password,
// username, private_key, ...). The output is the canonical identity Resolve
// produces, so a field stored in a section always carries its section ID.
func (r Runner) ToIDRef(ctx context.Context, token []byte, nameRef string) (string, error) {
	ref, err := manifest.ParseRef(nameRef)
	if err != nil {
		return "", err
	}
	if err := checkSegments(ref.Vault, ref.Item, ref.Section, ref.Field); err != nil {
		return "", err
	}
	d, err := r.getItem(ctx, token, ref.Item, ref.Vault)
	if err != nil {
		return "", err
	}
	if d.Vault.ID == "" || d.ID == "" {
		return "", errors.New("op item get: response lacks vault or item ID")
	}
	// op item get takes an item ID or a title, so an ID-shaped segment can
	// name another item titled with it; as in resolve, a supplied ID must be
	// the ID 1Password returns.
	if (manifest.IsID(ref.Vault) && d.Vault.ID != ref.Vault) || (manifest.IsID(ref.Item) && d.ID != ref.Item) {
		return "", &refNotFoundError{"item not found: the item ID names no item"}
	}
	if ref.Field == "" {
		target := manifest.Ref{Vault: d.Vault.ID, Item: d.ID}
		if !target.IsCanonical() {
			return "", ErrUnusableID
		}
		return target.String(), nil
	}
	// The field is matched exactly as resolve matches it (a generated
	// section or field ID by ID only, a ref already in canonical form within
	// its canonical section), so ToIDRef accepts its own output and a stale
	// ID is not rewritten to a field labeled with it.
	cand := ref
	cand.Vault, cand.Item = d.Vault.ID, d.ID
	target, err := d.resolve(cand)
	if err != nil {
		return "", err
	}
	// A printed ref must fit what the socket accepts. Serving has no such
	// limit on the canonical form: a short ref to a field with a long
	// template ID resolves and is approved by that identity.
	if len(target.String()) > manifest.MaxRefBytes {
		return "", fmt.Errorf("%w: the ID form is longer than %d bytes; give the field a shorter ID", ErrUnusableID, manifest.MaxRefBytes)
	}
	return target.String(), nil
}

// Resolve verifies the returned vault and every supplied ID. It retains the
// actual field section so the approval identifies the precise field.
func (r Runner) Resolve(ctx context.Context, token []byte, ref manifest.Ref) (manifest.Ref, error) {
	out, errs := r.ResolveItem(ctx, token, []manifest.Ref{ref})
	return out[0], errs[0]
}

// ResolveItem resolves refs that share one vault and item with a single
// op item get. A lookup failure applies to every ref; a field failure only
// to its own ref.
func (r Runner) ResolveItem(ctx context.Context, token []byte, refs []manifest.Ref) ([]manifest.Ref, []error) {
	out, errs := make([]manifest.Ref, len(refs)), make([]error, len(refs))
	if len(refs) == 0 {
		return out, errs
	}
	for _, ref := range refs[1:] {
		if ref.Vault != refs[0].Vault || ref.Item != refs[0].Item {
			for i := range errs {
				errs[i] = errors.New("opcli: refs name different items")
			}
			return out, errs
		}
	}
	doc, err := r.getItem(ctx, token, refs[0].Item, refs[0].Vault)
	for i, ref := range refs {
		if err != nil {
			errs[i] = err
			continue
		}
		out[i], errs[i] = doc.resolve(ref)
	}
	return out, errs
}

func (doc *itemDoc) resolve(ref manifest.Ref) (manifest.Ref, error) {
	if doc.Vault.ID != ref.Vault || (manifest.IsID(ref.Item) && doc.ID != ref.Item) {
		return manifest.Ref{}, ErrNotFound
	}
	if ref.Field == "" {
		target := manifest.Ref{Vault: doc.Vault.ID, Item: doc.ID}
		if ref.Section != "" || !target.IsCanonical() {
			return manifest.Ref{}, ErrUnusableID
		}
		return target, nil
	}
	// A ref that is already a canonical identity names its field the way
	// serving does, so a field with the same ID in a section the ref does
	// not name (another canonical ref) does not make it ambiguous. Without a
	// field in its canonical section it is looked up as requested, which
	// finds a field in a generated-ID section by its ID alone.
	var match fieldMatch
	err := ErrNotFound
	if ref.IsCanonical() {
		match, err = doc.findCanonical(ref)
	}
	if err != nil {
		match, err = doc.findField(ref.Section, ref.Field, manifest.IsID(ref.Section), manifest.IsFieldID(ref.Field))
	}
	if err != nil {
		return manifest.Ref{}, err
	}
	// The field ID is the one 1Password returned, so a template-chosen ID
	// such as client-id is trusted; vault, item and a generated section ID
	// are 26-char IDs, and any other section is left out (canonSection).
	return doc.canonical(match)
}

// ReadVerified extracts the value from the same item response that proves
// the IDs. op read's name-or-ID resolver could otherwise follow a replacement
// name after the broker verified the requested IDs.
func (r Runner) ReadVerified(ctx context.Context, token []byte, target manifest.Ref) ([]byte, error) {
	values, errs := r.ReadVerifiedItem(ctx, token, []manifest.Ref{target})
	return values[0], errs[0]
}

// ReadVerifiedItem is ReadVerified for targets that share one vault and
// item, with a single op item get. A lookup failure applies to every
// target; a field failure only to its own.
func (r Runner) ReadVerifiedItem(ctx context.Context, token []byte, targets []manifest.Ref) ([][]byte, []error) {
	values, errs := make([][]byte, len(targets)), make([]error, len(targets))
	fail := func(err error) ([][]byte, []error) {
		for i := range errs {
			clear(values[i])
			values[i], errs[i] = nil, err
		}
		return values, errs
	}
	if len(targets) == 0 {
		return values, errs
	}
	for _, t := range targets {
		if !t.IsCanonical() || t.Field == "" {
			return fail(ErrNotFound)
		}
		if t.Vault != targets[0].Vault || t.Item != targets[0].Item {
			return fail(errors.New("opcli: refs name different items"))
		}
	}
	out, err := r.itemJSON(ctx, token, targets[0].Item, targets[0].Vault, true)
	if err != nil {
		return fail(err)
	}
	defer clear(out)
	doc, err := decodeItem(out)
	if err != nil {
		return fail(err)
	}
	if doc.ID != targets[0].Item || doc.Vault.ID != targets[0].Vault {
		return fail(ErrNotFound)
	}
	var raw struct {
		Fields []struct{ Value json.RawMessage }
	}
	err = json.Unmarshal(out, &raw)
	defer func() {
		for _, field := range raw.Fields {
			clear(field.Value)
		}
	}()
	if err != nil || len(raw.Fields) != len(doc.Fields) {
		return fail(errors.New("op item get: invalid field values"))
	}
	for i, target := range targets {
		match, err := doc.findCanonical(target)
		if errors.Is(err, ErrNotPinned) {
			err = ErrNotFound
		}
		if err != nil {
			errs[i] = err
			continue
		}
		var value *string
		if v := raw.Fields[match.index].Value; len(v) != 0 && json.Unmarshal(v, &value) != nil {
			errs[i] = errors.New("op item get: invalid field value")
			continue
		}
		if value == nil {
			errs[i] = ErrNotFound
			continue
		}
		values[i] = []byte(*value)
	}
	return values, errs
}
