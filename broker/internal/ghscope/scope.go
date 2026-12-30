// Package ghscope is the pure side of minted GitHub App installation tokens:
// it parses a scope, refuses the permissions no request may hold, and turns a
// scope into a token request. It does no network I/O.
package ghscope

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dszp/agent-gate/broker/internal/ghapi"
)

// Failure words. They are the broker's wire words for a refused scope.
const (
	WordDenied     = "scope_denied"
	WordBadRequest = "bad_request"
)

// Marks on a Line that the page calls out.
const (
	MarkPerChange = "per-change"
	MarkManyRepos = "many-repos"
)

// SummaryMax bounds Summary, in bytes.
const SummaryMax = 300

const (
	maxRaw         = 64 * 1024 // room for MaxRepos names of full length
	MaxRepos       = 500       // GitHub's limit for one token
	maxPermissions = 64
	manyRepos      = 10

	levelRead  = "read"
	levelWrite = "write"
)

var (
	repoRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	permRe = regexp.MustCompile(`^[A-Za-z_]{1,64}$`)
)

// Error is a refusal with a failure word the caller maps to an exit code.
type Error struct{ Word, Detail string }

func (e *Error) Error() string { return e.Word + ": " + e.Detail }

func badf(format string, a ...any) *Error {
	return &Error{Word: WordBadRequest, Detail: fmt.Sprintf(format, a...)}
}

func deniedf(format string, a ...any) *Error {
	return &Error{Word: WordDenied, Detail: fmt.Sprintf(format, a...)}
}

// Scope is a request for a token: repositories by bare name, within the
// minter's account, and the level held on each permission.
type Scope struct {
	Minter       string            `json:"minter,omitempty"`
	Repositories []string          `json:"repositories"`
	Permissions  map[string]string `json:"permissions"`
}

// Parse reads a scope from JSON. It refuses unknown keys, bad names and
// levels, an empty scope and anything over the size and count limits, all as
// bad_request. Whether a permission may be held is ForProject's and
// ForChange's question.
func Parse(raw []byte) (Scope, error) {
	var s Scope
	if len(raw) > maxRaw {
		return s, badf("scope is larger than %d bytes", maxRaw)
	}
	if err := s.UnmarshalJSON(raw); err != nil {
		return Scope{}, err
	}
	return s, nil
}

// UnmarshalJSON validates the result and lower-cases permission names.
func (s *Scope) UnmarshalJSON(raw []byte) error {
	type wire Scope // no methods, so decoding does not come back here
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var w wire
	if err := dec.Decode(&w); err != nil {
		return badf("scope is not valid: %v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return badf("scope has data after the JSON value")
	}
	if k, ok := repeatedKey(json.NewDecoder(bytes.NewReader(raw))); ok {
		return badf("key %q appears twice", k)
	}
	out := Scope(w)
	if err := out.validate(); err != nil {
		return err
	}
	out.Permissions = lowerKeys(out.Permissions)
	*s = out
	return nil
}

// repeatedKey reads one JSON value, already known to be well formed, and
// returns a key that some object in it holds twice. Decoding keeps only one of
// them without saying so. Keys are compared without regard to case, as the
// decoder matches them to fields.
func repeatedKey(dec *json.Decoder) (string, bool) {
	tok, _ := dec.Token()
	d, ok := tok.(json.Delim)
	if !ok {
		return "", false
	}
	seen := map[string]bool{}
	for dec.More() {
		if d == '{' {
			t, _ := dec.Token()
			k, _ := t.(string)
			f := strings.ToLower(strings.ToUpper(k))
			if seen[f] {
				return k, true
			}
			seen[f] = true
		}
		if k, ok := repeatedKey(dec); ok {
			return k, true
		}
	}
	dec.Token() // the closing delimiter
	return "", false
}

func lowerKeys(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[strings.ToLower(k)] = v
	}
	return out
}

func (s Scope) validate() error {
	switch {
	case len(s.Repositories) == 0:
		return badf("scope names no repositories")
	case len(s.Repositories) > MaxRepos:
		return badf("scope names %d repositories; the limit is %d", len(s.Repositories), MaxRepos)
	case len(s.Permissions) == 0:
		return badf("scope grants nothing")
	case len(s.Permissions) > maxPermissions:
		return badf("scope names %d permissions; the limit is %d", len(s.Permissions), maxPermissions)
	}
	repos := map[string]bool{}
	for _, r := range s.Repositories {
		if !repoRe.MatchString(r) || r == "." || r == ".." {
			return badf("repository %q is not a bare repository name", r)
		}
		k := strings.ToLower(r)
		if repos[k] {
			return badf("repository %q appears twice", r)
		}
		repos[k] = true
	}
	perms := map[string]bool{}
	for _, name := range slices.Sorted(maps.Keys(s.Permissions)) {
		if !permRe.MatchString(name) {
			return badf("permission name %q is not valid", name)
		}
		k, level := strings.ToLower(name), s.Permissions[name]
		if perms[k] {
			return badf("permission %q appears twice", k)
		}
		perms[k] = true
		switch {
		case level != levelRead && level != levelWrite:
			return badf("permission %q: level %q is not read or write", k, level)
		case k == "workflows" && level != levelWrite:
			return badf("permission \"workflows\" has only the level write")
		case k == "metadata" && level != levelRead:
			return badf("permission \"metadata\" may only be read")
		}
	}
	return nil
}

// ForProject reports whether a project scope may hold s.
func (s Scope) ForProject() error {
	if err := s.ForChange(); err != nil {
		return err
	}
	p := s.canon().Permissions
	for _, name := range slices.Sorted(maps.Keys(p)) {
		if perChange(name, p[name]) {
			return deniedf("permission %q at %s can't be in a project scope; use a per-change request", name, p[name])
		}
	}
	return nil
}

// ForChange reports whether a per-change request may hold s.
func (s Scope) ForChange() error {
	if err := s.validate(); err != nil {
		return err
	}
	names := slices.Sorted(maps.Keys(s.canon().Permissions))
	for _, name := range names {
		if ClassOf(name) == Never {
			return deniedf("permission %q is never granted", name)
		}
	}
	for _, name := range names {
		if ClassOf(name) == Unknown {
			return deniedf("permission %q is not on the allowed list", name)
		}
	}
	return nil
}

// canon returns a copy with names lower-cased and repositories sorted. It
// never aliases s. GitHub matches repository names without regard to case.
func (s Scope) canon() Scope {
	repos := make([]string, len(s.Repositories))
	for i, r := range s.Repositories {
		repos[i] = strings.ToLower(r)
	}
	slices.Sort(repos)
	return Scope{Minter: s.Minter, Repositories: slices.Compact(repos), Permissions: lowerKeys(s.Permissions)}
}

// Canonical is the one byte form of a scope: lower-case names, sorted.
func (s Scope) Canonical() []byte {
	b, err := json.Marshal(s.canon()) // map keys are marshalled sorted
	if err != nil {                   // strings only; cannot fail
		panic("ghscope: canonical: " + err.Error())
	}
	return b
}

// Digest is the hex SHA-256 of Canonical.
func (s Scope) Digest() string {
	sum := sha256.Sum256(s.Canonical())
	return hex.EncodeToString(sum[:])
}

// ChangeDigest names one per-change request: its canonical scope, the minter
// and the window. A request that differs in any of the three is
// a different request.
func ChangeDigest(canonical []byte, minter string, window time.Duration) string {
	sum := sha256.Sum256(fmt.Appendf(bytes.Clone(canonical), "\n%s\n%d", minter, window))
	return hex.EncodeToString(sum[:])
}

// Covers reports whether s names repo.
func (s Scope) Covers(repo string) bool {
	return slices.ContainsFunc(s.Repositories, func(r string) bool { return strings.EqualFold(r, repo) })
}

// Spec is the token request for s. GitHub requires metadata: read.
func (s Scope) Spec() ghapi.TokenSpec {
	c := s.canon()
	c.Permissions["metadata"] = levelRead
	return ghapi.TokenSpec{Repositories: c.Repositories, Permissions: c.Permissions}
}

// Line is one line of a scope as the page shows it.
type Line struct {
	Text string
	Mark string // "", MarkPerChange or MarkManyRepos
}

// Lines describes a scope for display: the repository count when it is large,
// then each permission, then each repository. That order means Summary's cut
// loses repository names before anything else.
func Lines(s Scope) []Line {
	c := s.canon()
	var out []Line
	if n := len(c.Repositories); n > manyRepos {
		out = append(out, Line{Text: fmt.Sprintf("%d repositories", n), Mark: MarkManyRepos})
	}
	for _, name := range slices.Sorted(maps.Keys(c.Permissions)) {
		l := Line{Text: name + ": " + c.Permissions[name]}
		if perChange(name, c.Permissions[name]) {
			l.Mark = MarkPerChange
		}
		out = append(out, l)
	}
	for _, r := range c.Repositories {
		out = append(out, Line{Text: "repository " + r})
	}
	return out
}

// Summary is lines on one line, at most SummaryMax bytes.
func Summary(lines []Line) string {
	parts := make([]string, len(lines))
	for i, l := range lines {
		parts[i] = l.Text
	}
	s := strings.Join(parts, "; ")
	if len(s) <= SummaryMax {
		return s
	}
	const more = "…"
	n := SummaryMax - len(more)
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + more
}
