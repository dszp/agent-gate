package ghscope_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/ghapi"
	"github.com/dszp/agent-gate/broker/internal/ghscope"
)

func mustParse(t *testing.T, raw string) ghscope.Scope {
	t.Helper()
	s, err := ghscope.Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse(%s): %v", raw, err)
	}
	return s
}

func wantWord(t *testing.T, label string, err error, word string) *ghscope.Error {
	t.Helper()
	var e *ghscope.Error
	if !errors.As(err, &e) {
		t.Fatalf("%s: want *ghscope.Error %q, got %v", label, word, err)
	}
	if e.Word != word {
		t.Fatalf("%s: word = %q (%s), want %q", label, e.Word, e.Detail, word)
	}
	return e
}

func scopeJSON(repos []string, perms map[string]string) string {
	b, err := json.Marshal(map[string]any{"repositories": repos, "permissions": perms})
	if err != nil {
		panic(err)
	}
	return string(b)
}

func repoNames(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("repo-%03d", i)
	}
	return out
}

func TestParseValid(t *testing.T) {
	s := mustParse(t, `{"minter":"main","repositories":["Repo-A",".github"],"permissions":{"contents":"write","metadata":"read","workflows":"write"}}`)
	want := ghscope.Scope{
		Minter:       "main",
		Repositories: []string{"Repo-A", ".github"},
		Permissions:  map[string]string{"contents": "write", "metadata": "read", "workflows": "write"},
	}
	if !reflect.DeepEqual(s, want) {
		t.Fatalf("got %+v, want %+v", s, want)
	}
	// the minter is optional, and 500 repositories is the limit, not over it
	mustParse(t, scopeJSON(repoNames(500), map[string]string{"contents": "read"}))
}

func TestParseRejects(t *testing.T) {
	perms := map[string]string{"contents": "read"}
	one := []string{"repo-a"}
	for label, raw := range map[string]string{
		"empty input":          ``,
		"not an object":        `[]`,
		"null":                 `null`,
		"no repos":             scopeJSON([]string{}, perms),
		"501 repos":            scopeJSON(repoNames(501), perms),
		"dotdot path":          scopeJSON([]string{"../x"}, perms),
		"owner slash":          scopeJSON([]string{"example-org/repo-a"}, perms),
		"dot":                  scopeJSON([]string{"."}, perms),
		"dotdot":               scopeJSON([]string{".."}, perms),
		"empty repo":           scopeJSON([]string{""}, perms),
		"long repo":            scopeJSON([]string{strings.Repeat("a", 101)}, perms),
		"newline in repo":      scopeJSON([]string{"repo-a\n"}, perms),
		"duplicate repo":       scopeJSON([]string{"repo-a", "Repo-A"}, perms),
		"no permissions":       scopeJSON(one, map[string]string{}),
		"level admin":          scopeJSON(one, map[string]string{"contents": "admin"}),
		"level empty":          scopeJSON(one, map[string]string{"contents": ""}),
		"level case":           scopeJSON(one, map[string]string{"contents": "Write"}),
		"workflows read":       scopeJSON(one, map[string]string{"workflows": "read"}),
		"metadata write":       scopeJSON(one, map[string]string{"metadata": "write"}),
		"bad permission name":  scopeJSON(one, map[string]string{"con tents": "read"}),
		"exact duplicate perm": `{"repositories":["repo-a"],"permissions":{"contents":"write","contents":"read"}}`,
		"permissions twice":    `{"repositories":["repo-a"],"permissions":{"contents":"write"},"permissions":{"issues":"read"}}`,
		"repositories twice":   `{"repositories":["repo-a"],"Repositories":["repo-b"],"permissions":{"contents":"read"}}`,
		"duplicate permission": scopeJSON(one, map[string]string{"contents": "read", "Contents": "write"}),
		"unknown key":          `{"repositories":["repo-a"],"permissions":{"contents":"read"},"owner":"example-org"}`,
		"trailing data":        scopeJSON(one, perms) + `{}`,
		"too large":            scopeJSON(one, perms) + strings.Repeat(" ", 70*1024),
	} {
		_, err := ghscope.Parse([]byte(raw))
		if err == nil {
			t.Errorf("%s: Parse accepted it", label)
			continue
		}
		wantWord(t, label, err, ghscope.WordBadRequest)
	}
}

func TestUnmarshalValidates(t *testing.T) {
	var s ghscope.Scope
	wantWord(t, "embedded", json.Unmarshal([]byte(`{"repositories":[],"permissions":{}}`), &s), ghscope.WordBadRequest)
}

func TestForProjectRefusesChangeOnly(t *testing.T) {
	for perm, level := range map[string]string{
		"workflows": "write", "environments": "read", "actions": "write",
	} {
		s := mustParse(t, scopeJSON([]string{"repo-a"}, map[string]string{"contents": "write", perm: level}))
		e := wantWord(t, perm, s.ForProject(), ghscope.WordDenied)
		if !strings.Contains(e.Detail, perm) || !strings.Contains(e.Detail, "per-change") {
			t.Errorf("%s: detail %q should name the permission and say per-change", perm, e.Detail)
		}
		if err := s.ForChange(); err != nil {
			t.Errorf("%s: ForChange: %v", perm, err)
		}
	}
}

func TestProjectAllows(t *testing.T) {
	s := mustParse(t, scopeJSON([]string{"repo-a"}, map[string]string{
		"contents": "write", "pull_requests": "write", "issues": "write", "checks": "read",
		"statuses": "read", "deployments": "write", "metadata": "read", "actions": "read",
	}))
	if err := s.ForProject(); err != nil {
		t.Errorf("ForProject: %v", err)
	}
	if err := s.ForChange(); err != nil {
		t.Errorf("ForChange: %v", err)
	}
}

func TestNeverRefusedEverywhere(t *testing.T) {
	for _, perm := range []string{"administration", "secrets", "members", "team_discussions", "organization_secrets", "pages", "repository_hooks"} {
		// actions sorts before most of these: the refusal must still name the
		// permission that no kind of request can hold.
		s := mustParse(t, scopeJSON([]string{"repo-a"}, map[string]string{"actions": "write", perm: "read"}))
		for label, err := range map[string]error{"project": s.ForProject(), "change": s.ForChange()} {
			e := wantWord(t, perm+" "+label, err, ghscope.WordDenied)
			if !strings.Contains(e.Detail, perm) {
				t.Errorf("%s %s: detail %q does not name it", perm, label, e.Detail)
			}
		}
	}
}

func TestForRefusesInvalidScope(t *testing.T) {
	var s ghscope.Scope
	wantWord(t, "project", s.ForProject(), ghscope.WordBadRequest)
	wantWord(t, "change", s.ForChange(), ghscope.WordBadRequest)
}

func TestDigestStable(t *testing.T) {
	a := mustParse(t, `{"minter":"main","repositories":["repo-b","Repo-A"],"permissions":{"pull_requests":"write","contents":"write"}}`)
	b := mustParse(t, `{"permissions":{"Contents":"write","pull_requests":"write"},"repositories":["repo-a","REPO-B"],"minter":"main"}`)
	const canon = `{"minter":"main","repositories":["repo-a","repo-b"],"permissions":{"contents":"write","pull_requests":"write"}}`
	for label, s := range map[string]ghscope.Scope{"a": a, "b": b} {
		if got := string(s.Canonical()); got != canon {
			t.Errorf("%s: canonical = %s, want %s", label, got, canon)
		}
	}
	if a.Digest() != b.Digest() || len(a.Digest()) != 64 {
		t.Errorf("digests: %s %s", a.Digest(), b.Digest())
	}
	if a.Repositories[0] != "repo-b" {
		t.Error("Canonical reordered the scope's own slice")
	}
	c := mustParse(t, `{"minter":"main","repositories":["repo-b","Repo-A"],"permissions":{"pull_requests":"read","contents":"write"}}`)
	if c.Digest() == a.Digest() {
		t.Error("a level change did not change the digest")
	}
}

func TestChangeDigest(t *testing.T) {
	c := mustParse(t, scopeJSON([]string{"repo-a"}, map[string]string{"contents": "read"})).Canonical()
	base := ghscope.ChangeDigest(c, "main", 2*time.Hour)
	if len(base) != 64 || base != ghscope.ChangeDigest(c, "main", 2*time.Hour) {
		t.Fatalf("not a stable hex digest: %q", base)
	}
	if base == ghscope.ChangeDigest(c, "other", 2*time.Hour) || base == ghscope.ChangeDigest(c, "main", 3*time.Hour) {
		t.Error("minter and window must change the digest")
	}
	if ghscope.ChangeDigest(c, "main", 2*time.Hour) == ghscope.ChangeDigest(c, "main", 2*time.Hour+30*time.Minute) {
		t.Error("two windows inside the same hour share a digest")
	}
	before := string(c)
	ghscope.ChangeDigest(c[:len(c):cap(c)], "main", time.Hour)
	if string(c) != before {
		t.Error("ChangeDigest modified its input")
	}
}

func TestRepoMatchCaseInsensitive(t *testing.T) {
	s := mustParse(t, scopeJSON([]string{"repo-a"}, map[string]string{"contents": "read"}))
	if !s.Covers("Repo-A") {
		t.Error(`Covers("Repo-A") = false`)
	}
	for _, r := range []string{"repo-b", "repo", "example-org/repo-a", ""} {
		if s.Covers(r) {
			t.Errorf("Covers(%q) = true", r)
		}
	}
}

func TestSpecAddsMetadata(t *testing.T) {
	s := mustParse(t, scopeJSON([]string{"Repo-B", "repo-a"}, map[string]string{"contents": "write"}))
	want := ghapi.TokenSpec{
		Repositories: []string{"repo-a", "repo-b"},
		Permissions:  map[string]string{"contents": "write", "metadata": "read"},
	}
	if got := s.Spec(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Spec = %+v, want %+v", got, want)
	}
	if _, ok := s.Permissions["metadata"]; ok {
		t.Error("Spec added metadata to the scope itself")
	}
}

func TestLines(t *testing.T) {
	s := mustParse(t, scopeJSON([]string{"repo-b", "repo-a"}, map[string]string{
		"contents": "write", "workflows": "write", "actions": "read",
	}))
	want := []ghscope.Line{
		{Text: "actions: read"},
		{Text: "contents: write"},
		{Text: "workflows: write", Mark: ghscope.MarkPerChange},
		{Text: "repository repo-a"},
		{Text: "repository repo-b"},
	}
	got := ghscope.Lines(s)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Lines = %+v, want %+v", got, want)
	}
	const sum = "actions: read; contents: write; workflows: write; repository repo-a; repository repo-b"
	if g := ghscope.Summary(got); g != sum {
		t.Errorf("Summary = %q", g)
	}
	w := ghscope.Lines(mustParse(t, scopeJSON([]string{"repo-a"}, map[string]string{"actions": "write"})))
	if w[0] != (ghscope.Line{Text: "actions: write", Mark: ghscope.MarkPerChange}) {
		t.Errorf("actions write: %+v", w[0])
	}
}

func TestLinesManyRepos(t *testing.T) {
	perms := map[string]string{"contents": "write", "workflows": "write"}
	for _, l := range ghscope.Lines(mustParse(t, scopeJSON(repoNames(10), perms))) {
		if l.Mark == ghscope.MarkManyRepos {
			t.Errorf("10 repositories marked: %+v", l)
		}
	}
	lines := ghscope.Lines(mustParse(t, scopeJSON(repoNames(11), perms)))
	if lines[0] != (ghscope.Line{Text: "11 repositories", Mark: ghscope.MarkManyRepos}) {
		t.Errorf("first line = %+v", lines[0])
	}
	// The cut drops repository names, never the count or a permission.
	sum := ghscope.Summary(ghscope.Lines(mustParse(t, scopeJSON(repoNames(500), perms))))
	if len(sum) > 300 || !strings.HasPrefix(sum, "500 repositories; contents: write; workflows: write; ") || !strings.HasSuffix(sum, "…") {
		t.Errorf("Summary (%d bytes) = %q", len(sum), sum)
	}
}
