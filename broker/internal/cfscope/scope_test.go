package cfscope_test

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/cfapi"
	"github.com/dszp/agent-gate/broker/internal/cfscope"
)

const acct = "0123456789abcdef0123456789abcdef"
const acct2 = "fedcba9876543210fedcba9876543210"

func mustParse(t *testing.T, raw string) cfscope.Scope {
	t.Helper()
	s, err := cfscope.Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse(%s): %v", raw, err)
	}
	return s
}

func wantWord(t *testing.T, err error, word string) *cfscope.Error {
	t.Helper()
	var e *cfscope.Error
	if !errors.As(err, &e) {
		t.Fatalf("want *cfscope.Error %q, got %v", word, err)
	}
	if e.Word != word {
		t.Fatalf("word = %q (%s), want %q", e.Word, e.Detail, word)
	}
	return e
}

func TestParseFlatAndAccounts(t *testing.T) {
	flat := mustParse(t, `{"minter":"main","account_id":"`+acct+`","workers":{"api":["Workers Editor"]},"account":["Zone Read"]}`)
	wrapped := mustParse(t, `{"minter":"main","accounts":[{"account_id":"`+acct+`","workers":{"api":["Workers Editor"]},"account":["Zone Read"]}]}`)
	if !reflect.DeepEqual(flat, wrapped) {
		t.Fatalf("flat %+v != wrapped %+v", flat, wrapped)
	}
	if len(flat.Accounts) != 1 || flat.Minter != "main" || flat.Accounts[0].Workers["api"][0] != "Workers Editor" {
		t.Fatalf("flat parsed wrong: %+v", flat)
	}
	two := mustParse(t, `{"accounts":[{"account_id":"`+acct+`","account":["Zone Read"]},{"account_id":"`+acct2+`","all_zones":["DNS Write"]}]}`)
	if len(two.Accounts) != 2 || two.Accounts[1].AllZones[0] != "DNS Write" {
		t.Fatalf("two-account form wrong: %+v", two)
	}
}

func TestCanonicalStable(t *testing.T) {
	a := mustParse(t, `{"account_id":"`+acct+`","workers":{"b":["Workers Editor","Zone Read","Zone Read"],"a":["Zone Read"]},"zones":{"z.example":["DNS Write","Zone Read"]}}`)
	b := mustParse(t, `{"zones":{"z.example":["Zone Read","DNS Write","DNS Write"]},"workers":{"a":["Zone Read"],"b":["Zone Read","Workers Editor"]},"account_id":"`+acct+`"}`)
	if !bytes.Equal(a.Canonical(), b.Canonical()) {
		t.Fatalf("canonical differs:\n%s\n%s", a.Canonical(), b.Canonical())
	}
	if a.Digest() != b.Digest() || len(a.Digest()) != 64 {
		t.Fatalf("digest differs or malformed: %s %s", a.Digest(), b.Digest())
	}
	// One account serialises flat, and the canonical form parses back to itself.
	if bytes.Contains(a.Canonical(), []byte(`"accounts"`)) {
		t.Fatalf("one account must be flat: %s", a.Canonical())
	}
	back := mustParse(t, string(a.Canonical()))
	if !bytes.Equal(back.Canonical(), a.Canonical()) {
		t.Fatalf("canonical not a fixed point: %s", back.Canonical())
	}
	// Two accounts in either order are the same scope.
	x := mustParse(t, `{"accounts":[{"account_id":"`+acct+`","account":["Zone Read"]},{"account_id":"`+acct2+`","account":["DNS Write"]}]}`)
	y := mustParse(t, `{"accounts":[{"account_id":"`+acct2+`","account":["DNS Write"]},{"account_id":"`+acct+`","account":["Zone Read"]}]}`)
	if x.Digest() != y.Digest() {
		t.Fatal("account order changed the digest")
	}
	// A different scope has a different digest.
	c := mustParse(t, `{"account_id":"`+acct+`","account":["Zone Read"]}`)
	if c.Digest() == a.Digest() {
		t.Fatal("different scopes share a digest")
	}
}

func TestParseRejects(t *testing.T) {
	many := make([]string, 65)
	for i := range many {
		many[i] = `"Group ` + strings.Repeat("x", i%5) + string(rune('a'+i%26)) + string(rune('a'+i/26)) + `"`
	}
	base := `{"account":["Zone Read"]}`
	pad := base + strings.Repeat(" ", 16*1024+1-len(base))
	cases := map[string]string{
		"unknown key":           `{"account":["Zone Read"],"extra":1}`,
		"unknown nested key":    `{"accounts":[{"account":["Zone Read"],"extra":1}]}`,
		"bad worker name":       `{"workers":{"Bad Name":["Workers Editor"]}}`,
		"worker leading dash":   `{"workers":{"-a":["Workers Editor"]}}`,
		"64 char worker":        `{"workers":{"` + strings.Repeat("a", 64) + `":["Workers Editor"]}}`,
		"65 groups":             `{"account":[` + strings.Join(many, ",") + `]}`,
		"16KiB+1":               pad,
		"empty scope":           `{}`,
		"empty lists":           `{"account":[],"workers":{}}`,
		"worker without groups": `{"workers":{"api":[]}}`,
		"upper zone":            `{"zones":{"Z.Example":["Zone Read"]}}`,
		"bad account id":        `{"account_id":"nothex","account":["Zone Read"]}`,
		"control char in group": `{"account":["Zone\tRead"]}`,
		"101 char group":        `{"account":["` + strings.Repeat("g", 101) + `"]}`,
		"empty group":           `{"account":["  "]}`,
		"flat and accounts":     `{"account":["Zone Read"],"accounts":[{"account":["Zone Read"]}]}`,
		"two accounts no ids":   `{"accounts":[{"account":["Zone Read"]},{"account":["DNS Write"]}]}`,
		"duplicate account ids": `{"accounts":[{"account_id":"` + acct + `","account":["Zone Read"]},{"account_id":"` + acct + `","account":["DNS Write"]}]}`,
		"not json":              `nope`,
		"trailing data":         `{"account":["Zone Read"]} {}`,
	}
	if len(pad) != 16*1024+1 {
		t.Fatalf("pad is %d bytes", len(pad))
	}
	// Exactly 16 KiB of the same document is fine.
	mustParse(t, base+strings.Repeat(" ", 16*1024-len(base)))
	for name, raw := range cases {
		_, err := cfscope.Parse([]byte(raw))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		var e *cfscope.Error
		if !errors.As(err, &e) || e.Word != "bad_request" {
			t.Errorf("%s: want bad_request, got %v", name, err)
		}
	}
	// 64 groups and 64 resources are the edge that is allowed.
	ok := make([]string, 64)
	for i := range ok {
		ok[i] = `"G` + string(rune('a'+i%26)) + string(rune('a'+i/26)) + `"`
	}
	mustParse(t, `{"account":[`+strings.Join(ok, ",")+`]}`)
}

func TestParseResourceLimit(t *testing.T) {
	var ws []string
	for i := 0; i < 65; i++ {
		ws = append(ws, `"w`+string(rune('a'+i%26))+string(rune('a'+i/26))+`":["Zone Read"]`)
	}
	// 65 workers is 65 groups and 65 resources; 64 is the most allowed.
	_, err := cfscope.Parse([]byte(`{"workers":{` + strings.Join(ws, ",") + `}}`))
	wantWord(t, err, "bad_request")
	_, err = cfscope.Parse([]byte(`{"workers":{` + strings.Join(ws[:64], ",") + `}}`))
	if err != nil {
		t.Fatalf("64 workers refused: %v", err)
	}
}

func TestForProject(t *testing.T) {
	s := mustParse(t, `{"account":["Zone Read"]}`)
	id, err := s.ForProject(cfapi.KindAccount, acct)
	if err != nil || id != acct {
		t.Fatalf("account minter, no account_id: %q %v", id, err)
	}
	withID := mustParse(t, `{"account_id":"`+acct+`","account":["Zone Read"]}`)
	if id, err := withID.ForProject(cfapi.KindAccount, acct); err != nil || id != acct {
		t.Fatalf("matching id: %q %v", id, err)
	}
	other := mustParse(t, `{"account_id":"`+acct2+`","account":["Zone Read"]}`)
	_, err = other.ForProject(cfapi.KindAccount, acct)
	wantWord(t, err, "scope_unsupported")

	_, err = s.ForProject(cfapi.KindUser, "")
	e := wantWord(t, err, "bad_request")
	if e.Detail != "a user minter's project scope needs account_id" {
		t.Fatalf("detail = %q", e.Detail)
	}
	if id, err := other.ForProject(cfapi.KindUser, ""); err != nil || id != acct2 {
		t.Fatalf("user minter with account_id: %q %v", id, err)
	}

	two := mustParse(t, `{"accounts":[{"account_id":"`+acct+`","account":["Zone Read"]},{"account_id":"`+acct2+`","account":["Zone Read"]}]}`)
	_, err = two.ForProject(cfapi.KindAccount, acct)
	e = wantWord(t, err, "bad_request")
	if e.Detail != "a project scope names exactly one account" {
		t.Fatalf("detail = %q", e.Detail)
	}
}

func TestErrorString(t *testing.T) {
	e := &cfscope.Error{Word: "scope_denied", Detail: "x"}
	if !strings.Contains(e.Error(), "scope_denied") || !strings.Contains(e.Error(), "x") {
		t.Fatalf("Error() = %q", e.Error())
	}
}

func TestRefsListsEveryReference(t *testing.T) {
	s := mustParse(t, `{"accounts":[{"account_id":"`+acct+`","account":["A"],"all_zones":["B"],"workers":{"w":["C","C"]},"zones":{"z.example":["D"]}},{"account_id":"`+acct2+`","account":["E"]}]}`)
	got := s.Refs()
	for _, want := range []string{"A", "B", "C", "D", "E"} {
		if !slicesContains(got, want) {
			t.Errorf("Refs() = %v, missing %q", got, want)
		}
	}
}

func slicesContains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func TestKnownName(t *testing.T) {
	for ref, want := range map[string]bool{
		"Workers Editor":            true,
		"  workers   routes write ": true,
		"Zone Read":                 true,
		"pg-workers-editor":         false,
		"Workers KV Storage Write":  false,
		"":                          false,
	} {
		if got := cfscope.KnownName(ref); got != want {
			t.Errorf("KnownName(%q) = %v, want %v", ref, got, want)
		}
	}
}

func TestForChange(t *testing.T) {
	parse := func(raw string) cfscope.Scope {
		t.Helper()
		s, err := cfscope.Parse([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	flat := `{"zones":{"example.test":["DNS Write"]}}`
	two := `{"accounts":[{"account_id":"` + acct + `","account":["Workers Editor"]},{"account_id":"` + acct2 + `","account":["Workers Editor"]}]}`
	// An account minter fills in its own account and refuses any other.
	s, err := parse(flat).ForChange(cfapi.KindAccount, acct)
	if err != nil || len(s.Accounts) != 1 || s.Accounts[0].AccountID != acct {
		t.Fatalf("account minter: %+v %v", s, err)
	}
	for _, raw := range []string{two, `{"account_id":"` + acct2 + `","account":["Workers Editor"]}`} {
		if _, err := parse(raw).ForChange(cfapi.KindAccount, acct); wordOf(err) != cfscope.WordUnsupported {
			t.Errorf("%s: %v", raw, err)
		}
	}
	// A user minter needs every account named, and may span several.
	if _, err := parse(flat).ForChange(cfapi.KindUser, ""); wordOf(err) != cfscope.WordBadRequest {
		t.Errorf("user minter without account_id: %v", err)
	}
	if s, err := parse(two).ForChange(cfapi.KindUser, ""); err != nil || len(s.Accounts) != 2 {
		t.Errorf("user minter, two accounts: %+v %v", s, err)
	}
	// The input is not changed.
	in := parse(flat)
	_, _ = in.ForChange(cfapi.KindAccount, acct)
	if in.Accounts[0].AccountID != "" {
		t.Error("ForChange changed its receiver")
	}
}

func TestChangeDigest(t *testing.T) {
	c := []byte(`{"minter":"main"}`)
	base := cfscope.ChangeDigest(c, "main", 2*time.Hour)
	if len(base) != 64 {
		t.Fatalf("digest %q", base)
	}
	for name, d := range map[string]string{
		"scope":  cfscope.ChangeDigest([]byte(`{"minter":"main2"}`), "main", 2*time.Hour),
		"minter": cfscope.ChangeDigest(c, "other", 2*time.Hour),
		"hours":  cfscope.ChangeDigest(c, "main", 3*time.Hour),
	} {
		if d == base {
			t.Errorf("%s does not change the digest", name)
		}
	}
}

func wordOf(err error) string {
	var e *cfscope.Error
	if errors.As(err, &e) {
		return e.Word
	}
	return ""
}
