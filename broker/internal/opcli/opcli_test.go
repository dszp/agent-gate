package opcli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/manifest"
)

// fixture builds a Runner wired to testdata/fake-op with a private response
// dir and log.
type fixture struct {
	t   *testing.T
	dir string
	log string
	r   Runner
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	bin, err := filepath.Abs("testdata/fake-op")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	f := &fixture{t: t, dir: dir, log: filepath.Join(dir, "log")}
	f.r = Runner{
		Bin:     bin,
		Timeout: 5 * time.Second,
		Home:    filepath.Join(dir, "ophome"),
		extraEnv: []string{
			"FAKE_OP_LOG=" + f.log,
			"FAKE_OP_DIR=" + dir,
		},
	}
	return f
}

func (f *fixture) put(name, body string) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.dir, name), []byte(body), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) logText() string {
	b, _ := os.ReadFile(f.log)
	return string(b)
}

func TestTokenOnlyInEnv(t *testing.T) {
	t.Setenv("SECRET_PARENT_VAR", "leak-me")
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "ops_parentenvtoken1234")
	f := newFixture(t)
	f.put("vault-list.json", `[]`)
	token := []byte("ops_FAKETOKENabcdef0123456789")

	if _, err := f.r.Run(context.Background(), token, []string{"vault", "list", "--format", "json"}, nil); err != nil {
		t.Fatal(err)
	}
	log := f.logText()
	argv := log[:strings.Index(log, "\n")]
	if strings.Contains(argv, string(token)) || strings.Contains(argv, "ops_") {
		t.Errorf("token reached argv: %q", argv)
	}
	if !strings.Contains(log, "TOKEN_VALUE="+string(token)+"\n") {
		t.Errorf("child did not receive the token in env:\n%s", log)
	}
	if strings.Contains(log, "ops_parentenvtoken1234") || strings.Contains(log, "SECRET_PARENT_VAR") {
		t.Errorf("parent environment leaked to child:\n%s", log)
	}
	for _, want := range []string{
		"HOME=" + f.r.Home + "\n",
		"PATH=/usr/bin:/bin\n",
		"OP_CACHE=false\n",
		"OP_BIOMETRIC_UNLOCK_ENABLED=false\n",
		"LANG=C.UTF-8\n",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("child env missing %q", want)
		}
	}
	// Names the shell itself adds (PWD, SHLVL, _) are tolerated; nothing else.
	allowed := map[string]bool{
		"OP_SERVICE_ACCOUNT_TOKEN": true, "PATH": true, "HOME": true, "OP_CACHE": true,
		"OP_BIOMETRIC_UNLOCK_ENABLED": true, "LANG": true,
		"FAKE_OP_LOG": true, "FAKE_OP_DIR": true, "PWD": true, "SHLVL": true, "_": true, "OLDPWD": true,
	}
	var names string
	for _, l := range strings.Split(log, "\n") {
		if rest, ok := strings.CutPrefix(l, "ENVNAMES "); ok {
			names = rest
			break
		}
	}
	for _, n := range strings.Fields(names) {
		if !allowed[n] {
			t.Errorf("unexpected env var %q in child", n)
		}
	}
}

func TestDefaultHome(t *testing.T) {
	f := newFixture(t)
	f.r.Home = ""
	f.put("vault-list.json", `[]`)
	if _, err := f.r.Run(context.Background(), []byte("ops_abcdefgh1234"), []string{"vault", "list"}, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.logText(), "HOME=/var/lib/opgate/ophome\n") {
		t.Errorf("default HOME not applied:\n%s", f.logText())
	}
}

func TestEmptyTokenRefused(t *testing.T) {
	f := newFixture(t)
	if _, err := f.r.Run(context.Background(), nil, []string{"vault", "list"}, nil); err == nil {
		t.Fatal("empty token accepted")
	}
	if f.logText() != "" {
		t.Error("child was started without a token")
	}
}

func TestScrubTokenInError(t *testing.T) {
	cases := map[string]struct {
		token  string
		stderr string
	}{
		"pattern":       {"ops_REALTOKENvalue123456", "[ERROR] bad token ops_eyJhbGciOi.JIUzI1_NiIs=+/xyz rejected"},
		"literal":       {"plain-token-value-99", "auth failed for plain-token-value-99"},
		"first line":    {"ops_REALTOKENvalue123456", "denied\nsecond line mentions ops_REALTOKENvalue123456"},
		"short literal": {"abc", "abc is not scrubbed as a literal (under 8 bytes)"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.r.extraEnv = append(f.r.extraEnv, "FAKE_OP_STDERR="+tc.stderr)
			_, err := f.r.Run(context.Background(), []byte(tc.token), []string{"vault", "list"}, nil)
			if err == nil {
				t.Fatal("expected error")
			}
			msg := err.Error()
			if len(tc.token) >= 8 && strings.Contains(msg, tc.token) {
				t.Errorf("literal token in error: %q", msg)
			}
			if strings.Contains(msg, "ops_") || strings.Contains(msg, "eyJhbGci") {
				t.Errorf("token pattern in error: %q", msg)
			}
			if name == "first line" {
				if strings.Contains(msg, "second line") {
					t.Errorf("more than the first stderr line: %q", msg)
				}
			}
			if name != "short literal" && !strings.Contains(msg, "[token]") && name != "first line" {
				t.Errorf("no [token] marker in %q", msg)
			}
		})
	}
}

func TestErrorTruncated(t *testing.T) {
	f := newFixture(t)
	f.r.extraEnv = append(f.r.extraEnv, "FAKE_OP_STDERR="+strings.Repeat("x", 2000))
	_, err := f.r.Run(context.Background(), []byte("ops_abcdefgh1234"), []string{"vault", "list"}, nil)
	if err == nil {
		t.Fatal("expected error")
	}
	if n := strings.Count(err.Error(), "x"); n != 300 {
		t.Errorf("stderr text kept %d chars, want 300", n)
	}
}

func TestDiscoverAndRoute(t *testing.T) {
	f := newFixture(t)
	a1, a2 := TokenKey{"acme", "ro"}, TokenKey{"acme", "rw"}
	b1, b2 := TokenKey{"beta", "ro"}, TokenKey{"beta", "rw"}
	tokens := map[TokenKey][]byte{
		a1: []byte("ops_acme_ro_0001"), a2: []byte("ops_acme_rw_0002"),
		b1: []byte("ops_beta_ro_0003"), b2: []byte("ops_beta_rw_0004"),
	}
	f.put("vault-list.ops_acme_ro_0001.json", `[{"id":"v-acme-shared","name":"Shared"},{"id":"v-acme-ci","name":"CI"}]`)
	f.put("vault-list.ops_acme_rw_0002.json", `[{"id":"v-acme-deploy","name":"Deploy"},{"id":"v-acme-ci","name":"CI"}]`) // v-acme-ci seen twice
	f.put("vault-list.ops_beta_ro_0003.json", `[{"id":"v-beta-shared","name":"Shared"}]`)                                // name collides with acme
	f.put("vault-list.ops_beta_rw_0004.json", `[{"id":"v-beta-only","name":"BetaOnly"}]`)

	m, err := Discover(context.Background(), f.r, tokens)
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]TokenKey{
		"v-acme-shared": a1, "v-acme-deploy": a2, "v-beta-shared": b1, "v-beta-only": b2,
		"v-acme-ci": a1, // first token (sorted by account, set) wins
	} {
		got, ok := m.ByID(id)
		if !ok || got != want {
			t.Errorf("ByID(%s) = %v,%v want %v", id, got, ok, want)
		}
	}
	if _, ok := m.ByID("nope"); ok {
		t.Error("ByID found unknown vault")
	}
	if k, err := m.ByName("Deploy"); err != nil || k != a2 {
		t.Errorf("ByName(Deploy) = %v,%v", k, err)
	}
	if k, err := m.ByName("CI"); err != nil || k != a1 {
		t.Errorf("ByName(CI) = %v,%v; duplicate ID must not create a second owner", k, err)
	}
	if _, err := m.ByName("Shared"); !errors.Is(err, ErrAmbiguous) {
		t.Errorf("ByName(Shared) err = %v, want ErrAmbiguous", err)
	}
	if _, err := m.ByName("shared"); !errors.Is(err, ErrNotFound) {
		t.Errorf("ByName is case-sensitive; err = %v, want ErrNotFound", err)
	}
	if got := m.Name("v-beta-only"); got != "BetaOnly" {
		t.Errorf("Name = %q", got)
	}
	if got := m.Name("nope"); got != "" {
		t.Errorf("Name(unknown) = %q", got)
	}
	ids := m.IDs()
	if len(ids) != 5 {
		t.Errorf("IDs = %v, want 5 unique", ids)
	}
	for i := 1; i < len(ids); i++ {
		if ids[i-1] >= ids[i] {
			t.Errorf("IDs not sorted/unique: %v", ids)
		}
	}
}

func TestDiscoverErrorNamesTokenKeyNotToken(t *testing.T) {
	f := newFixture(t)
	f.r.extraEnv = append(f.r.extraEnv, "FAKE_OP_STDERR=boom")
	_, err := Discover(context.Background(), f.r, map[TokenKey][]byte{{"acme", "ro"}: []byte("ops_secretvalue1234")})
	if err == nil || !strings.Contains(err.Error(), "acme") || strings.Contains(err.Error(), "ops_") {
		t.Errorf("err = %v", err)
	}
}

func TestTimeout(t *testing.T) {
	f := newFixture(t)
	f.r.Timeout = 300 * time.Millisecond
	f.r.extraEnv = append(f.r.extraEnv, "FAKE_OP_SLEEP=30")
	start := time.Now()
	_, err := f.r.Run(context.Background(), []byte("ops_abcdefgh1234"), []string{"vault", "list"}, nil)
	el := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want DeadlineExceeded", err)
	}
	// Returning promptly shows the process group (sh + its sleep) died; a
	// surviving sleep would hold the stdout pipe until WaitDelay.
	if el > f.r.Timeout+time.Second {
		t.Errorf("took %v, want <= %v", el, f.r.Timeout+time.Second)
	}
}

func TestContextShorterThanTimeout(t *testing.T) {
	f := newFixture(t)
	f.r.Timeout = time.Minute
	f.r.extraEnv = append(f.r.extraEnv, "FAKE_OP_SLEEP=30")
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := f.r.Run(ctx, []byte("ops_abcdefgh1234"), []string{"vault", "list"}, nil)
	if err == nil || time.Since(start) > 1500*time.Millisecond {
		t.Errorf("err=%v after %v", err, time.Since(start))
	}
}

const itemJSON = `{
  "id": "item-id-1", "title": "Example Service",
  "vault": {"id": "v-1", "name": "Example Vault"},
  "fields": [
    {"id": "username", "label": "username", "value": "svc-user"},
    {"id": "password", "label": "password", "value": "s3cret"},
    {"id": "f-token-a", "label": "token", "value": "s3cret", "section": {"id": "sec-a", "label": "Prod"}},
    {"id": "f-token-b", "label": "token", "value": "s3cret", "section": {"id": "sec-b", "label": "Staging"}},
    {"id": "f-dup1", "label": "dup", "value": "s3cret"},
    {"id": "f-dup2", "label": "dup", "value": "s3cret"}
  ]
}`

func TestToIDRef(t *testing.T) {
	f := newFixture(t)
	// ToIDRef prints only refs opgate accepts, so this fixture uses
	// generated-shape IDs where itemJSON uses short placeholders.
	v, i := strings.Repeat("v", 26), strings.Repeat("i", 26)
	sa, sb := strings.Repeat("a", 26), strings.Repeat("b", 26)
	f.put("item-get.Example Service.json", strings.NewReplacer(`"v-1"`, `"`+v+`"`, `"item-id-1"`, `"`+i+`"`, `"sec-a"`, `"`+sa+`"`, `"sec-b"`, `"`+sb+`"`).Replace(itemJSON))
	tok := []byte("ops_abcdefgh1234")
	base := "op://" + v + "/" + i
	cases := map[string]string{
		"op://Example Vault/Example Service":                      base,
		"op://Example Vault/Example Service/password":             base + "/password",
		"op://Example Vault/Example Service/username":             base + "/username",
		"op://Example Vault/Example Service/Prod/token":           base + "/" + sa + "/f-token-a",
		"op://Example Vault/Example Service/Staging/token":        base + "/" + sb + "/f-token-b",
		"op://Example Vault/Example Service/" + sa + "/f-token-a": base + "/" + sa + "/f-token-a",
	}
	for in, want := range cases {
		got, err := f.r.ToIDRef(context.Background(), tok, in)
		if err != nil || got != want {
			t.Errorf("ToIDRef(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"op://Example Vault/Example Service/token", // label in two sections
		"op://Example Vault/Example Service/dup",   // two fields, same label
		"op://Example Vault/Example Service/nosuch",
		"op://Example Vault/Example Service/Prod/nosuch",
		"not-a-ref",
	} {
		got, err := f.r.ToIDRef(context.Background(), tok, in)
		if err == nil {
			t.Errorf("ToIDRef(%q) = %q, want error", in, got)
		} else if strings.Contains(err.Error(), "s3cret") {
			t.Errorf("error leaks value: %v", err)
		}
	}
	if !strings.Contains(f.logText(), "ARGV [item] [get] [Example Service] [--vault=Example Vault] [--format] [json]") {
		t.Errorf("unexpected argv:\n%s", f.logText())
	}
}

func TestDescribeReturnsLabelsOnly(t *testing.T) {
	f := newFixture(t)
	f.put("item-get.item-id-1.json", itemJSON)
	tok := []byte("ops_abcdefgh1234")

	ref := manifest.Ref{Vault: "v-1", Item: "item-id-1", Section: "sec-a", Field: "f-token-a"}
	vault, item, field, err := f.r.Describe(context.Background(), tok, ref)
	if err != nil {
		t.Fatal(err)
	}
	if vault != "Example Vault" || item != "Example Service" || field != "token" {
		t.Errorf("got %q %q %q", vault, item, field)
	}
	if !strings.Contains(f.logText(), "ARGV [item] [get] [item-id-1] [--vault=v-1] [--format] [json]") {
		t.Errorf("unexpected argv:\n%s", f.logText())
	}
	for _, s := range []string{vault, item, field} {
		if strings.Contains(s, "s3cret") || strings.Contains(s, "svc-user") {
			t.Errorf("field value in return: %q", s)
		}
	}
	// Item-level ref has no field.
	if _, _, field, err = f.r.Describe(context.Background(), tok, manifest.Ref{Vault: "v-1", Item: "item-id-1"}); err != nil || field != "" {
		t.Errorf("item-level: field=%q err=%v", field, err)
	}
	// Unknown field: error text carries no value either.
	_, _, _, err = f.r.Describe(context.Background(), tok, manifest.Ref{Vault: "v-1", Item: "item-id-1", Field: "nosuch"})
	if err == nil {
		t.Error("unknown field accepted")
	} else if strings.Contains(err.Error(), "s3cret") {
		t.Errorf("error leaks value: %v", err)
	}
	// A malformed response whose body contains a value must not echo it.
	f.put("item-get.broken.json", `{"title": "x", "fields": [{"value": "s3cret"`)
	_, _, _, err = f.r.Describe(context.Background(), tok, manifest.Ref{Vault: "v-1", Item: "broken"})
	if err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("malformed response: err=%v", err)
	}
}

func TestRead(t *testing.T) {
	f := newFixture(t)
	f.put("read.txt", "the-value")
	got, err := f.r.Read(context.Background(), []byte("ops_abcdefgh1234"), "op://v-1/item-id-1/password")
	if err != nil || string(got) != "the-value" {
		t.Fatalf("got %q, %v", got, err)
	}
	if !strings.Contains(f.logText(), "ARGV [read] [--no-newline] [op://v-1/item-id-1/password]") {
		t.Errorf("unexpected argv:\n%s", f.logText())
	}
	if _, err := f.r.Read(context.Background(), []byte("ops_abcdefgh1234"), "--help"); err == nil {
		t.Error("non op:// ref accepted")
	}
}

func TestExtraEnvCannotOverrideFixed(t *testing.T) {
	f := newFixture(t)
	f.put("vault-list.json", `[]`)
	f.r.extraEnv = append(f.r.extraEnv,
		"OP_SERVICE_ACCOUNT_TOKEN=ops_attackerattacker", "PATH=/tmp/evil", "HOME=/tmp/evil",
		"LD_PRELOAD=/tmp/evil.so")
	token := "ops_realtokenrealtoken"
	if _, err := f.r.Run(context.Background(), []byte(token), []string{"vault", "list"}, nil); err != nil {
		t.Fatal(err)
	}
	log := f.logText()
	for _, bad := range []string{"ops_attacker", "/tmp/evil", "LD_PRELOAD"} {
		if strings.Contains(log, bad) {
			t.Errorf("%q reached child:\n%s", bad, log)
		}
	}
	if !strings.Contains(log, "TOKEN_VALUE="+token+"\n") || !strings.Contains(log, "PATH=/usr/bin:/bin\n") {
		t.Errorf("fixed env not authoritative:\n%s", log)
	}
}

func TestBinMustBeAbsolute(t *testing.T) {
	f := newFixture(t)
	f.r.Bin = "fake-op"
	if _, err := f.r.Run(context.Background(), []byte("ops_abcdefgh1234"), []string{"vault", "list"}, nil); err == nil {
		t.Error("relative Bin accepted")
	}
	if f.logText() != "" {
		t.Error("relative Bin was executed")
	}
	if defaultBin != "/usr/bin/op" {
		t.Errorf("defaultBin = %q", defaultBin)
	}
}

func TestFlagLikeSegmentsRejected(t *testing.T) {
	f := newFixture(t)
	f.put("item-get.--reveal.json", itemJSON)
	tok := []byte("ops_abcdefgh1234")
	ctx := context.Background()
	for _, in := range []string{
		"op://V/--reveal", "op://--vault/item", "op://V/item/--reveal", "op://V/item/-s/field", "op://V/item/-f",
	} {
		if _, err := f.r.ToIDRef(ctx, tok, in); err == nil {
			t.Errorf("ToIDRef(%q) accepted", in)
		}
		ref, perr := manifest.ParseRef(in)
		if perr != nil {
			t.Fatal(perr)
		}
		if _, _, _, err := f.r.Describe(ctx, tok, ref); err == nil {
			t.Errorf("Describe(%q) accepted", in)
		}
	}
	if f.logText() != "" {
		t.Errorf("op was executed:\n%s", f.logText())
	}
}

func TestReadVerifiedUsesExactIDsInTheServingResponse(t *testing.T) {
	f := newFixture(t)
	vault := strings.Repeat("v", 26)
	item := strings.Repeat("i", 26)
	section := strings.Repeat("s", 26)
	field := strings.Repeat("f", 26)
	other := strings.Repeat("o", 26)
	ref := manifest.Ref{Vault: vault, Item: item, Section: section, Field: field}
	ctx := context.Background()
	token := []byte("example-token")
	for _, tc := range []struct{ label, vault, item, section, field string }{
		{"vault", other, item, section, field},
		{"item", vault, other, section, field},
		{"section", vault, item, other, field},
		{"field", vault, item, section, other},
		{"match", vault, item, section, field},
	} {
		t.Run(tc.label, func(t *testing.T) {
			f.put("item-get."+item+".json", fmt.Sprintf(`{"id":%q,"title":%q,"vault":{"id":%q,"name":%q},"fields":[{"id":%q,"label":%q,"section":{"id":%q,"label":%q},"value":"example-value"}]}`,
				tc.item, item, tc.vault, vault, tc.field, field, tc.section, section))
			value, err := f.r.ReadVerified(ctx, token, ref)
			if tc.label == "match" {
				if err != nil || string(value) != "example-value" {
					t.Fatalf("exact field: value=%q, err=%v", value, err)
				}
			} else if value != nil || !errors.Is(err, ErrNotFound) {
				t.Fatalf("match by %s label: value=%q, err=%v", tc.label, value, err)
			}
		})
	}
}
