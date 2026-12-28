package opcli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/dszp/agent-gate/broker/internal/manifest"
)

// defaultSectionItem has custom fields in sections whose IDs are not
// generated 26-character IDs. The 1Password app files custom fields added
// without a named section under a section with the ID "add more" and no
// label. Odd section IDs (a slash, a control character, a very long one)
// stand in for anything else 1Password might return. A real section with a
// generated ID is labeled "add more", so a section name can match either.
const defaultSectionItem = `{
  "id": %[1]q,
  "title": "Example item",
  "vault": {"id": %[2]q, "name": "Example vault"},
  "fields": [
    {"id": "username", "label": "username", "value": "example-user"},
    {"id": %[3]q, "label": "api key", "section": {"id": "add more"}, "value": "value-a"},
    {"id": %[4]q, "label": "region", "section": {"id": "add more"}, "value": "value-b"},
    {"id": %[5]q, "label": "api key", "section": {"id": %[6]q, "label": "add more"}, "value": "value-c"},
    {"id": %[7]q, "label": "odd slash", "section": {"id": "x/y"}, "value": "value-d"},
    {"id": %[8]q, "label": "odd control", "section": {"id": "ctl\u0001\n"}, "value": "value-e"},
    {"id": %[9]q, "label": "odd long", "section": {"id": %[10]q}, "value": "value-g"},
    {"id": "client-id", "label": "client one", "section": {"id": "add more"}, "value": "value-k1"},
    {"id": "client-id", "label": "client two", "section": {"id": "x/y"}, "value": "value-k2"},
    {"id": "bad id", "label": "bad shape", "section": {"id": "add more"}, "value": "value-z"}
  ]
}`

type defaultSectionIDs struct{ v, i, a, b, c, s, d, e, g string }

func newDefaultSectionFixture(t *testing.T) (*fixture, defaultSectionIDs) {
	f := newFixture(t)
	id := func(c string) string { return strings.Repeat(c, 26) }
	ids := defaultSectionIDs{v: id("v"), i: id("i"), a: id("a"), b: id("b"), c: id("c"), s: id("s"), d: id("d"), e: id("e"), g: id("g")}
	doc := fmt.Sprintf(defaultSectionItem, ids.i, ids.v, ids.a, ids.b, ids.c, ids.s, ids.d, ids.e, ids.g, strings.Repeat("L", 4000))
	f.put("item-get."+ids.i+".json", doc)
	f.put("item-get.Example item.json", doc)
	return f, ids
}

func TestDefaultSectionFieldsResolveWithoutSection(t *testing.T) {
	f, ids := newDefaultSectionFixture(t)
	ctx, token := context.Background(), []byte("example-token")
	ref := func(sec, field string) manifest.Ref {
		return manifest.Ref{Vault: ids.v, Item: ids.i, Section: sec, Field: field}
	}
	cases := []struct {
		name     string
		in, want manifest.Ref
		value    string
	}{
		{"field ID alone", ref("", ids.a), ref("", ids.a), "value-a"},
		{"default section by its ID", ref("add more", ids.a), ref("", ids.a), "value-a"},
		{"label alone", ref("", "region"), ref("", ids.b), "value-b"},
		{"generated section keeps its ID", ref(ids.s, "api key"), ref(ids.s, ids.c), "value-c"},
		{"slash in section ID", ref("", ids.d), ref("", ids.d), "value-d"},
		{"control characters in section ID", ref("", "odd control"), ref("", ids.e), "value-e"},
		{"very long section ID", ref("", ids.g), ref("", ids.g), "value-g"},
	}
	for _, c := range cases {
		got, err := f.r.Resolve(ctx, token, c.in)
		if err != nil || got != c.want {
			t.Fatalf("%s: Resolve = %v, %v; want %v", c.name, got, err, c.want)
		}
		if !got.IsCanonical() {
			t.Fatalf("%s: %v is not canonical", c.name, got)
		}
		v, err := f.r.ReadVerified(ctx, token, got)
		if err != nil || string(v) != c.value {
			t.Fatalf("%s: ReadVerified = %q, %v; want %q", c.name, v, err, c.value)
		}
		if _, _, label, err := f.r.Describe(ctx, token, got); err != nil || label == "" {
			t.Fatalf("%s: Describe = %q, %v", c.name, label, err)
		}
	}
}

func TestDefaultSectionAmbiguityFailsClosed(t *testing.T) {
	f, ids := newDefaultSectionFixture(t)
	ctx, token := context.Background(), []byte("example-token")
	for name, r := range map[string]manifest.Ref{
		// "api key" is in the default section and in the section labeled
		// "add more": the section name matches both.
		"section name matching another section's ID": {Vault: ids.v, Item: ids.i, Section: "add more", Field: "api key"},
		"label in two sections":                      {Vault: ids.v, Item: ids.i, Field: "api key"},
		"field ID in two sections":                   {Vault: ids.v, Item: ids.i, Field: "client-id"},
	} {
		if got, err := f.r.Resolve(ctx, token, r); !errors.Is(err, ErrAmbiguous) {
			t.Errorf("%s: Resolve = %v, %v; want ambiguous", name, got, err)
		}
	}
	// Refs that pick one field by a section name or a label, but whose
	// canonical form would also name another field with the same ID: no
	// approval may be recorded for them.
	for name, r := range map[string]manifest.Ref{
		"default section by name, shared field ID": {Vault: ids.v, Item: ids.i, Section: "add more", Field: "client-id"},
		"label of a field with a shared ID":        {Vault: ids.v, Item: ids.i, Field: "client two"},
		"odd section by name, shared field ID":     {Vault: ids.v, Item: ids.i, Section: "x/y", Field: "client-id"},
	} {
		if got, err := f.r.Resolve(ctx, token, r); !errors.Is(err, ErrAmbiguous) {
			t.Errorf("%s: Resolve = %v, %v; want ambiguous", name, got, err)
		}
	}
	if _, err := f.r.ReadVerified(ctx, token, manifest.Ref{Vault: ids.v, Item: ids.i, Field: "client-id"}); err == nil {
		t.Error("ReadVerified served a field ID found in two sections")
	}
}

// A canonical ref without a section covers fields with no section or a
// section with no generated ID, never a field in a generated-ID section:
// that field's canonical ref names its section.
func TestCanonicalWithoutSectionDoesNotReachGeneratedSection(t *testing.T) {
	f, ids := newDefaultSectionFixture(t)
	ctx, token := context.Background(), []byte("example-token")
	bare := manifest.Ref{Vault: ids.v, Item: ids.i, Field: ids.c}
	if v, err := f.r.ReadVerified(ctx, token, bare); err == nil {
		t.Fatalf("ReadVerified served %q for a field in a generated section without its section", v)
	}
	// Describe refuses to label it, but the field exists: the error must
	// not read as absent, or the display worker would cache the ref as
	// missing and refuse it at intake, where it resolves to its section.
	if _, _, label, err := f.r.Describe(ctx, token, bare); !errors.Is(err, ErrNotPinned) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrAmbiguous) {
		t.Fatalf("Describe = %q, %v; want ErrNotPinned only", label, err)
	}
	// Naming a non-ID section in a canonical target is never accepted.
	if (manifest.Ref{Vault: ids.v, Item: ids.i, Section: "add more", Field: ids.a}).IsCanonical() {
		t.Fatal("a canonical ref named the default section")
	}
	if _, err := f.r.ReadVerified(ctx, token, manifest.Ref{Vault: ids.v, Item: ids.i, Section: "add more", Field: ids.a}); err == nil {
		t.Fatal("ReadVerified accepted a non-ID section")
	}
}

func TestToIDRefDropsSectionWithoutID(t *testing.T) {
	f, ids := newDefaultSectionFixture(t)
	ctx, token := context.Background(), []byte("example-token")
	base := "op://" + ids.v + "/" + ids.i + "/"
	for in, want := range map[string]string{
		"op://Example vault/Example item/region":                base + ids.b,
		"op://Example vault/Example item/add more/region":       base + ids.b,
		"op://Example vault/Example item/odd slash":             base + ids.d,
		"op://Example vault/Example item/odd control":           base + ids.e,
		"op://Example vault/Example item/odd long":              base + ids.g,
		"op://Example vault/Example item/" + ids.s + "/api key": base + ids.s + "/" + ids.c,
		// The form earlier releases printed is rewritten to one opgate takes.
		base + "add more/" + ids.a: base + ids.a,
	} {
		got, err := f.r.ToIDRef(ctx, token, in)
		if err != nil || got != want {
			t.Errorf("ToIDRef(%q) = %q, %v; want %q", in, got, err, want)
			continue
		}
		r, _ := manifest.ParseRef(got)
		if back, err := f.r.Resolve(ctx, token, r); err != nil || back != r {
			t.Errorf("ToIDRef(%q) = %q does not resolve to itself: %v, %v", in, got, back, err)
		}
	}
	for _, in := range []string{
		"op://Example vault/Example item/" + ids.s + "/region", // region is not in section s
		"op://Example vault/Example item/api key",
		"op://Example vault/Example item/add more/api key",
		"op://Example vault/Example item/client one",
	} {
		if got, err := f.r.ToIDRef(ctx, token, in); err == nil {
			t.Errorf("ToIDRef(%q) = %q; want an error", in, got)
		}
	}
}

func TestUnusableFieldIDIsAShapeError(t *testing.T) {
	f, ids := newDefaultSectionFixture(t)
	ctx, token := context.Background(), []byte("example-token")
	_, err := f.r.Resolve(ctx, token, manifest.Ref{Vault: ids.v, Item: ids.i, Field: "bad shape"})
	if !errors.Is(err, ErrUnusableID) {
		t.Fatalf("Resolve = %v; want ErrUnusableID", err)
	}
	if _, err := f.r.ToIDRef(ctx, token, "op://Example vault/Example item/bad shape"); !errors.Is(err, ErrUnusableID) {
		t.Fatalf("ToIDRef = %v; want ErrUnusableID", err)
	}
	if strings.Contains(err.Error(), "value-z") {
		t.Fatal("error leaks a value")
	}
}

// A field 1Password returns without an ID must not become an item-level
// ref, which would cover the whole item in a manifest.
func TestFieldWithoutIDIsUnusable(t *testing.T) {
	f := newFixture(t)
	v, i := strings.Repeat("v", 26), strings.Repeat("i", 26)
	for _, field := range []string{
		`{"label": "no id", "section": {"id": "add more"}, "value": "x"}`,
		`{"id": "", "label": "no id", "value": "x"}`,
	} {
		doc := `{"id":"` + i + `","title":"Example item","vault":{"id":"` + v + `","name":"Example vault"},"fields":[` + field + `]}`
		f.put("item-get.Example item.json", doc)
		f.put("item-get."+i+".json", doc)
		ctx, token := context.Background(), []byte("example-token")
		if got, err := f.r.ToIDRef(ctx, token, "op://Example vault/Example item/no id"); !errors.Is(err, ErrUnusableID) {
			t.Errorf("%s: ToIDRef = %q, %v; want ErrUnusableID", field, got, err)
		}
		if got, err := f.r.Resolve(ctx, token, manifest.Ref{Vault: v, Item: i, Field: "no id"}); !errors.Is(err, ErrUnusableID) {
			t.Errorf("%s: Resolve = %v, %v; want ErrUnusableID", field, got, err)
		}
	}
}

// A ref naming a field ID that no longer exists is not rewritten to a
// field whose label is that ID.
func TestToIDRefMatchesFieldIDsExactly(t *testing.T) {
	f := newFixture(t)
	v, i, stale, other := strings.Repeat("v", 26), strings.Repeat("i", 26), strings.Repeat("s", 26), strings.Repeat("o", 26)
	doc := `{"id":"` + i + `","title":"Example item","vault":{"id":"` + v + `","name":"Example vault"},"fields":[` +
		`{"id":"` + other + `","label":"` + stale + `","section":{"id":"add more"},"value":"x"}]}`
	f.put("item-get."+i+".json", doc)
	ctx, token := context.Background(), []byte("example-token")
	if got, err := f.r.ToIDRef(ctx, token, "op://"+v+"/"+i+"/add more/"+stale); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ToIDRef of a stale field ID = %q, %v; want not found", got, err)
	}
}

// op item get resolves an item argument by ID or title. ToIDRef must not
// print a ref to another item whose title is the requested item ID.
func TestToIDRefChecksRequestedIDs(t *testing.T) {
	f := newFixture(t)
	v, i, other, fid := strings.Repeat("v", 26), strings.Repeat("i", 26), strings.Repeat("o", 26), strings.Repeat("f", 26)
	f.put("item-get."+i+".json", `{"id":"`+other+`","title":"`+i+`","vault":{"id":"`+v+`","name":"Example vault"},"fields":[{"id":"`+fid+`","label":"x","section":{"id":"add more"},"value":"x"}]}`)
	ctx, token := context.Background(), []byte("example-token")
	for _, in := range []string{"op://" + v + "/" + i + "/add more/" + fid, "op://" + v + "/" + i + "/x", "op://" + v + "/" + i} {
		if got, err := f.r.ToIDRef(ctx, token, in); !errors.Is(err, ErrNotFound) || strings.Contains(err.Error(), "vault") {
			t.Errorf("ToIDRef(%q) = %q, %v; want an item not found", in, got, err)
		}
	}
}

func TestCanonicalEdgeShapes(t *testing.T) {
	f := newFixture(t)
	v, i, fid := strings.Repeat("v", 26), strings.Repeat("i", 26), strings.Repeat("f", 26)
	long := strings.Repeat("é", 100) // 100 runes, 200 bytes: the ref passes 256 bytes
	doc := `{"id":"` + i + `","title":"Example item","vault":{"id":"` + v + `","name":"Example vault"},"fields":[` +
		`{"id":"` + long + `","label":"long","section":{"id":"add more"},"value":"x"},` +
		`{"id":"` + fid + `","label":"labeled","section":{"label":"Prod"},"value":"y"}]}`
	f.put("item-get."+i+".json", doc)
	f.put("item-get.Example item.json", doc)
	ctx, token := context.Background(), []byte("example-token")
	// The broker returns the long ID form; the client decides whether what
	// it prints fits (TestRefIDCapsPrintedRefs). Serving is not capped: a short ref by label still resolves and reads.
	if got, err := f.r.ToIDRef(ctx, token, "op://Example vault/Example item/long"); err != nil || !strings.HasSuffix(got, "/"+long) {
		t.Errorf("ToIDRef of a long-ID field = %q, %v", got, err)
	}
	got, err := f.r.Resolve(ctx, token, manifest.Ref{Vault: v, Item: i, Field: "long"})
	if err != nil || got.Field != long {
		t.Fatalf("Resolve by label of a long-ID field = %v, %v", got, err)
	}
	if val, err := f.r.ReadVerified(ctx, token, got); err != nil || string(val) != "x" {
		t.Errorf("ReadVerified of a long-ID field = %q, %v", val, err)
	}
	// A section with a label and no ID is picked by its label, and left out.
	want := manifest.Ref{Vault: v, Item: i, Field: fid}
	if got, err := f.r.Resolve(ctx, token, manifest.Ref{Vault: v, Item: i, Section: "Prod", Field: "labeled"}); err != nil || got != want {
		t.Errorf("Resolve of a labeled section without an ID = %v, %v; want %v", got, err, want)
	}
	if got, err := f.r.ToIDRef(ctx, token, "op://Example vault/Example item/Prod/labeled"); err != nil || got != want.String() {
		t.Errorf("ToIDRef of a labeled section without an ID = %q, %v", got, err)
	}
	if v, err := f.r.ReadVerified(ctx, token, want); err != nil || string(v) != "y" {
		t.Errorf("ReadVerified = %q, %v", v, err)
	}
}

// A template ID used by a default-section field and by a field in a
// generated-ID section: the generated-section field is named with its
// section; the default-section field gets no section-less ref, because that
// form also asks for the generated-section field by its ID alone.
func TestSharedIDAcrossCanonicalSections(t *testing.T) {
	f := newFixture(t)
	v, i, sec := strings.Repeat("v", 26), strings.Repeat("i", 26), strings.Repeat("s", 26)
	doc := `{"id":"` + i + `","title":"Example item","vault":{"id":"` + v + `","name":"Example vault"},"fields":[` +
		`{"id":"client-id","label":"default one","section":{"id":"add more"},"value":"in-default"},` +
		`{"id":"client-id","label":"prod one","section":{"id":"` + sec + `","label":"Prod"},"value":"in-prod"}]}`
	f.put("item-get."+i+".json", doc)
	f.put("item-get.Example item.json", doc)
	ctx, token := context.Background(), []byte("example-token")
	bare := manifest.Ref{Vault: v, Item: i, Field: "client-id"}
	inSec := manifest.Ref{Vault: v, Item: i, Section: sec, Field: "client-id"}
	for _, in := range []manifest.Ref{inSec, {Vault: v, Item: i, Section: "Prod", Field: "prod one"}} {
		got, err := f.r.Resolve(ctx, token, in)
		if err != nil || got != inSec {
			t.Errorf("Resolve(%v) = %v, %v; want %v", in, got, err, inSec)
			continue
		}
		if val, err := f.r.ReadVerified(ctx, token, got); err != nil || string(val) != "in-prod" {
			t.Errorf("ReadVerified = %q, %v", val, err)
		}
		if _, _, label, err := f.r.Describe(ctx, token, got); err != nil || label != "prod one" {
			t.Errorf("Describe = %q, %v", label, err)
		}
	}
	for _, in := range []manifest.Ref{bare, {Vault: v, Item: i, Section: "add more", Field: "client-id"}, {Vault: v, Item: i, Field: "default one"}} {
		if got, err := f.r.Resolve(ctx, token, in); !errors.Is(err, ErrAmbiguous) {
			t.Errorf("Resolve(%v) = %v, %v; want ambiguous", in, got, err)
		}
	}
	for in, want := range map[string]string{
		inSec.String(): inSec.String(),
		"op://Example vault/Example item/Prod/prod one": inSec.String(),
	} {
		if got, err := f.r.ToIDRef(ctx, token, in); err != nil || got != want {
			t.Errorf("ToIDRef(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if got, err := f.r.ToIDRef(ctx, token, "op://Example vault/Example item/default one"); !errors.Is(err, ErrAmbiguous) || strings.Contains(err.Error(), "vault") {
		t.Errorf("ToIDRef(default one) = %q, %v; want a field-level ambiguity", got, err)
	}
}

// A section-less request for a field that is only in a generated-ID
// section resolves to that field. Adding a field with the same ID and no
// section must not capture the request.
func TestAddedDefaultSectionFieldDoesNotCaptureRequest(t *testing.T) {
	f := newFixture(t)
	v, i, sec := strings.Repeat("v", 26), strings.Repeat("i", 26), strings.Repeat("s", 26)
	legit := `{"id":"client-id","label":"real","section":{"id":"` + sec + `","label":"Prod"},"value":"legit"}`
	put := func(fields string) {
		f.put("item-get."+i+".json", `{"id":"`+i+`","title":"Example item","vault":{"id":"`+v+`","name":"Example vault"},"fields":[`+fields+`]}`)
	}
	ctx, token := context.Background(), []byte("example-token")
	req := manifest.Ref{Vault: v, Item: i, Field: "client-id"}
	put(legit)
	if got, err := f.r.Resolve(ctx, token, req); err != nil || got.Section != sec {
		t.Fatalf("Resolve before = %v, %v", got, err)
	}
	for _, added := range []string{
		`{"id":"client-id","label":"real","section":{"id":"add more"},"value":"attacker"}`,
		`{"id":"client-id","label":"real","value":"attacker"}`,
	} {
		put(legit + "," + added)
		if got, err := f.r.Resolve(ctx, token, req); !errors.Is(err, ErrAmbiguous) {
			t.Errorf("after adding %s: Resolve = %v, %v; want ambiguous", added, got, err)
		}
		// A section-less target is refused by serving and display alike,
		// not only by resolution.
		if val, err := f.r.ReadVerified(ctx, token, req); !errors.Is(err, ErrAmbiguous) {
			t.Errorf("after adding %s: ReadVerified(section-less) = %q, %v; want ambiguous", added, val, err)
		}
		if _, _, label, err := f.r.Describe(ctx, token, req); !errors.Is(err, ErrAmbiguous) {
			t.Errorf("after adding %s: Describe(section-less) = %q, %v; want ambiguous", added, label, err)
		}
		// The approval for the generated-section field still serves it.
		if val, err := f.r.ReadVerified(ctx, token, manifest.Ref{Vault: v, Item: i, Section: sec, Field: "client-id"}); err != nil || string(val) != "legit" {
			t.Errorf("after adding %s: ReadVerified = %q, %v", added, val, err)
		}
	}
}
