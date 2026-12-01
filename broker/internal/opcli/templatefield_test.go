package opcli

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/dszp/agent-gate/broker/internal/manifest"
)

// templateItem is an item created with `op item create --template`, whose
// JSON chose the custom field IDs. A second field, with a generated ID, is
// labeled with the first field's ID, so a label match would pick the wrong
// field. A section-scoped field also has a template-chosen ID.
const templateItem = `{
  "id": %[1]q,
  "title": "Example API client",
  "vault": {"id": %[2]q, "name": "Example vault"},
  "sections": [{"id": %[3]q, "label": "Prod"}],
  "fields": [
    {"id": "username", "type": "STRING", "purpose": "USERNAME", "label": "username", "value": "example-user"},
    {"id": "client-id", "type": "STRING", "label": "client-id", "value": "example-client-id"},
    {"id": %[4]q, "type": "STRING", "label": "client-id", "value": "decoy"},
    {"id": "token-id", "type": "CONCEALED", "label": "token", "section": {"id": %[3]q, "label": "Prod"}, "value": "example-token-id"}
  ]
}`

func TestTemplateChosenFieldIDsResolveAndRead(t *testing.T) {
	f := newFixture(t)
	vault, item := strings.Repeat("v", 26), strings.Repeat("i", 26)
	section, decoy := strings.Repeat("s", 26), strings.Repeat("d", 26)
	doc := fmt.Sprintf(templateItem, item, vault, section, decoy)
	f.put("item-get."+item+".json", doc)
	f.put("item-get.Example API client.json", doc)
	ctx, token := context.Background(), []byte("example-token")

	cases := []struct {
		name string
		ref  manifest.Ref
		want manifest.Ref
		val  string
	}{
		{"top-level template ID", manifest.Ref{Vault: vault, Item: item, Field: "client-id"}, manifest.Ref{Vault: vault, Item: item, Field: "client-id"}, "example-client-id"},
		{"section-scoped template ID", manifest.Ref{Vault: vault, Item: item, Section: section, Field: "token-id"}, manifest.Ref{Vault: vault, Item: item, Section: section, Field: "token-id"}, "example-token-id"},
		{"section-scoped by field ID alone", manifest.Ref{Vault: vault, Item: item, Field: "token-id"}, manifest.Ref{Vault: vault, Item: item, Section: section, Field: "token-id"}, "example-token-id"},
		{"label of a template-ID field", manifest.Ref{Vault: vault, Item: item, Section: "Prod", Field: "token"}, manifest.Ref{Vault: vault, Item: item, Section: section, Field: "token-id"}, "example-token-id"},
	}
	for _, c := range cases {
		got, err := f.r.Resolve(ctx, token, c.ref)
		if err != nil || got != c.want {
			t.Fatalf("%s: Resolve = %v, %v; want %v", c.name, got, err, c.want)
		}
		if !got.IsCanonical() {
			t.Fatalf("%s: resolved target is not canonical", c.name)
		}
		value, err := f.r.ReadVerified(ctx, token, got)
		if err != nil || string(value) != c.val {
			t.Fatalf("%s: ReadVerified = %q, %v; want %q", c.name, value, err, c.val)
		}
	}

	// The field whose ID is client-id is served, not the one labeled so.
	target := manifest.Ref{Vault: vault, Item: item, Field: "client-id"}
	if _, _, label, err := f.r.Describe(ctx, token, target); err != nil || label != "client-id" {
		t.Fatalf("Describe = %q, %v", label, err)
	}
	if v, err := f.r.ReadVerified(ctx, token, manifest.Ref{Vault: vault, Item: item, Field: decoy}); err != nil || string(v) != "decoy" {
		t.Fatalf("decoy by its own ID = %q, %v", v, err)
	}

	// A requested ref with a template-chosen field still counts as a name
	// for policy; only the verified target is canonical.
	if target.IsIDOnly() {
		t.Fatal("a non-26-char custom field ID became ID-only")
	}

	// The converter emits the template ID, and the result resolves to itself.
	id, err := f.r.ToIDRef(ctx, token, "op://Example vault/Example API client/Prod/token")
	if want := "op://" + vault + "/" + item + "/" + section + "/token-id"; err != nil || id != want {
		t.Fatalf("ToIDRef = %q, %v; want %q", id, err, want)
	}
}

func TestIsCanonicalRejectsUnsafeFieldSegments(t *testing.T) {
	v, i := strings.Repeat("v", 26), strings.Repeat("i", 26)
	for _, field := range []string{"-flag", "has space", "tab\tx", strings.Repeat("x", 129)} {
		if (manifest.Ref{Vault: v, Item: i, Field: field}).IsCanonical() {
			t.Errorf("IsCanonical accepted field %q", field)
		}
	}
	if (manifest.Ref{Vault: "Example vault", Item: i, Field: "client-id"}).IsCanonical() {
		t.Error("IsCanonical accepted a vault name")
	}
}
