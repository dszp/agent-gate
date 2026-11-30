package opcli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/dszp/agent-gate/broker/internal/manifest"
)

// sshKeyItem follows the JSON that `op item get --format json` prints for an
// SSH Key item: built-in fields have the IDs private_key and public_key, and
// the labels "private key" and "public key". Values are placeholders.
const sshKeyItem = `{
  "id": %q,
  "title": "Example SSH key",
  "category": "SSH_KEY",
  "vault": {"id": %q, "name": "Example vault"},
  "fields": [
    {"id": "notesPlain", "type": "STRING", "purpose": "NOTES", "label": "notesPlain"},
    {"id": "private_key", "type": "SSHKEY", "label": "private key", "value": "example-private"},
    {"id": "public_key", "type": "STRING", "label": "public key", "value": "ssh-ed25519 example-public"},
    {"id": "fingerprint", "type": "STRING", "label": "fingerprint", "value": "SHA256:example"},
    {"id": "key_type", "type": "STRING", "label": "key type", "value": "ed25519"}
  ]
}`

func TestSSHKeyBuiltinFieldsUseFieldIDs(t *testing.T) {
	for _, id := range []string{"private_key", "public_key", "password", "username", "credential", "notesPlain"} {
		if !manifest.IsFieldID(id) {
			t.Errorf("IsFieldID(%q) = false", id)
		}
	}
	for _, label := range []string{"private key", "public key"} {
		if manifest.IsFieldID(label) {
			t.Errorf("IsFieldID(%q) treats a label as an ID", label)
		}
	}
	f := newFixture(t)
	vault, item := strings.Repeat("v", 26), strings.Repeat("i", 26)
	f.put("item-get."+item+".json", fmt.Sprintf(sshKeyItem, item, vault))
	ctx, token := context.Background(), []byte("example-token")
	for field, want := range map[string]string{"private_key": "example-private", "public_key": "ssh-ed25519 example-public"} {
		ref := manifest.Ref{Vault: vault, Item: item, Field: field}
		if !ref.IsIDOnly() {
			t.Fatalf("%s ref is not ID-only", field)
		}
		got, err := f.r.Resolve(ctx, token, ref)
		if err != nil || got != ref {
			t.Fatalf("Resolve(%s) = %v, %v", field, got, err)
		}
		value, err := f.r.ReadVerified(ctx, token, ref)
		if err != nil || string(value) != want {
			t.Fatalf("ReadVerified(%s) = %q, %v", field, value, err)
		}
	}
	if (manifest.Ref{Vault: vault, Item: item, Field: "private key"}).IsIDOnly() {
		t.Fatal("a label ref is ID-only")
	}
}

func TestToIDRefEmitsTheCanonicalIdentityResolveProduces(t *testing.T) {
	f := newFixture(t)
	vault, item := strings.Repeat("v", 26), strings.Repeat("i", 26)
	section, field := strings.Repeat("s", 26), strings.Repeat("f", 26)
	f.put("item-get.Example item.json", fmt.Sprintf(`{"id":%q,"title":"Example item","vault":{"id":%q,"name":"Example vault"},"fields":[{"id":%q,"label":"token","section":{"id":%q,"label":"Prod"}}]}`, item, vault, field, section))
	f.put("item-get."+item+".json", fmt.Sprintf(`{"id":%q,"title":"Example item","vault":{"id":%q,"name":"Example vault"},"fields":[{"id":%q,"label":"token","section":{"id":%q,"label":"Prod"}}]}`, item, vault, field, section))
	ctx, token := context.Background(), []byte("example-token")
	want := "op://" + vault + "/" + item + "/" + section + "/" + field
	for _, in := range []string{"op://Example vault/Example item/token", "op://Example vault/Example item/" + field} {
		got, err := f.r.ToIDRef(ctx, token, in)
		if err != nil || got != want {
			t.Fatalf("ToIDRef(%q) = %q, %v; want %q", in, got, err, want)
		}
		ref, _ := manifest.ParseRef(got)
		if resolved, err := f.r.Resolve(ctx, token, ref); err != nil || resolved != ref {
			t.Fatalf("converter output does not resolve to itself: %v, %v", resolved, err)
		}
	}
}

func TestResolveItemSharesOneLookupPerItem(t *testing.T) {
	f := newFixture(t)
	vault, item := strings.Repeat("v", 26), strings.Repeat("i", 26)
	f.put("item-get."+item+".json", fmt.Sprintf(sshKeyItem, item, vault))
	refs := []manifest.Ref{
		{Vault: vault, Item: item, Field: "public_key"},
		{Vault: vault, Item: item, Field: "private_key"},
		{Vault: vault, Item: item, Field: strings.Repeat("x", 26)},
	}
	got, errs := f.r.ResolveItem(context.Background(), []byte("example-token"), refs)
	if errs[0] != nil || got[0] != refs[0] || errs[1] != nil || got[1] != refs[1] || !errors.Is(errs[2], ErrNotFound) {
		t.Fatalf("ResolveItem = %v, %v", got, errs)
	}
	if n := strings.Count(f.logText(), "ARGV [item] [get]"); n != 1 {
		t.Fatalf("ResolveItem ran op item get %d times", n)
	}
}
