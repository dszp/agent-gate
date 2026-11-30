package opcli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/dszp/agent-gate/broker/internal/manifest"
)

func twoFieldItem(vault, item string) string {
	return fmt.Sprintf(`{"id":%q,"title":"t","vault":{"id":%q,"name":"v"},"fields":[{"id":"password","label":"Password","value":"pw-value"},{"id":"username","label":"Username","value":"user-value"}]}`, item, vault)
}

// Final review I11: only the serving read passes --reveal; resolution and
// display decode no values and do not.
func TestOnlyReadVerifiedPassesReveal(t *testing.T) {
	f := newFixture(t)
	vault, item := strings.Repeat("v", 26), strings.Repeat("i", 26)
	f.put("item-get."+item+".json", twoFieldItem(vault, item))
	ref := manifest.Ref{Vault: vault, Item: item, Field: "password"}
	ctx, token := context.Background(), []byte("example-token")
	if _, err := f.r.Resolve(ctx, token, ref); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := f.r.Describe(ctx, token, ref); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.logText(), "--reveal") {
		t.Fatalf("resolution or display passed --reveal:\n%s", f.logText())
	}
	if v, err := f.r.ReadVerified(ctx, token, ref); err != nil || string(v) != "pw-value" {
		t.Fatalf("ReadVerified = %q, %v", v, err)
	}
	if !strings.Contains(f.logText(), "[--format] [json] [--reveal]") {
		t.Fatalf("ReadVerified did not pass --reveal:\n%s", f.logText())
	}
}

// Final review I8: several fields of one item are read with one op call;
// a missing field fails only itself.
func TestReadVerifiedItemOneCallPerItem(t *testing.T) {
	f := newFixture(t)
	vault, item := strings.Repeat("v", 26), strings.Repeat("i", 26)
	f.put("item-get."+item+".json", twoFieldItem(vault, item))
	refs := []manifest.Ref{{Vault: vault, Item: item, Field: "password"}, {Vault: vault, Item: item, Field: "username"}, {Vault: vault, Item: item, Field: strings.Repeat("a", 26)}}
	values, errs := f.r.ReadVerifiedItem(context.Background(), []byte("example-token"), refs)
	if string(values[0]) != "pw-value" || string(values[1]) != "user-value" || errs[0] != nil || errs[1] != nil || !errors.Is(errs[2], ErrNotFound) {
		t.Fatalf("values %q errs %v", values, errs)
	}
	if n := strings.Count(f.logText(), "ARGV"); n != 1 {
		t.Fatalf("%d op calls for one item", n)
	}
}

// Final review m18: op output beyond the cap is refused, not buffered.
func TestOutputCapped(t *testing.T) {
	f := newFixture(t)
	old := maxOutput
	maxOutput = 64
	t.Cleanup(func() { maxOutput = old })
	f.put("read.txt", strings.Repeat("x", 1000))
	if _, err := f.r.Read(context.Background(), []byte("example-token"), "op://v/i/f"); !errors.Is(err, ErrOutputTooLarge) {
		t.Fatalf("oversized output: %v", err)
	}
}
