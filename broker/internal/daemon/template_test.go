package daemon

import (
	"slices"
	"testing"

	"github.com/dszp/agent-gate/broker/internal/rpc"
)

func TestItemTemplateFromStdin(t *testing.T) {
	tmpl := []byte(`{"title":"x","fields":[{"id":"password","value":"v"}]}`)
	v := "--vault=" + testVault
	for _, c := range []struct {
		name string
		req  rpc.Req
		want []string // op arguments, nil for a refusal
	}{
		{"create puts - first", rpc.Req{Op: "item.create", Args: []string{v, "--set=shared", "a=b", "-"}, Stdin: tmpl},
			[]string{"item", "create", "-", "a=b"}},
		{"create with only a template", rpc.Req{Op: "item.create", Args: []string{"-", v, "--set=shared"}, Stdin: tmpl},
			[]string{"item", "create", "-"}},
		{"edit drops -", rpc.Req{Op: "item.edit", Args: []string{"item", v, "--set=shared", "-", "a=b"}, Stdin: tmpl},
			[]string{"item", "edit", "item", "a=b"}},
		{"edit with only a template", rpc.Req{Op: "item.edit", Args: []string{"item", "-", v, "--set=shared"}, Stdin: tmpl},
			[]string{"item", "edit", "item"}},
		{"- without stdin", rpc.Req{Op: "item.create", Args: []string{"-", v, "--set=shared"}}, nil},
		{"stdin without -", rpc.Req{Op: "item.create", Args: []string{"a=b", v, "--set=shared"}, Stdin: tmpl}, nil},
		{"two dashes", rpc.Req{Op: "item.create", Args: []string{"-", "-", v, "--set=shared"}, Stdin: tmpl}, nil},
		{"edit without an item", rpc.Req{Op: "item.edit", Args: []string{"-", v, "--set=shared"}, Stdin: tmpl}, nil},
		{"non-assignment beside a template", rpc.Req{Op: "item.create", Args: []string{"-", "stray", v, "--set=shared"}, Stdin: tmpl}, nil},
	} {
		cmd, err := parseOpen(c.req)
		switch {
		case c.want == nil && err == nil:
			t.Errorf("%s: accepted, args %v", c.name, cmd.args)
		case c.want != nil && err != nil:
			t.Errorf("%s: refused: %v", c.name, err)
		case c.want != nil && !slices.Equal(cmd.args, c.want):
			t.Errorf("%s: op args %v, want %v", c.name, cmd.args, c.want)
		}
	}
}
