package cfscope

import (
	"errors"
	"os"
	"strings"
	"testing"
)

// The per-Worker resolve path is dormant in production (validate refuses the
// workers key); these tests keep it working for when it is re-enabled.
func TestMain(m *testing.M) {
	refuseWorkers = false
	os.Exit(m.Run())
}

// A non-empty workers key is refused, in the flat form and under accounts,
// and the detail names the replacement. An empty map is not a workers grant.
func TestParseRefusesWorkers(t *testing.T) {
	refuseWorkers = true
	t.Cleanup(func() { refuseWorkers = false })
	for name, raw := range map[string]string{
		"flat":     `{"minter":"main","workers":{"api":["Workers Editor"]}}`,
		"accounts": `{"accounts":[{"account_id":"0123456789abcdef0123456789abcdef","workers":{"api":["Workers Editor"]},"account":["Zone Read"]}]}`,
	} {
		_, err := Parse([]byte(raw))
		var e *Error
		if !errors.As(err, &e) || e.Word != WordBadRequest || !strings.Contains(e.Detail, `account: ["Workers Scripts Write"]`) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if _, err := Parse([]byte(`{"minter":"main","workers":{},"account":["Workers Scripts Write"]}`)); err != nil {
		t.Errorf("empty workers map: %v", err)
	}
}
