package config

import (
	"strings"
	"testing"
	"time"
)

func TestApproveSettle(t *testing.T) {
	cfg, _, err := Load(write(t, "opgate.toml", ""), write(t, "items.toml", ""))
	if err != nil || cfg.ApproveSettle != 2*time.Second {
		t.Fatalf("default: %v %v", cfg, err)
	}
	for _, ok := range []struct {
		in   string
		want time.Duration
	}{{"1s", time.Second}, {"5s", 5 * time.Second}, {"2500ms", 2500 * time.Millisecond}} {
		cfg, _, err := Load(write(t, "opgate.toml", `approve_settle = "`+ok.in+`"`), write(t, "items.toml", ""))
		if err != nil || cfg.ApproveSettle != ok.want {
			t.Errorf("%s: %v %v", ok.in, cfg, err)
		}
	}
	for _, bad := range []string{"999ms", "5.001s", "0s", "-2s", "2", "abc", "1m"} {
		_, _, err := Load(write(t, "opgate.toml", `approve_settle = "`+bad+`"`), write(t, "items.toml", ""))
		if err == nil || !strings.Contains(err.Error(), "approve_settle") {
			t.Errorf("%s: err = %v", bad, err)
		}
	}
}
