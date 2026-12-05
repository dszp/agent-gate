//go:build !linux

package main

import "testing"

func TestServerVerbsRefusedOffLinux(t *testing.T) {
	for _, verb := range []string{"serve", "admin", "relay"} {
		if got := run([]string{verb}); got != 2 {
			t.Errorf("run(%s) = %d, want 2", verb, got)
		}
	}
}
