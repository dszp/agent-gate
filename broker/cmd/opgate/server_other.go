//go:build !linux

package main

import (
	"fmt"
	"os"
)

// runServerVerb refuses the daemon-side verbs: the daemon is linux-only, so
// this build leaves its code out entirely.
func runServerVerb(args []string) int {
	fmt.Fprintf(os.Stderr, "opgate: %s runs only on linux\n", args[0])
	return 2
}
