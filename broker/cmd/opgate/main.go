// Command opgate is the secrets broker: one binary for the daemon (serve),
// the client verbs agents call, and the admin verbs run as root.
package main

import (
	"fmt"
	"os"
)

const usage = "usage: opgate serve | read | lock | status | ref-id | admin ..."

// Verbs recognised so far. Each moves to its own package as it is built.
var verbs = map[string]bool{
	"serve": true,
	"read":  true, "lock": true, "status": true, "ref-id": true,
	"admin": true,
}

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 0 || !verbs[args[0]] {
		fmt.Fprintln(os.Stderr, usage)
		return 64
	}
	fmt.Fprintf(os.Stderr, "opgate: %s: not implemented yet\n", args[0])
	return 70
}
