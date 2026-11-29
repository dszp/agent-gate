// Command opgate is the secrets broker: one binary for the daemon (serve),
// the client verbs agents call, and the admin verbs run as root.
package main

import (
	"fmt"
	"os"

	"github.com/dszp/agent-gate/broker/internal/client"
)

// Verbs handled by the daemon and admin tooling, not yet implemented.
var pending = map[string]bool{"serve": true, "admin": true}

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) > 0 && pending[args[0]] {
		fmt.Fprintf(os.Stderr, "opgate: %s: not implemented yet\n", args[0])
		return 70
	}
	return client.Main(args)
}
