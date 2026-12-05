// Command opgate runs the daemon, agent client and root admin client.
package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/dszp/agent-gate/broker/internal/client"
)

func main() { os.Exit(run(argsFor(os.Args[0], os.Args[1:]))) }

// gitSignName is the link name git can run directly as gpg.ssh.program: git
// takes that setting as one program path, so a symlink named this way stands
// for "opgate git-sign".
const gitSignName = "opgate-git-sign"

func argsFor(argv0 string, args []string) []string {
	if filepath.Base(argv0) == gitSignName {
		return append([]string{"git-sign"}, args...)
	}
	return args
}

func run(args []string) int {
	if len(args) == 0 {
		return client.Main(args)
	}
	switch args[0] {
	case "serve", "admin", "relay":
		return runServerVerb(args)
	default:
		return client.Main(args)
	}
}

func usageError(stderr io.Writer, err error) int {
	fmt.Fprintln(stderr, "opgate:", err)
	return 64
}
