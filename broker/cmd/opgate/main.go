// Command opgate runs the daemon, agent client and root admin client.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/dszp/agent-gate/broker/internal/client"
	"github.com/dszp/agent-gate/broker/internal/daemon"
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 0 {
		return client.Main(args)
	}
	switch args[0] {
	case "serve":
		return serve(args[1:])
	case "admin":
		return admin(args[1:], os.Stdin, os.Stdout, os.Stderr, func(req daemon.AdminRequest) daemon.AdminResponse {
			return daemon.CallAdmin(daemon.AdminSocket, req)
		})
	default:
		return client.Main(args)
	}
}

func serve(args []string) int {
	f := flag.NewFlagSet("serve", flag.ContinueOnError)
	f.SetOutput(os.Stderr)
	cfg := f.String("config", "/etc/opgate/opgate.toml", "broker config file")
	items := f.String("items", "/etc/opgate/items.toml", "sensitive items config file")
	state := f.String("state-dir", "/var/lib/opgate", "private daemon state")
	runtime := f.String("run-dir", "/run/opgate", "runtime socket directory")
	dev := f.String("dev-listen", "", "local development web listener")
	adminPath := f.String("admin-listen", "", "development admin socket path")
	if err := f.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 64
	}
	if f.NArg() != 0 || (*dev == "" && *adminPath != "") {
		fmt.Fprintln(os.Stderr, "opgate: invalid serve arguments (admin-listen requires dev-listen)")
		return 64
	}
	var listener daemon.Listener
	if *dev != "" {
		listener = daemon.Local{Addr: *dev, AdminPath: *adminPath}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := daemon.Run(ctx, *cfg, *items, *state, *runtime, listener); err != nil {
		fmt.Fprintln(os.Stderr, "opgate:", err)
		return 70
	}
	return 0
}

func usageError(stderr io.Writer, err error) int {
	fmt.Fprintln(stderr, "opgate:", err)
	return 64
}
