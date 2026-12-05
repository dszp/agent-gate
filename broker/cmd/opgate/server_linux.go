//go:build linux

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/dszp/agent-gate/broker/internal/daemon"
	"github.com/dszp/agent-gate/broker/internal/peer"
	"github.com/dszp/agent-gate/broker/internal/relay"
)

// runServerVerb runs the verbs that need the daemon's code: the daemon and
// the root admin client. Only linux builds them.
func runServerVerb(args []string) int {
	switch args[0] {
	case "serve":
		return serve(args[1:])
	case "relay":
		return runRelay(args[1:])
	}
	return admin(args[1:], os.Stdin, os.Stdout, os.Stderr, func(req daemon.AdminRequest) daemon.AdminResponse {
		return daemon.CallAdmin(daemon.AdminSocket, req)
	})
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

// relayRun is a seam so a test can see which socket the relay is given.
var relayRun = relay.Run

// runRelay is the SSH forced command for remote clients. It takes no
// arguments and ignores SSH_ORIGINAL_COMMAND: what the remote user typed
// must never choose what runs here.
func runRelay(args []string) int {
	if len(args) != 0 {
		fmt.Fprintln(os.Stderr, "opgate: relay takes no arguments")
		return 64
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := relayRun(ctx, os.Stdin, os.Stdout, relay.DefaultSocket, peer.VerifyBroker); err != nil {
		fmt.Fprintln(os.Stderr, "opgate: relay:", err)
		return 70
	}
	return 0
}
