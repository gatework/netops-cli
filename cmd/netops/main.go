// Command netops assembles the network operations CLI.
package main

import (
	"context"
	"os"

	"github.com/gatework/netops-cli/internal/netops"
	"github.com/gatework/netops-cli/suite"
	ncli "github.com/gatework/netops/v2/cli"
)

func main() {
	args := os.Args[1:]
	if ncli.DiscoveryRequest(args) {
		os.Exit(ncli.Discover(context.Background(), discoveryTree(), args, os.Stdout, os.Stderr))
	}
	if run, tail := route(args); run != nil {
		os.Exit(run(tail))
	}
	app := netops.Runtime{Extend: registerCommands}
	// This read-only build inspection must also work before initialization
	// and when the installation being diagnosed has a broken profile.
	command := ncli.ProcessOptions(app.Commands, args).Command
	if command == "suite.status" || command == "describe" {
		os.Exit(app.Run(context.Background(), args))
	}
	os.Exit(ncli.RunAppProcess("netops", app.Commands, nil, func(ctx context.Context) int {
		var limits suite.ServiceLimits
		if os.Getenv("GATEWORK_SERVICE_LIMITS") == "1" {
			limited, cancel, err := limits.Request(ctx)
			if err != nil {
				return 1
			}
			defer cancel()
			ctx = limited
		} else if command == "collect" {
			// Resolve worker count and read-only admission before binding the pool.
			app.ForegroundCollection = true
		} else {
			limited, err := limits.Local(ctx)
			if err != nil {
				return 1
			}
			ctx = limited
		}
		return app.Run(ctx, args)
	}))
}
