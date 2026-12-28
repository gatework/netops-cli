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
	app := netops.Runtime{Extend: suite.Register}
	// This read-only build inspection must also work before initialization
	// and when the installation being diagnosed has a broken profile.
	if ncli.ProcessOptions(app.Commands, os.Args[1:]).Command == "suite.status" {
		os.Exit(app.Run(context.Background(), os.Args[1:]))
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
		} else {
			limited, err := limits.Local(ctx)
			if err != nil {
				return 1
			}
			ctx = limited
		}
		return app.Run(ctx, os.Args[1:])
	}))
}
