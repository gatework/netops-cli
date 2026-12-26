// Command netops assembles the network operations CLI.
package main

import (
	"context"
	"os"

	"github.com/gatework/netops-cli/internal/netops"
	"github.com/gatework/netops-cli/suite"
	ncli "github.com/gatework/netops/cli"
)

func main() {
	os.Exit(ncli.RunProcess(func(ctx context.Context) int {
		if os.Getenv("GATEWORK_SERVICE_LIMITS") == "1" {
			var limits suite.ServiceLimits
			limited, cancel, err := limits.Request(ctx)
			if err != nil {
				return 1
			}
			defer cancel()
			ctx = limited
		}
		return (netops.Runtime{Extend: suite.Register}).Run(ctx, os.Args[1:])
	}))
}
